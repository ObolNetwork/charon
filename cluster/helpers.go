// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cluster

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/pk910/dynamic-ssz/sszutils"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/eth1wrap"
	"github.com/obolnetwork/charon/app/k1util"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/tbls"
)

const (
	// maxDefinitionSize is the maximum allowed size for a fetched file, such as a cluster definition (16MB).
	maxDefinitionSize = 16 * 1024 * 1024
)

// FetchDefinition fetches cluster definition file from a remote URI.
func FetchDefinition(ctx context.Context, url string) (Definition, error) {
	buf, err := FetchFile(ctx, url)
	if err != nil {
		return Definition{}, err
	}

	var res Definition
	if err := json.Unmarshal(buf, &res); err != nil {
		return Definition{}, errors.Wrap(err, "unmarshal definition")
	}

	return res, nil
}

// FetchFile fetches a file of at most 16MB from a remote URI.
func FetchFile(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second*10)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, errors.Wrap(err, "create http request")
	}

	resp, err := new(http.Client).Do(req)
	if err != nil {
		// The URL may carry credentials.
		return nil, errors.Wrap(log.RedactURLError(err), "fetch file")
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return nil, errors.New("http error", z.Int("status_code", resp.StatusCode), z.Str("url", log.RedactURL(url, false)))
	}

	limitedReader := io.LimitReader(resp.Body, maxDefinitionSize+1)

	buf, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, errors.Wrap(err, "read response body")
	}

	if len(buf) > maxDefinitionSize {
		return nil, errors.New("file too large", z.Int("max_bytes", maxDefinitionSize))
	}

	return buf, nil
}

// CreateValidatorKeysDir creates a new directory for validator keys.
// If the directory "validator_keys" exists, it checks if the directory
// is empty.
func CreateValidatorKeysDir(parentDir string) (string, error) {
	vkdir := path.Join(parentDir, "validator_keys")

	err := os.Mkdir(vkdir, os.ModePerm)
	if err == nil {
		return vkdir, nil
	}

	if !os.IsExist(err) {
		return "", errors.Wrap(err, "mkdir", z.Str("path", vkdir))
	}

	files, err := os.ReadDir(vkdir)
	if err != nil {
		return "", errors.Wrap(err, "readdir", z.Str("path", vkdir))
	}

	if len(files) == 0 {
		return vkdir, nil
	}

	return "", errors.New("non-empty directory", z.Str("path", vkdir))
}

// generateUUID returns a random UUID.
func generateUUID(random io.Reader) (string, error) {
	res, err := uuid.NewRandomFromReader(random)
	if err != nil {
		return "", errors.Wrap(err, "generate uuid from reader")
	}

	formatted := strings.ToUpper(res.String())

	return formatted, nil
}

// verifySig returns true if the signature matches the digest and address.
func verifySig(expectedAddr string, digest []byte, sig []byte) (bool, error) {
	expectedAddr, err := eth2util.ChecksumAddress(expectedAddr)
	if err != nil {
		return false, err
	}

	pubkey, err := k1util.Recover(digest, sig)
	if err != nil {
		return false, errors.Wrap(err, "pubkey from signature")
	}

	actualAddr := eth2util.PublicKeyToAddress(pubkey)

	return expectedAddr == actualAddr, nil
}

// verifySigOrERC1271 verifies an EIP712 signature against addr, either as a standard 65-byte
// EOA secp256k1 signature or, failing that, as an ERC-1271 smart-contract signature via the eth1 client.
func verifySigOrERC1271(eth1 eth1wrap.EthClientRunner, addr string, digest, sig []byte) (bool, error) {
	var (
		eoaOK  bool
		eoaErr error
	)

	if len(sig) == sszLenK1Sig {
		eoaOK, eoaErr = verifySig(addr, digest, sig)
		if eoaErr == nil && eoaOK {
			return true, nil
		}
	}

	if eth1 == nil {
		return false, eoaErr
	}

	ok, err := eth1.VerifySmartContractBasedSignature(addr, [32]byte(digest), sig)
	if errors.Is(err, eth1wrap.ErrNoExecutionEngineAddr) {
		return false, eoaErr
	}

	return ok, err
}

// signCreator returns the definition with signed creator config hash.
func signCreator(secret *k1.PrivateKey, def Definition) (Definition, error) {
	var err error

	def.Creator.ConfigSignature, err = signEIP712(secret, eip712CreatorConfigHash, def, Operator{})
	if err != nil {
		return Definition{}, err
	}

	return def, nil
}

// signOperator returns the operator with signed config hash and enr.
func signOperator(secret *k1.PrivateKey, def Definition, operator Operator) (Operator, error) {
	var err error

	operator.ConfigSignature, err = signEIP712(secret, getOperatorEIP712Type(def.Version), def, operator)
	if err != nil {
		return Operator{}, err
	}

	operator.ENRSignature, err = signEIP712(secret, eip712ENR, def, operator)
	if err != nil {
		return Operator{}, err
	}

	return operator, nil
}

// aggSign returns a bls aggregate signatures of the message signed by all the shares.
func aggSign(secrets [][]tbls.PrivateKey, message []byte) ([]byte, error) {
	var sigs []tbls.Signature

	for _, shares := range secrets {
		for _, share := range shares {
			sig, err := tbls.Sign(share, message)
			if err != nil {
				return nil, err
			}

			sigs = append(sigs, sig)
		}
	}

	aggSig, err := tbls.Aggregate(sigs)
	if err != nil {
		return nil, errors.Wrap(err, "aggregate signatures")
	}

	return aggSig[:], nil
}

// ethHex represents a byte slices that is json formatted as 0x prefixed hex.
type ethHex []byte

func (h *ethHex) UnmarshalJSON(data []byte) error {
	var strHex string
	if err := json.Unmarshal(data, &strHex); err != nil {
		return errors.Wrap(err, "unmarshal hex string")
	}

	resp, err := hex.DecodeString(strings.TrimPrefix(strHex, "0x"))
	if err != nil {
		return errors.Wrap(err, "unmarshal hex")
	}

	*h = resp

	return nil
}

func (h ethHex) MarshalJSON() ([]byte, error) {
	resp, err := json.Marshal(to0xHex(h))
	if err != nil {
		return nil, errors.Wrap(err, "marshal hex")
	}

	return resp, nil
}

// Threshold returns minimum threshold required for a cluster with given nodes.
// This formula has been taken from: https://github.com/ObolNetwork/charon/blob/a8fc3185bdda154412fe034dcd07c95baf5c1aaf/core/qbft/qbft.go#L63
func Threshold(nodes int) int {
	return int(math.Ceil(float64(2*nodes) / 3))
}

// ValidateThreshold returns an error unless the threshold of a new cluster is at least 2, more than half its nodes
// and at most all of them. With half or less, two groups sharing no node could each sign conflicting data.
func ValidateThreshold(threshold, nodes int) error {
	if threshold > nodes {
		return errors.New("threshold exceeds number of nodes", z.Int("threshold", threshold), z.Int("nodes", nodes))
	}

	minimum := max(2, nodes/2+1)
	if threshold < minimum {
		return errors.New("threshold below minimum", z.Int("threshold", threshold), z.Int("nodes", nodes), z.Int("min", minimum))
	}

	return nil
}

// putByteList appends a ssz byte list.
// See reference: github.com/attestantio/go-eth2-client/spec/bellatrix/executionpayload_encoding.go:277-284.
func putByteList(h sszutils.HashWalker, b []byte, limit int, field string) error {
	elemIndx := h.Index()

	byteLen := len(b)
	if byteLen > limit {
		return errors.New("incorrect list size", z.Str("field", field))
	}

	h.AppendBytes32(b)
	h.MerkleizeWithMixin(elemIndx, uint64(byteLen), uint64(limit+31)/32)

	return nil
}

func putK1SigList(h sszutils.HashWalker, sig []byte, maxAmountSigs int, field string) error {
	if len(sig)%sszLenK1Sig != 0 {
		return errors.New("signature not a multiple of 65 bytes", z.Str("field", field), z.Int("length", len(sig)))
	}

	num := uint64(len(sig) / sszLenK1Sig)
	if num > uint64(maxAmountSigs) {
		return errors.New("incorrect list size", z.Str("field", field))
	}

	elemIndx := h.Index()
	for i := 0; i < len(sig); i += sszLenK1Sig {
		h.PutBytes(sig[i : i+sszLenK1Sig])
	}

	h.MerkleizeWithMixin(elemIndx, num, uint64(maxAmountSigs))

	return nil
}

// checkBytesN returns an error if b is neither empty nor exactly n bytes long.
// Empty is allowed since absent values (e.g. unsigned operators, missing deposit data or
// builder registrations) are hashed as zeros. Any other length is rejected since ssz
// would otherwise pad it, resulting in the same hash as a different (padded) value.
func checkBytesN(b []byte, n int, field string) error {
	if len(b) != 0 && len(b) != n {
		return errors.New("invalid fixed size bytes length",
			z.Str("field", field),
			z.Int("expect", n),
			z.Int("actual", len(b)),
		)
	}

	return nil
}

// putBytesN appends b as a ssz fixed size byte array of length n.
// b must be either empty (hashed as zeros) or exactly n bytes long.
func putBytesN(h sszutils.HashWalker, b []byte, n int, field string) error {
	if err := checkBytesN(b, n, field); err != nil {
		return err
	}

	h.PutBytes(leftPad(b, n))

	return nil
}

// putBytesRaw appends b as is (not padded) after checking it is either empty or exactly n bytes long.
// It is used by older hashing versions that appended fixed size fields without padding,
// where an empty value must still append nothing for backwards compatible hashes.
func putBytesRaw(h sszutils.HashWalker, b []byte, n int, field string) error {
	if err := checkBytesN(b, n, field); err != nil {
		return err
	}

	h.PutBytes(b)

	return nil
}

// putHexBytes20 appends a 20 byte fixed size byte ssz array from the 0xhex address.
func putHexBytes20(h sszutils.HashWalker, addr string) error {
	b, err := from0xHex(addr, addressLen)
	if err != nil {
		return err
	}

	h.PutBytes(leftPad(b, addressLen))

	return nil
}

// leftPad returns the byte slice left padded with zero to ensure a length of at least l.
func leftPad(b []byte, l int) []byte {
	for len(b) < l {
		b = append([]byte{0x00}, b...)
	}

	return b
}

// to0xHex returns the bytes as a 0x prefixed hex string.
func to0xHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}

	return fmt.Sprintf("%#x", b)
}

// from0xHex returns bytes represented by the hex string.
func from0xHex(s string, length int) ([]byte, error) {
	if s == "" {
		return nil, nil
	}

	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return nil, errors.Wrap(err, "decode hex")
	} else if len(b) != length {
		return nil, errors.New("invalid hex length", z.Int("expect", length), z.Int("actual", len(b)))
	}

	return b, nil
}
