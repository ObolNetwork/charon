// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/dkg/bcast"
	pb "github.com/obolnetwork/charon/dkg/dkgpb/v1"
	"github.com/obolnetwork/charon/p2p"
)

// The one-off files of a key share. The key ceremony and a trusted dealer write the same ones, into the VC's tree next
// to the keystores (validator_keys/one_off/keystore-<i>/, OneOffDir), so the EIP-8483 proof of possession at leaf 0
// needs no override and, with the precomputed round 1, a single pass per machine. tlxmss precomputes the round 1 of
// the whole reserved one-off region; only leaf 0 is ever signed.
const (
	// OneOffDirName is the directory of the VC's tree that holds each key share's one-off files (OneOffDir).
	OneOffDirName = "one_off"
	// OneOffRecordsDir holds the share's leaf records for one-off signing, one subdirectory per operator index
	// (OneOffRecords): provisioned at creation, so the one-off record (leafguard-0) exists from the start.
	OneOffRecordsDir = "one_off_records"
	// OneOffRhoFile is tlxmss's one_off_rho.json: rho of every one-off leaf of the key's layout,
	// {"0x<pubkey>": {"<leaf>": "0x<rho>"}}, each checked against its commitment when written.
	OneOffRhoFile = "one_off_rho.json"
	// OneOffSidecarFile binds the share's one-off records to the lock's chain and keeps the messages signed at the
	// one-off leaves (the tlxmss record has no chain field).
	OneOffSidecarFile = "charon-one-off.json"
	// OneOffSidecarVersion versions OneOffSidecarFile. v0: it changes freely until a public devnet runs it.
	OneOffSidecarVersion = "charon-pq-one-off-record/v0"

	// oneOffMsgID is the bcast message ID of the round-1 parts of the one-off leaves after the key ceremonies.
	oneOffMsgID = "/charon/dkg/tlxmss/one_off_round1"
	// oneOffContextDomain separates the round-1 context of the precomputed one-off rho from every duty's.
	oneOffContextDomain = "charon/pq-dkg/one-off-round1/v0"
)

// OneOffDir returns the one-off directory of the key share of a keystore in the VC's tree:
// validator_keys/one_off/keystore-<i> for validator_keys/keystore-<i>.json.
func OneOffDir(keystorePath string) string {
	return filepath.Join(filepath.Dir(keystorePath), OneOffDirName, strings.TrimSuffix(filepath.Base(keystorePath), filepath.Ext(keystorePath)))
}

// OneOffRecords returns the one-off records directory of operator's share in a one-off (or working validator)
// directory.
func OneOffRecords(dir string, operator int) string {
	return filepath.Join(dir, OneOffRecordsDir, strconv.Itoa(operator))
}

// OneOffSidecar is OneOffSidecarFile in a share's one-off records directory: the key, operator, lock and chain the
// records are bound to, and the message (the padded signing root) signed at each one-off leaf, by leaf.
type OneOffSidecar struct {
	Version     string            `json:"version"`
	XMSSPubkey  string            `json:"xmss_pubkey"`
	Operator    int               `json:"operator"`
	LockHash    string            `json:"lock_hash"`
	ForkVersion string            `json:"fork_version"`
	Signed      map[string]string `json:"signed"`
}

// NewOneOffSidecar returns the sidecar of operator's share of the lock validator, bound to the lock and its chain,
// with nothing signed.
func NewOneOffSidecar(lock Lock, val LockValidator, operator int) OneOffSidecar {
	return OneOffSidecar{
		Version:     OneOffSidecarVersion,
		XMSSPubkey:  val.XMSSPubKey,
		Operator:    operator,
		LockHash:    lock.LockHash,
		ForkVersion: "0x" + hex.EncodeToString(lock.Definition.ForkVersion),
		Signed:      make(map[string]string),
	}
}

// WriteOneOffSidecar writes the sidecar to the records directory, replacing any through a rename.
func WriteOneOffSidecar(records string, sc OneOffSidecar) error {
	b, err := json.MarshalIndent(sc, "", " ")
	if err != nil {
		return errors.Wrap(err, "marshal one-off sidecar")
	}

	tmp := filepath.Join(records, "."+OneOffSidecarFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return errors.Wrap(err, "write one-off sidecar")
	}

	if err := os.Rename(tmp, filepath.Join(records, OneOffSidecarFile)); err != nil {
		return errors.Wrap(err, "write one-off sidecar")
	}

	return nil
}

// oneOffSigner is the part of a key share's signer that the one-off files need (pqdv.Signer, or a fake).
type oneOffSigner interface {
	OneOffLeaves() ([]uint32, error)
	Round1Share(leaf uint32, quorum []int, context [32]byte) ([pqdv.ShareSize]byte, error)
	CombineRound1(leaf uint32, quorum []int, shares [][pqdv.ShareSize]byte) ([pqdv.ShareSize]byte, error)
	WriteOneOffRho(leaves []uint32, rhos [][pqdv.ShareSize]byte, path string) error
	Close()
}

// oneOffContext is the round-1 context of the precomputed rho of a one-off leaf: the definition, the key and the leaf.
func oneOffContext(defHash []byte, pubkey [pqdv.PublicKeySize]byte, leaf uint32) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(oneOffContextDomain))
	_, _ = h.Write(defHash)
	_, _ = h.Write(pubkey[:])
	_, _ = h.Write(binary.BigEndian.AppendUint32(nil, leaf))

	return [32]byte(h.Sum(nil))
}

// oneOffQuorum is the quorum whose round 1 gives the precomputed rho: the first t operators. Any quorum gives the same
// rho; fixing one means one message per member.
func oneOffQuorum(t int) []int {
	q := make([]int, t)
	for i := range q {
		q[i] = i
	}

	return q
}

// oneOffRound1s exchanges the round-1 parts of the one-off leaves via charon's reliable broadcast.
type oneOffRound1s struct {
	peers     []p2p.Peer
	self      int
	bcastFunc bcast.BroadcastFunc

	mu   sync.Mutex
	msgs []*pb.TlxmssOneOffRound1
}

// newOneOffRound1s registers the one-off round-1 message on the bcast component.
func newOneOffRound1s(peers []p2p.Peer, self int, comp *bcast.Component) *oneOffRound1s {
	o := &oneOffRound1s{
		peers:     peers,
		self:      self,
		bcastFunc: comp.Broadcast,
		msgs:      make([]*pb.TlxmssOneOffRound1, len(peers)),
	}

	comp.RegisterMessageIDFuncs(oneOffMsgID, o.callback, checkOneOffRound1)

	return o
}

func checkOneOffRound1(_ context.Context, peerID peer.ID, msgAny *anypb.Any) error {
	var msg pb.TlxmssOneOffRound1
	if err := msgAny.UnmarshalTo(&msg); err != nil {
		return errors.Wrap(err, "one-off round 1 malformed", z.Str("peer", p2p.PeerName(peerID)))
	}

	return nil
}

func (o *oneOffRound1s) callback(_ context.Context, senderID peer.ID, _ string, msg proto.Message) error {
	parts, ok := msg.(*pb.TlxmssOneOffRound1)
	if !ok {
		return errors.New("invalid one-off round 1 type")
	}

	idx := int(parts.GetPeerIndex())
	if idx < 0 || idx >= len(o.peers) || idx == o.self || o.peers[idx].ID != senderID {
		return errors.New("invalid one-off round 1 peer index", z.Str("peer", p2p.PeerName(senderID)))
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if o.msgs[idx] == nil {
		o.msgs[idx] = parts
	}

	return nil
}

// exchange broadcasts own (nil for an operator outside the quorum) and waits for the parts of every other member of
// the quorum. It returns the messages by operator index.
func (o *oneOffRound1s) exchange(ctx context.Context, own *pb.TlxmssOneOffRound1, quorum []int, timeout time.Duration) ([]*pb.TlxmssOneOffRound1, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if own != nil {
		if err := o.bcastFunc(ctx, oneOffMsgID, own); err != nil {
			return nil, errors.Wrap(err, "broadcast one-off round 1")
		}
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		o.mu.Lock()
		msgs := slices.Clone(o.msgs)
		o.mu.Unlock()

		var missing []string

		for _, i := range quorum {
			if i != o.self && msgs[i] == nil {
				missing = append(missing, o.peers[i].Name)
			}
		}

		if len(missing) == 0 {
			msgs[o.self] = own
			return msgs, nil
		}

		select {
		case <-ctx.Done():
			return nil, errors.New("timeout waiting for one-off round-1 parts", z.Any("missing", missing))
		case <-ticker.C:
		}
	}
}

// oneOffShare is one validator's share in the one-off step.
type oneOffShare struct {
	dir    string
	pubkey [pqdv.PublicKeySize]byte
	signer oneOffSigner
	leaves []uint32
}

// writeOneOffs provisions this operator's one-off records of every validator and writes its one_off_rho.json, from a
// round 1 of the first t operators for each one-off leaf, exchanged over bcast. Every value is checked against its
// commitment by tlxmss before the file is written. Keys without a layout have no one-off leaves and are skipped.
func writeOneOffs(ctx context.Context, eng engine, xchg *oneOffRound1s, defHash []byte, vals []LockValidator,
	pqDir string, password []byte, self, t int, timeout time.Duration,
) error {
	var shares []oneOffShare

	defer func() {
		for _, s := range shares {
			s.signer.Close()
		}
	}()

	for v, val := range vals {
		if val.Layout == "" {
			continue
		}

		dir := filepath.Join(pqDir, fmt.Sprintf("validator_%d", v))

		pin, err := val.Pin()
		if err != nil {
			return err
		}

		pass := password
		if len(pass) == 0 {
			if pass, err = os.ReadFile(filepath.Join(dir, passwordName)); err != nil {
				return errors.Wrap(err, "read keystore password")
			}
		}

		records := OneOffRecords(dir, self)
		if err := os.MkdirAll(filepath.Dir(records), 0o700); err != nil {
			return errors.Wrap(err, "create one-off records dir")
		}

		s, err := eng.OpenOneOffSigner(filepath.Join(dir, keystoreName), pass, filepath.Join(dir, cacheName), records, pin)

		if len(password) == 0 {
			clear(pass)
		}

		if err != nil {
			return errors.Wrap(err, "provision one-off records", z.Int("validator", v))
		}

		leaves, err := s.OneOffLeaves()
		if err != nil {
			s.Close()
			return err
		}

		shares = append(shares, oneOffShare{dir: dir, pubkey: pin.PublicKey, signer: s, leaves: leaves})
	}

	if len(shares) == 0 {
		return nil
	}

	quorum := oneOffQuorum(t)

	var own *pb.TlxmssOneOffRound1

	if slices.Contains(quorum, self) {
		own = &pb.TlxmssOneOffRound1{PeerIndex: uint32(self)}

		for _, s := range shares {
			parts := &pb.TlxmssOneOffParts{XmssPubkey: s.pubkey[:], Leaves: s.leaves}

			for _, leaf := range s.leaves {
				share, err := s.signer.Round1Share(leaf, quorum, oneOffContext(defHash, s.pubkey, leaf))
				if err != nil {
					return errors.Wrap(err, "one-off round 1", z.U64("leaf", uint64(leaf)))
				}

				parts.Shares = append(parts.Shares, share[:]...)
			}

			own.Validators = append(own.Validators, parts)
		}
	}

	msgs, err := xchg.exchange(ctx, own, quorum, timeout)
	if err != nil {
		return err
	}

	for k, s := range shares {
		rhos := make([][pqdv.ShareSize]byte, 0, len(s.leaves))

		for l, leaf := range s.leaves {
			parts := make([][pqdv.ShareSize]byte, 0, len(quorum))

			for _, j := range quorum {
				share, err := oneOffPart(msgs[j], k, s, l)
				if err != nil {
					return errors.Wrap(err, "one-off round-1 part", z.Int("operator", j))
				}

				parts = append(parts, share)
			}

			rho, err := s.signer.CombineRound1(leaf, quorum, parts)
			if err != nil {
				return errors.Wrap(err, "combine one-off round 1", z.U64("leaf", uint64(leaf)))
			}

			rhos = append(rhos, rho)
		}

		if err := s.signer.WriteOneOffRho(s.leaves, rhos, filepath.Join(s.dir, OneOffRhoFile)); err != nil {
			return errors.Wrap(err, "write one-off rho")
		}
	}

	log.Info(ctx, "Provisioned one-off records and precomputed one-off round 1", z.Int("validators", len(shares)))

	return nil
}

// oneOffPart returns the part of leaf index l of share k (the k-th validator with one-off leaves) from a member's
// message, checked against the key and its leaves.
func oneOffPart(msg *pb.TlxmssOneOffRound1, k int, s oneOffShare, l int) ([pqdv.ShareSize]byte, error) {
	vals := msg.GetValidators()
	if k >= len(vals) {
		return [pqdv.ShareSize]byte{}, errors.New("missing validator")
	}

	parts := vals[k]
	if !slices.Equal(parts.GetXmssPubkey(), s.pubkey[:]) || !slices.Equal(parts.GetLeaves(), s.leaves) ||
		len(parts.GetShares()) != pqdv.ShareSize*len(s.leaves) {
		return [pqdv.ShareSize]byte{}, errors.New("parts of another key or leaves")
	}

	return [pqdv.ShareSize]byte(parts.GetShares()[l*pqdv.ShareSize:]), nil
}

// writeOneOffSidecars binds this operator's one-off records of every layout key to the final lock and its chain.
func writeOneOffSidecars(lock Lock, pqDir string, self int) error {
	for v, val := range lock.Validators {
		if val.Layout == "" {
			continue
		}

		records := OneOffRecords(filepath.Join(pqDir, fmt.Sprintf("validator_%d", v)), self)
		if err := WriteOneOffSidecar(records, NewOneOffSidecar(lock, val, self)); err != nil {
			return err
		}
	}

	return nil
}
