// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pedersen

import (
	"bytes"
	"context"
	"slices"

	"github.com/drand/kyber"
	kbls "github.com/drand/kyber-bls12381"
	kshare "github.com/drand/kyber/share"
	kdkg "github.com/drand/kyber/share/dkg"
	drandbls "github.com/drand/kyber/sign/bdn"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/pk910/dynamic-ssz/hasher"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/dkg/share"
	"github.com/obolnetwork/charon/tbls"
)

// RunReshareDKG runs the core reshare protocol for add/remove operators or just reshare.
func RunReshareDKG(ctx context.Context, config *Config, board *Board, shares []share.Share, expectedValidatorPubKeys []tbls.PublicKey) ([]share.Share, error) {
	if config.Reshare == nil {
		return nil, errors.New("reshare config is nil")
	}

	// Validate that AddedPeers and RemovedPeers are disjoint sets
	for _, addedPeer := range config.Reshare.AddedPeers {
		if slices.Contains(config.Reshare.RemovedPeers, addedPeer) {
			return nil, errors.New("peer cannot be both added and removed", z.Any("peer_id", addedPeer))
		}
	}

	thisNodeIndex, err := config.ThisNodeIndex()
	if err != nil {
		return nil, err
	}

	// Generating longterm keypair for DKG. The longterm key is used to sign messages only.
	nodePrivateKey, nodePubKey := randomKeyPair(config.Suite)

	pkBytes, err := nodePubKey.MarshalBinary()
	if err != nil {
		return nil, errors.Wrap(err, "marshal node public key")
	}

	// We need to exchange the longterm public key and the public key shares (if present)
	sharesPubKeys := make([][]byte, 0)

	for i := range len(shares) {
		sharePubKey, err := tbls.SecretToPublicKey(shares[i].SecretShare)
		if err != nil {
			return nil, errors.Wrap(err, "tbls secret to public key", z.Int("validator_index", i))
		}

		sharesPubKeys = append(sharesPubKeys, sharePubKey[:])
	}

	if err := board.BroadcastNodePubKeyWithShares(ctx, pkBytes, sharesPubKeys); err != nil {
		return nil, errors.Wrap(err, "broadcast node pubkeys with shares")
	}

	nodes, pubKeyShares, err := makeNodes(ctx, config, board)
	if err != nil {
		return nil, errors.Wrap(err, "make nodes")
	}

	slices.SortFunc(nodes, func(a, b kdkg.Node) int {
		return int(a.Index) - int(b.Index)
	})

	if err := validatePubKeyShares(pubKeyShares, config.Reshare.TotalShares); err != nil {
		return nil, err
	}

	// Restore pubkey shares from the exchange
	for i := range len(shares) {
		shares[i].PublicShares = make(map[int]tbls.PublicKey)

		for _, node := range nodes {
			nodeIdx := int(node.Index)
			if len(pubKeyShares[nodeIdx]) > 0 {
				var pk tbls.PublicKey
				copy(pk[:], pubKeyShares[nodeIdx][i])
				shares[i].PublicShares[nodeIdx+1] = pk
			}
		}
	}

	// Restoring DistKeyShares from Charon shares
	distKeyShares := make([]*kdkg.DistKeyShare, 0)

	for i := range len(shares) {
		dks, err := restoreDistKeyShare(shares[i], config.Threshold, thisNodeIndex)
		if err != nil {
			return nil, errors.Wrap(err, "restore distkeyshare", z.Int("validator_index", i))
		}

		distKeyShares = append(distKeyShares, dks)
	}

	// Classify nodes for reshare operation.
	// In KDKG terminology:
	//   - oldNodes: nodes with existing shares (participating in the old cluster)
	//   - newNodes: nodes that will have shares in the new cluster
	//
	// Supported scenarios:
	//   1. Pure reshare (no adds/removes): oldNodes = newNodes = all participating nodes
	//   2. Add-only: oldNodes = existing nodes; newNodes = existing + added nodes
	//   3. Remove-only: oldNodes = all participating nodes; newNodes = participating - removed nodes

	// Determine if this node has existing shares to contribute
	thisIsOldNode := len(distKeyShares) > 0

	oldNodes := make([]kdkg.Node, 0, len(nodes))
	newNodes := make([]kdkg.Node, 0, len(nodes))
	thisIsRemovedNode := false
	thisIsAddedNode := false

	for _, node := range nodes {
		isRemoving := false
		isNewlyAdded := false

		// Check if this node is being removed
		for _, removedPeerID := range config.Reshare.RemovedPeers {
			if idx, ok := config.PeerMap[removedPeerID]; ok && idx.PeerIdx == int(node.Index) {
				isRemoving = true

				if idx.PeerIdx == thisNodeIndex {
					thisIsRemovedNode = true
				}

				break
			}
		}

		// Check if this node is newly added
		for _, addedPeerID := range config.Reshare.AddedPeers {
			if idx, ok := config.PeerMap[addedPeerID]; ok && idx.PeerIdx == int(node.Index) {
				isNewlyAdded = true

				if idx.PeerIdx == thisNodeIndex {
					thisIsAddedNode = true
				}

				break
			}
		}

		// Classify nodes:
		// - oldNodes: nodes that are not newly added (have existing shares)
		// - newNodes: nodes that are not being removed (will be in new cluster)
		if !isNewlyAdded {
			oldNodes = append(oldNodes, node)
		}

		if !isRemoving {
			newNodes = append(newNodes, node)
		}
	}

	// For remove-only operations, reassign compact indices to newNodes.
	// This ensures new shares are evaluated at x=1,2,3,...,n (compact) rather than
	// the original gapped indices. The oldNodes keep their original indices for
	// correct Lagrange interpolation of contributed shares.
	if len(config.Reshare.RemovedPeers) > 0 && len(config.Reshare.AddedPeers) == 0 {
		for i := range newNodes {
			newNodes[i].Index = kdkg.Index(i)
		}
	}

	// Validate old/new node counts against the reshare operation being performed.
	if err := validateReshareNodeCounts(len(oldNodes), len(newNodes), config.Threshold, config.Reshare); err != nil {
		return nil, err
	}

	// In add operations, old nodes must have shares to contribute
	// (new nodes being added won't have shares, which is expected)
	if len(config.Reshare.AddedPeers) > 0 && !thisIsAddedNode && len(distKeyShares) == 0 {
		return nil, errors.New("existing node in add operation must have shares to contribute")
	}

	// Validate that at least one old node remains after removal operation
	if len(config.Reshare.RemovedPeers) > 0 {
		oldNodesRemaining := 0

		for _, oldNode := range oldNodes {
			// Check if this old node is in the new cluster
			for _, newNode := range newNodes {
				if oldNode.Index == newNode.Index {
					oldNodesRemaining++
					break
				}
			}
		}

		if oldNodesRemaining == 0 {
			return nil, errors.New("remove operation would remove all nodes from original cluster, at least one original node must remain",
				z.Int("old_nodes", len(oldNodes)),
				z.Int("removed_peers", len(config.Reshare.RemovedPeers)),
			)
		}
	}

	newThreshold := config.Reshare.NewThreshold
	if newThreshold <= 0 {
		newThreshold = cluster.Threshold(len(newNodes))

		log.Info(ctx, "Using default new threshold", z.Int("new_threshold", newThreshold))
	}

	// Validate new threshold against resulting cluster size
	if err := validateThreshold(len(newNodes), newThreshold); err != nil {
		return nil, errors.Wrap(err, "invalid new threshold")
	}

	log.Info(ctx, "Starting pedersen reshare...",
		z.Int("oldNodes", len(oldNodes)), z.Int("newNodes", len(newNodes)),
		z.Int("oldThreshold", config.Threshold), z.Int("newThreshold", newThreshold),
		z.Bool("thisIsOldNode", thisIsOldNode), z.Bool("thisIsRemovedNode", thisIsRemovedNode))

	newShares := make([]share.Share, 0, config.Reshare.TotalShares)

	for shareNum := range config.Reshare.TotalShares {
		nonce, err := generateNonce(nodes, shareNum)
		if err != nil {
			return nil, err
		}

		phaser := kdkg.NewTimePhaser(config.PhaseDuration)

		// Nodes with existing shares provide their share to the reshare protocol.
		// New nodes without shares provide public coefficients instead.
		var (
			distKeyShare *kdkg.DistKeyShare
			publicCoeffs []kyber.Point
		)

		if len(distKeyShares) > 0 {
			// This node has existing shares to contribute to the reshare
			distKeyShare = distKeyShares[shareNum]
		} else {
			// This is a new node - restore public coefficients from exchanged public key shares
			// Validate that the recovered group public key matches the expected validator public key
			var expectedPubKey *tbls.PublicKey
			if shareNum < len(expectedValidatorPubKeys) {
				expectedPubKey = &expectedValidatorPubKeys[shareNum]
			}

			publicCoeffs, err = restoreCommits(pubKeyShares, shareNum, config.Threshold, expectedPubKey)
			if err != nil {
				return nil, errors.Wrap(err, "restore commits")
			}
		}

		// Construct a fresh config per protocol run: kyber's NewDistKeyHandler
		// mutates the config it is given, so sharing one across runs is unsafe.
		reshareConfig := &kdkg.Config{
			Longterm:     nodePrivateKey,
			Suite:        config.Suite,
			NewNodes:     newNodes,
			OldNodes:     oldNodes,
			Threshold:    newThreshold,
			OldThreshold: config.Threshold,
			FastSync:     true,
			Auth:         drandbls.NewSchemeOnG2(kbls.NewBLS12381Suite()),
			Log:          newLogger(log.WithTopic(ctx, "pedersen")),
			Nonce:        nonce,
			Share:        distKeyShare,
			PublicCoeffs: publicCoeffs,
		}

		protocol, err := kdkg.NewProtocol(
			reshareConfig,
			board,
			phaser,
			false,
		)
		if err != nil {
			return nil, errors.Wrap(err, "create pedersen reshare protocol")
		}

		go phaser.Start()

		select {
		case <-ctx.Done():
			return nil, errors.New("pedersen reshare context done, protocol aborted")
		case kdkgResult := <-protocol.WaitEnd():
			if thisIsRemovedNode {
				// This node is being removed and will not receive new shares
				if err := broadcastNoneKey(ctx, config, board); err != nil {
					return nil, err
				}
			} else {
				// This node will be part of the new cluster and receives new shares
				if kdkgResult.Error != nil {
					return nil, errors.Wrap(kdkgResult.Error, "pedersen reshare protocol failed", z.Bool("thisIsOldNode", thisIsOldNode))
				}

				// Charon reshares require every peer and do not use kyber's justification mechanism,
				// so a justification means the ceremony cannot complete as required even if kyber
				// reported success. Checked after the kyber error above so a genuine protocol
				// failure keeps its diagnostic message.
				if board.JustificationOccurred() {
					return nil, errors.New("pedersen reshare aborted, justifications are not supported, re-run the ceremony")
				}

				newShare, err := processKey(ctx, config, board, kdkgResult.Result.Key)
				if err != nil {
					return nil, errors.Wrap(err, "process pedersen reshare key")
				}

				newShares = append(newShares, newShare)
			}
		}

		log.Info(ctx, "Reshare for key successful", z.Int("key", shareNum+1), z.Int("total", config.Reshare.TotalShares))
	}

	log.Info(ctx, "Pedersen reshare completed.")

	return newShares, nil
}

func broadcastNoneKey(ctx context.Context, config *Config, board *Board) error {
	if err := board.BroadcastValidatorPubKeyShare(ctx, []byte{}); err != nil {
		return errors.Wrap(err, "broadcast none pubkey")
	}

	_, err := readBoardChannel(ctx, board.IncomingValidatorPubKeyShares(), config.PeerIDs(),
		func(s ValidatorPubKeyShare) peer.ID { return s.PeerID }, config.collectTimeout())

	return err
}

// restoreCommitsFromPubShares recovers public polynomial commits from a map of public key shares.
// The nodeIdx in the map is 0-indexed.
// If expectedValidatorPubKey is provided, validates that the recovered group public key matches.
func restoreCommitsFromPubShares(pubSharesBytes map[int][]byte, threshold int, expectedValidatorPubKey *tbls.PublicKey) ([]kyber.Point, error) {
	var (
		suite          = kbls.NewBLS12381Suite()
		kyberPubShares []*kshare.PubShare
	)

	for nodeIdx, pkBytes := range pubSharesBytes {
		v := suite.G1().Point()
		if err := v.UnmarshalBinary(pkBytes); err != nil {
			return nil, errors.Wrap(err, "unmarshal pubshare")
		}

		kyberPubshare := &kshare.PubShare{
			I: nodeIdx,
			V: v,
		}
		kyberPubShares = append(kyberPubShares, kyberPubshare)
	}

	pubPoly, err := kshare.RecoverPubPoly(suite.G1(), kyberPubShares, threshold, len(pubSharesBytes))
	if err != nil {
		return nil, errors.Wrap(err, "recover pubpoly")
	}

	_, commits := pubPoly.Info()

	// Validate the recovered group public key against the expected validator public key.
	if expectedValidatorPubKey != nil {
		if len(commits) == 0 {
			return nil, errors.New("no commits recovered")
		}

		recoveredPubKeyBytes, err := commits[0].MarshalBinary()
		if err != nil {
			return nil, errors.Wrap(err, "marshal recovered public key")
		}

		if !bytes.Equal(recoveredPubKeyBytes, expectedValidatorPubKey[:]) {
			return nil, errors.New("recovered group public key does not match expected validator public key")
		}
	}

	return commits, nil
}

func restoreDistKeyShare(keyShare share.Share, threshold int, nodeIdx int) (*kdkg.DistKeyShare, error) {
	// Convert share.Share.PublicShares to the format expected by restoreCommitsFromPubShares
	pubSharesBytes := make(map[int][]byte)
	for shareIdx, pks := range keyShare.PublicShares {
		pubSharesBytes[shareIdx-1] = pks[:]
	}

	commits, err := restoreCommitsFromPubShares(pubSharesBytes, threshold, nil)
	if err != nil {
		return nil, errors.Wrap(err, "restore commits")
	}

	suite := kbls.NewBLS12381Suite()

	v := suite.G1().Scalar()
	if err := v.UnmarshalBinary(keyShare.SecretShare[:]); err != nil {
		return nil, errors.Wrap(err, "unmarshal secret share")
	}

	privShare := &kshare.PriShare{
		I: nodeIdx,
		V: v,
	}

	dks := &kdkg.DistKeyShare{
		Share:   privShare,
		Commits: commits,
	}

	// Sanity check
	validatorPubKey, err := distKeyShareToValidatorPubKey(dks, suite.G1().(kdkg.Suite))
	if err != nil {
		return nil, errors.Wrap(err, "convert distkeyshare to validator pub key")
	}

	if !bytes.Equal(validatorPubKey[:], keyShare.PubKey[:]) {
		return nil, errors.New("restored validator pubkey does not match original validator pubkey")
	}

	return dks, nil
}

func restoreCommits(publicShares map[int][][]byte, shareNum, threshold int, expectedValidatorPubKey *tbls.PublicKey) ([]kyber.Point, error) {
	// Validate that all nodes have sufficient shares before accessing
	for nodeIdx, pks := range publicShares {
		if shareNum >= len(pks) {
			return nil, errors.New("insufficient public key shares from node",
				z.Int("node_index", nodeIdx),
				z.Int("share_num", shareNum),
				z.Int("available_shares", len(pks)),
			)
		}
	}

	// Extract the specific share's public keys for all nodes
	pubSharesBytes := make(map[int][]byte)
	for nodeIdx, pks := range publicShares {
		pubSharesBytes[nodeIdx] = pks[shareNum]
	}

	return restoreCommitsFromPubShares(pubSharesBytes, threshold, expectedValidatorPubKey)
}

func generateNonce(nodes []kdkg.Node, iteration int) ([]byte, error) {
	hh := hasher.DefaultHasherPool.Get()
	defer hasher.DefaultHasherPool.Put(hh)

	indx := hh.Index()

	// Field (0) 'iteration'
	hh.PutUint32(uint32(iteration))

	// Field (1) 'nodes' - list of (index, pubkey) pairs
	{
		subIndx := hh.Index()

		for _, node := range nodes {
			elemIndx := hh.Index()

			hh.PutUint32(node.Index)

			pkBytes, err := node.Public.MarshalBinary()
			if err != nil {
				return nil, errors.Wrap(err, "marshal node public key")
			}

			hh.PutBytes(pkBytes)
			hh.Merkleize(elemIndx)
		}

		hh.MerkleizeWithMixin(subIndx, uint64(len(nodes)), uint64(len(nodes)))
	}

	hh.Merkleize(indx)

	hash, err := hh.HashRoot()
	if err != nil {
		return nil, errors.Wrap(err, "hash root")
	}

	return hash[:], nil
}

// validatePubKeyShares verifies that every node that sent public key shares sent exactly
// one valid-length share per validator. Nodes without existing shares (e.g. newly added)
// are not present in the map and are not validated here.
func validatePubKeyShares(pubKeyShares map[int][][]byte, totalShares int) error {
	for nodeIdx, pks := range pubKeyShares {
		if len(pks) != totalShares {
			return errors.New("unexpected number of public key shares from node",
				z.Int("node_index", nodeIdx),
				z.Int("expected", totalShares),
				z.Int("actual", len(pks)))
		}

		for _, pk := range pks {
			if len(pk) != len(tbls.PublicKey{}) {
				return errors.New("invalid public key share length from node",
					z.Int("node_index", nodeIdx),
					z.Int("length", len(pk)))
			}
		}
	}

	return nil
}

// validateReshareNodeCounts validates that there are enough nodes to complete the reshare.
// KDKG requires at least oldThreshold old nodes to reconstruct the secret polynomial.
func validateReshareNodeCounts(oldNodesCount, newNodesCount, oldThreshold int, reshare *ReshareConfig) error {
	if len(reshare.RemovedPeers) > 0 && oldNodesCount < oldThreshold {
		return errors.New("remove operation requires at least threshold nodes with existing shares to participate",
			z.Int("old_nodes", oldNodesCount), z.Int("threshold", oldThreshold))
	}

	if len(reshare.AddedPeers) > 0 && newNodesCount <= oldNodesCount {
		return errors.New("add operation requires new nodes to join, but all nodes already exist in the cluster")
	}

	return nil
}
