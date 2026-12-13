package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"path/filepath"
	"strconv"

	ed "github.com/cometbft/cometbft/crypto/ed25519"
	store "github.com/cometbft/cometbft/proto/tendermint/store"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
	"github.com/oasisprotocol/curve25519-voi/curve"
)

// The caller supplies the five independently trusted public keys. Never
// reconstruct trust from the database, its genesis or the signed header.
func fixedSet(keys []string) (*types.ValidatorSet, error) {
	if len(keys) != 5 {
		return nil, invalid
	}
	seen := make(map[string]bool)
	var vals []*types.Validator
	for _, key := range keys {
		if len(key) != 64 {
			return nil, invalid
		}
		raw, err := hex.DecodeString(key)
		if err != nil {
			return nil, invalid
		}
		var encoded curve.CompressedEdwardsY
		copy(encoded[:], raw)
		var point curve.EdwardsPoint
		if _, err = point.SetCompressedY(&encoded); err != nil || !encoded.IsCanonicalVartime() ||
			point.IsIdentity() || !point.IsTorsionFree() {
			return nil, invalid
		}
		v := types.NewValidator(ed.PubKey(raw), 1)
		if seen[string(v.Address)] {
			return nil, invalid
		}
		seen[string(v.Address)] = true
		vals = append(vals, v)
	}
	return types.NewValidatorSet(vals), nil
}

// Check an exact historical head H using a signed header at H+1. This
// makes no statement about freshness, block availability or a live writer.
func verifyHead(args []string) (string, error) {
	return verifyHeadMode(args, false)
}

func verifyHeadMode(args []string, offline bool) (string, error) {
	return checkHead(args, headPolicy{offline: offline})
}

type headPolicy struct {
	replacement []string
	signer      *string
	offline     bool
	tip         bool
}

// The signed tip must match both the supervisor's independent observation
// and the blockstore index read under the same lock as the commit.
func checkHead(args []string, policy headPolicy) (string, error) {
	var expectedHeight string
	if policy.tip {
		if len(args) != 12 {
			return "", invalid
		}
		expectedHeight = args[11]
		args = args[:11]
	}
	var successor []byte
	if policy.offline || policy.tip {
		if len(args) != 11 || len(args[10]) != 64 {
			return "", invalid
		}
		var err error
		successor, err = hex.DecodeString(args[10])
		if err != nil {
			return "", invalid
		}
		args = args[:10]
	}
	if len(args) != 10 {
		return "", invalid
	}
	data, chain := args[0], args[1]
	h, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil || h < 1 || h == math.MaxInt64 || strconv.FormatInt(h, 10) != args[2] ||
		chain == "" || len(chain) > types.MaxChainIDLen || len(args[3]) != 64 || len(args[4]) != 64 {
		return "", invalid
	}
	block, err := hex.DecodeString(args[3])
	if err != nil {
		return "", invalid
	}
	app, err := hex.DecodeString(args[4])
	if err != nil {
		return "", invalid
	}
	vals, err := fixedSet(args[5:])
	if err != nil {
		return "", invalid
	}
	db, err := open(filepath.Join(data, "blockstore.db"))
	if err != nil {
		return "", invalid
	}
	defer db.Close()
	if policy.tip {
		var index store.BlockStoreState
		if expectedHeight != strconv.FormatInt(h+1, 10) ||
			read(db, "blockStore", &index) != nil || index.Base < 1 ||
			index.Base > index.Height || index.Height != h+1 {
			return "", invalid
		}
	}
	var raw pb.BlockMeta
	var votes pb.Commit
	if read(db, fmt.Sprintf("H:%d", h+1), &raw) != nil ||
		read(db, fmt.Sprintf("SC:%d", h+1), &votes) != nil || len(votes.Signatures) != 5 {
		return "", invalid
	}
	meta, err := types.BlockMetaFromProto(&raw)
	if err != nil || !meta.BlockID.IsComplete() {
		return "", invalid
	}
	header := &meta.Header
	roster := vals.Hash()
	if header.Height != h+1 || header.ChainID != chain ||
		!header.LastBlockID.IsComplete() || !bytes.Equal(header.LastBlockID.Hash, block) ||
		!bytes.Equal(header.AppHash, app) || !bytes.Equal(header.ValidatorsHash, roster) ||
		!bytes.Equal(header.NextValidatorsHash, roster) || !vals.HasAddress(header.ProposerAddress) {
		return "", invalid
	}
	commit, err := types.CommitFromProto(&votes)
	if err != nil || commit.ValidateBasic() != nil ||
		vals.VerifyCommit(chain, meta.BlockID, h+1, commit) != nil {
		return "", invalid
	}
	if successor != nil && !bytes.Equal(meta.BlockID.Hash, successor) {
		return "", invalid
	}
	if pin := policy.replacement; pin != nil {
		// The signed third header authenticates block two and its result.
		// Resolve the complete parent under the same blockstore lock.
		if !policy.tip || h != 2 || len(pin) != 3 || policy.offline || policy.signer != nil {
			return "", invalid
		}
		var parent pb.BlockMeta
		var seen pb.Commit
		if read(db, "H:2", &parent) != nil || read(db, "SC:2", &seen) != nil || len(seen.Signatures) != 5 {
			return "", invalid
		}
		prev, err := types.BlockMetaFromProto(&parent)
		if err != nil || !prev.BlockID.Equals(header.LastBlockID) || prev.Header.Height != 2 ||
			prev.Header.ChainID != chain || !prev.Header.LastBlockID.IsComplete() ||
			!bytes.Equal(prev.Header.ValidatorsHash, roster) || !bytes.Equal(prev.Header.NextValidatorsHash, roster) ||
			!vals.HasAddress(prev.Header.ProposerAddress) || prev.NumTxs != 1 ||
			hex.EncodeToString(prev.Header.LastBlockID.Hash) != pin[0] ||
			hex.EncodeToString(prev.Header.AppHash) != pin[1] ||
			hex.EncodeToString(prev.Header.DataHash) != pin[2] {
			return "", invalid
		}
		signed, err := types.CommitFromProto(&seen)
		if err != nil || signed.ValidateBasic() != nil || vals.VerifyCommit(chain, prev.BlockID, 2, signed) != nil {
			return "", invalid
		}
		return fmt.Sprintf("DHREPLACE1 b1=%s a1=%s data=%s block=%x app=%x b3=%x validators=%x\n", pin[0], pin[1], pin[2], block, app, successor, roster), nil
	}
	if policy.signer != nil {
		if !policy.tip || policy.offline {
			return "", invalid
		}
		return verifySigner(data, chain, *policy.signer, vals, commit)
	}
	if policy.offline {
		// The last input key is node4, not necessarily the last validator
		// in CometBFT's voting-power/address ordering.
		key, err := hex.DecodeString(args[9])
		if err != nil {
			return "", invalid
		}
		for i, v := range vals.Validators {
			want := types.BlockIDFlagCommit
			if bytes.Equal(v.PubKey.Bytes(), key) {
				want = types.BlockIDFlagAbsent
			}
			if commit.Signatures[i].BlockIDFlag != want {
				return "", invalid
			}
		}
		tag := "DHFOUR1"
		if policy.tip {
			tag = "DHFOURTIP1"
		}
		return fmt.Sprintf("%s height=%d block=%x app=%x signed-height=%d successor=%x absent=%x validators=%x\n",
			tag, h, block, app, h+1, successor, key, roster), nil
	}
	if policy.tip {
		return fmt.Sprintf("DHTIP1 height=%d block=%x app=%x signed-height=%d successor=%x validators=%x\n", h, block, app, h+1, successor, roster), nil
	}
	return fmt.Sprintf("DHHEAD1 height=%d block=%x app=%x signed-height=%d validators=%x\n",
		h, block, app, h+1, roster), nil
}
