// Command dhre-export reads two stopped, trusted CometBFT v0.38.27
// GoLevelDB stores. The separate verify-head mode only reads blockstore.db.
package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	state "github.com/cometbft/cometbft/proto/tendermint/state"
	store "github.com/cometbft/cometbft/proto/tendermint/store"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

var invalid = errors.New("inconsistent or unsupported lab database")

func open(path string) (*leveldb.DB, error) {
	// Even a read-only LevelDB open can create a missing LOCK.
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() {
		return nil, invalid
	}
	files, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if !f.Type().IsRegular() {
			return nil, invalid
		}
	}
	for _, name := range []string{"LOCK", "CURRENT"} {
		f, err := os.Lstat(filepath.Join(path, name))
		if err != nil || !f.Mode().IsRegular() {
			return nil, invalid
		}
	}
	return leveldb.OpenFile(path, &opt.Options{ReadOnly: true, ErrorIfMissing: true, Strict: opt.StrictAll})
}

func read(db *leveldb.DB, key string, msg interface{ Unmarshal([]byte) error }) error {
	b, err := db.Get([]byte(key), nil)
	if err != nil {
		return err
	}
	if len(b) == 0 || len(b) > 4<<20 {
		return invalid
	}
	return msg.Unmarshal(b)
}

func response(db *leveldb.DB, s *state.State, tip *types.BlockMeta) (string, error) {
	var r state.ABCIResponsesInfo
	err := read(db, "lastABCIResponseKey", &r)
	if errors.Is(err, leveldb.ErrNotFound) {
		return "none", nil
	}
	if err != nil || r.ResponseFinalizeBlock == nil || r.LegacyAbciResponses != nil || r.Height < 1 {
		return "", invalid
	}
	hash := r.ResponseFinalizeBlock.AppHash
	if len(hash) != 32 || (r.Height == s.LastBlockHeight && !bytes.Equal(hash, s.AppHash)) {
		return "", invalid
	}
	if r.Height == tip.Header.Height {
		if len(r.ResponseFinalizeBlock.TxResults) != tip.NumTxs {
			return "", invalid
		}
		return fmt.Sprintf("%d,%x", r.Height, hash), nil
	}
	// A new block can be durable before its own response is saved.
	if r.Height == s.LastBlockHeight {
		return "none", nil
	}
	return "", invalid
}

func export(data, chain string, prior ...string) (string, error) {
	if chain == "" {
		return "", invalid
	}
	blocks, err := open(filepath.Join(data, "blockstore.db"))
	if err != nil {
		return "", err
	}
	defer blocks.Close()
	states, err := open(filepath.Join(data, "state.db"))
	if err != nil {
		return "", err
	}
	defer states.Close()
	var b store.BlockStoreState
	var s state.State
	if read(blocks, "blockStore", &b) != nil || read(states, "stateKey", &s) != nil {
		return "", invalid
	}
	h := s.LastBlockHeight
	if s.InitialHeight != 1 || s.ChainID != chain || b.Base < 1 || b.Base > b.Height || h < 0 || h > b.Height || b.Height-h > 1 || len(s.AppHash) != 32 {
		return "", invalid
	}
	var raw pb.BlockMeta
	if read(blocks, fmt.Sprintf("H:%d", b.Height), &raw) != nil {
		return "", invalid
	}
	tip, err := types.BlockMetaFromProto(&raw)
	if err != nil || tip.Header.ChainID != chain || tip.Header.Height != b.Height || !tip.BlockID.IsComplete() || tip.NumTxs < 0 {
		return "", invalid
	}
	// Even when state has reached the tip, the tip header commits to
	// the previous block ID and application hash.
	if len(prior) != 0 {
		if len(prior) != 2 {
			return "", invalid
		}
		block, e1 := hex.DecodeString(prior[0])
		app, e2 := hex.DecodeString(prior[1])
		if e1 != nil || e2 != nil || len(block) != 32 || len(app) != 32 || !bytes.Equal(app, tip.Header.AppHash) {
			return "", invalid
		}
		if b.Height == 1 {
			if !tip.Header.LastBlockID.IsZero() || !bytes.Equal(block, make([]byte, 32)) {
				return "", invalid
			}
		} else if !tip.Header.LastBlockID.IsComplete() || !bytes.Equal(block, tip.Header.LastBlockID.Hash) {
			return "", invalid
		}
	}
	id, err := types.BlockIDFromProto(&s.LastBlockID)
	if err != nil {
		return "", invalid
	}
	block := id.Hash
	if h == 0 {
		if !id.IsZero() {
			return "", invalid
		}
		block = make([]byte, 32)
	} else if !id.IsComplete() {
		return "", invalid
	}
	if h == b.Height {
		if !id.Equals(tip.BlockID) {
			return "", invalid
		}
	} else if !id.Equals(tip.Header.LastBlockID) || !bytes.Equal(s.AppHash, tip.Header.AppHash) {
		return "", invalid
	}
	saved, err := response(states, &s, tip)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("DHRE1\nbase=%d\nstored=%d\ntip=%x\nstate-height=%d\nstate-block=%x\nstate-apphash=%x\nresponse=%s\n", b.Base, b.Height, []byte(tip.BlockID.Hash), h, []byte(block), s.AppHash, saved), nil
}

func main() {
	if len(os.Args) > 1 {
		var policy headPolicy
		switch os.Args[1] {
		case "--init-tip-anchor", "--advance-tip-anchor", "--check-tip-anchor":
			out, err := anchoredHead(os.Args[1], os.Args[2:])
			writeReport(out, err)
			return
		case "--verify-replacement":
			if len(os.Args) != 17 {
				writeReport("", invalid)
				return
			}
			writeReport(checkHead(os.Args[5:], headPolicy{tip: true, replacement: os.Args[2:5]}))
			return
		case "--verify-tip-signer":
			if len(os.Args) != 15 {
				writeReport("", invalid)
				return
			}
			writeReport(checkHead(os.Args[3:], headPolicy{tip: true, signer: &os.Args[2]}))
			return
		case "--verify-head":
		case "--verify-offline-head":
			policy.offline = true
		case "--verify-tip-head":
			policy.tip = true
		case "--verify-offline-tip-head":
			policy = headPolicy{tip: true, offline: true}
		default:
			runExport()
			return
		}
		out, err := checkHead(os.Args[2:], policy)
		writeReport(out, err)
		return
	}
	runExport()
}

func writeReport(out string, err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "head verification failed")
		os.Exit(1)
	}
	if _, err := os.Stdout.WriteString(out); err != nil {
		os.Exit(1)
	}
}

func runExport() {
	if len(os.Args) != 3 && len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: dhre-export <stopped-data-directory> <expected-chain-id> [prior-block prior-apphash]")
		os.Exit(2)
	}
	out, err := export(os.Args[1], os.Args[2], os.Args[3:]...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "DHRE1 export failed:", err)
		os.Exit(1)
	}
	if _, err = os.Stdout.WriteString(out); err != nil {
		os.Exit(1)
	}
}
