package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"
	state "github.com/cometbft/cometbft/proto/tendermint/state"
	store "github.com/cometbft/cometbft/proto/tendermint/store"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	"github.com/syndtr/goleveldb/leveldb"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func put(t *testing.T, db *leveldb.DB, key string, v interface{ Marshal() ([]byte, error) }) {
	t.Helper()
	raw, err := v.Marshal()
	check(t, err)
	check(t, db.Put([]byte(key), raw, nil))
}
func id(n byte) []byte { return bytes.Repeat([]byte{n}, 32) }

func fixture(t *testing.T, retained int64) (string, string) {
	root := t.TempDir()
	parts := types.PartSetHeader{Total: 1, Hash: id(7)}
	prev := types.BlockID{Hash: id(10), PartSetHeader: parts}
	h := types.Header{ChainID: "dh-state", Height: 2, LastBlockID: prev, AppHash: id(11), ValidatorsHash: id(12), ProposerAddress: id(13)[:20]}
	h.Version.Block = version.BlockProtocol
	tip := types.BlockMeta{Header: h, BlockID: types.BlockID{Hash: h.Hash(), PartSetHeader: parts}}
	blocks, err := leveldb.OpenFile(filepath.Join(root, "blockstore.db"), nil)
	check(t, err)
	put(t, blocks, "blockStore", &store.BlockStoreState{Base: 1, Height: 2})
	put(t, blocks, "H:2", tip.ToProto())
	check(t, blocks.Close())
	states, err := leveldb.OpenFile(filepath.Join(root, "state.db"), nil)
	check(t, err)
	put(t, states, "stateKey", &state.State{ChainID: h.ChainID, InitialHeight: 1, LastBlockHeight: 1, LastBlockID: prev.ToProto(), AppHash: h.AppHash})
	if retained != 0 {
		put(t, states, "lastABCIResponseKey", &state.ABCIResponsesInfo{Height: retained, ResponseFinalizeBlock: &abci.ResponseFinalizeBlock{AppHash: id(byte(10 + retained))}})
	}
	check(t, states.Close())
	return root, fmt.Sprintf("DHRE1\nbase=1\nstored=2\ntip=%x\nstate-height=1\nstate-block=%x\nstate-apphash=%x\nresponse=", []byte(h.Hash()), id(10), id(11))
}

func digest(t *testing.T, root string) map[string][32]byte {
	files := map[string][32]byte{}
	check(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		files[path] = sha256.Sum256(data)
		return err
	}))
	return files
}

func TestPendingTip(t *testing.T) {
	for _, height := range []int64{0, 1, 2} {
		root, prefix := fixture(t, height)
		before := digest(t, root)
		out, err := export(root, "dh-state")
		check(t, err)
		response := "none"
		if height == 2 {
			response = fmt.Sprintf("2,%x", id(12))
		}
		if out != prefix+response+"\n" {
			t.Fatalf("height %d: %s", height, out)
		}
		if !reflect.DeepEqual(before, digest(t, root)) {
			t.Fatal("database changed")
		}
	}
}

func reject(t *testing.T, root, chain string) {
	t.Helper()
	if out, err := export(root, chain); err == nil || out != "" {
		t.Fatal("unexpected summary", out)
	}
}
func TestWrongChainAndMissingLock(t *testing.T) {
	root, _ := fixture(t, 1)
	reject(t, root, "other")
	path := filepath.Join(root, "state.db", "LOCK")
	check(t, os.Remove(path))
	reject(t, root, "dh-state")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("lock recreated")
	}
}
func TestConflictingOrCorruptResponse(t *testing.T) {
	root, _ := fixture(t, 3)
	reject(t, root, "dh-state")
	db, err := leveldb.OpenFile(filepath.Join(root, "state.db"), nil)
	check(t, err)
	reject(t, root, "dh-state")
	check(t, db.Put([]byte("lastABCIResponseKey"), []byte{255}, nil))
	check(t, db.Close())
	reject(t, root, "dh-state")
}
