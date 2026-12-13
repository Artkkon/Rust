package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ed "github.com/cometbft/cometbft/crypto/ed25519"
	store "github.com/cometbft/cometbft/proto/tendermint/store"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	"github.com/syndtr/goleveldb/leveldb"
)

// Invoke the real CLI entry point in a new process for each observation.
func TestAnchorChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[2] != "--" {
		t.Skip("subprocess only")
	}
	os.Args = os.Args[2:]
	main()
	os.Exit(0)
}

func TestAnchorRestart(t *testing.T) {
	root := filepath.Join(t.TempDir(), "anchor")
	var keys []string
	private := map[string]ed.PrivKey{}
	for i := 0; i < 5; i++ {
		key := ed.GenPrivKey()
		keys = append(keys, fmt.Sprintf("%x", key.PubKey().Bytes()))
		private[string(key.PubKey().Address())] = key
	}
	vals, err := fixedSet(keys)
	check(t, err)
	// Each stopped database is independently valid, even the stale one.
	fixture := func(chain string, h int64, prior []byte) ([]string, []byte) {
		data := t.TempDir()
		parts := types.PartSetHeader{Total: 1, Hash: id(6)}
		header := types.Header{ChainID: chain, Height: h + 1, Time: time.Unix(1800000000+h, 0).UTC(),
			LastBlockID: types.BlockID{Hash: prior, PartSetHeader: parts}, AppHash: id(8),
			ValidatorsHash: vals.Hash(), NextValidatorsHash: vals.Hash(), ProposerAddress: vals.Validators[0].Address}
		header.Version.Block = version.BlockProtocol
		meta := types.BlockMeta{Header: header, BlockID: types.BlockID{Hash: header.Hash(), PartSetHeader: parts}}
		c := types.Commit{Height: h + 1, BlockID: meta.BlockID, Signatures: make([]types.CommitSig, 5)}
		for i, v := range vals.Validators {
			c.Signatures[i] = types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: header.Time}
			c.Signatures[i].Signature, err = private[string(v.Address)].Sign(c.VoteSignBytes(chain, int32(i)))
			check(t, err)
		}
		db, err := leveldb.OpenFile(filepath.Join(data, "blockstore.db"), nil)
		check(t, err)
		put(t, db, "blockStore", &store.BlockStoreState{Base: 1, Height: h + 1})
		put(t, db, fmt.Sprintf("H:%d", h+1), meta.ToProto())
		put(t, db, fmt.Sprintf("SC:%d", h+1), c.ToProto())
		check(t, db.Close())
		args := []string{root, data, chain, fmt.Sprint(h), fmt.Sprintf("%x", prior), fmt.Sprintf("%x", id(8))}
		args = append(args, keys...)
		args = append(args, fmt.Sprintf("%x", header.Hash()), fmt.Sprint(h+1))
		_, err = checkHead(args[1:], headPolicy{tip: true})
		check(t, err)
		return args, header.Hash()
	}
	run := func(mode string, args []string, want string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestAnchorChild$", "--", mode}, args...)...)
		out, e := cmd.Output()
		if want == "" {
			if e == nil || len(out) != 0 {
				t.Fatalf("unexpected success %s %q", mode, out)
			}
		} else if e != nil || !strings.HasPrefix(string(out), want+" ") {
			t.Fatalf("%s: %v %q", mode, e, out)
		}
	}
	const initMode = "--init-tip-anchor"
	const advance = "--advance-tip-anchor"
	const compare = "--check-tip-anchor"
	first, block := fixture("lab", 2, id(7))
	next, tip := fixture("lab", 3, block)
	fork, _ := fixture("lab", 3, id(9))
	other, _ := fixture("other", 3, block)
	skip, _ := fixture("lab", 4, tip)
	bad := append([]string{}, first...)
	bad[5] = fmt.Sprintf("%x", id(10))
	run(advance, first, "")
	run(initMode, bad, "")
	run(initMode, first, "DHASAVE1")
	run(initMode, first, "")
	run(compare, first, "DHACHECK1")
	for _, candidate := range [][]string{first, fork, other, skip} {
		run(advance, candidate, "")
	}
	lock := filepath.Join(root, "writer.lock")
	check(t, os.Mkdir(lock, 0700))
	run(advance, next, "")
	check(t, os.Remove(lock))
	// Both contenders use the same verified predecessor. Exactly one
	// process may report a successful advance.
	type outcome struct {
		output []byte
		err    error
	}
	results := make(chan outcome, 2)
	for i := 0; i < 2; i++ {
		go func() {
			cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestAnchorChild$", "--", advance}, next...)...)
			out, err := cmd.Output()
			results <- outcome{out, err}
		}()
	}
	wins := 0
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err == nil && bytes.HasPrefix(r.output, []byte("DHASAVE1 ")) {
			wins++
		} else if r.err == nil || len(r.output) != 0 {
			t.Fatal("unexpected response")
		}
	}
	if wins != 1 {
		t.Fatalf("successful writers: %d", wins)
	}
	run(advance, first, "")
	run(compare, first, "")
	run(advance, next, "")
	run(compare, next, "DHACHECK1")
	path := filepath.Join(root, "head.bin")
	original, err := os.ReadFile(path)
	check(t, err)
	altered := bytes.Clone(original)
	altered[12] ^= 1
	for _, damaged := range [][]byte{altered, original[:50], append(bytes.Clone(original), 0)} {
		check(t, os.WriteFile(path, damaged, 0600))
		run(advance, skip, "")
		got, err := os.ReadFile(path)
		check(t, err)
		if !bytes.Equal(got, damaged) {
			t.Fatal("overwrote damaged anchor")
		}
	}
	check(t, os.Remove(path))
	run(advance, skip, "")
	run(initMode, skip, "")
}
