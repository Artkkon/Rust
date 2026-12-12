package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	state "github.com/cometbft/cometbft/proto/tendermint/state"
	store "github.com/cometbft/cometbft/proto/tendermint/store"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	"github.com/syndtr/goleveldb/leveldb"
)

// Two independent executables, disposable public fixtures and real LevelDB files.
func TestNodeResumeDB(t *testing.T) {
	node, helper := os.Getenv("DH_LAB_NODE"), os.Getenv("DH_DHRE_EXPORT")
	if node == "" || helper == "" {
		t.Skip("set DH_LAB_NODE and DH_DHRE_EXPORT to trusted absolute paths")
	}
	if !filepath.IsAbs(node) || !filepath.IsAbs(helper) {
		t.Fatal("absolute paths required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	root := t.TempDir()
	public := func(n byte) []byte { return ed25519.NewKeyFromSeed(id(n)).Public().(ed25519.PublicKey) }
	pins := fmt.Sprintf("chain=dh-lab\ngroup=%x\nslot=%x\nowner=%x\ncurrent=%x\nnext=%x\ncancel=%x\n", id(7), id(8), public(1), public(2), public(3), public(4))
	config := ""
	for i := byte(50); i <= 54; i++ {
		config += fmt.Sprintf("validator=%x\n", public(i))
	}
	for i := byte(1); i <= 5; i++ {
		config += fmt.Sprintf("label=%x\n", id(i))
	}
	check(t, os.WriteFile(filepath.Join(root, "pins"), []byte(pins), 0600))
	check(t, os.WriteFile(filepath.Join(root, "config"), []byte(config), 0600))
	cmd := func(mode string, args ...string) *exec.Cmd {
		argv := []string{"demo-dhax-checkpoint", mode, "pins", "config", "store"}
		c := exec.CommandContext(ctx, node, append(argv, args...)...)
		c.Dir = root
		return c
	}
	run := func(c *exec.Cmd) string {
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	run(cmd("init"))
	const genesis = "c205348b36369403bf0a129bbd4ce1ee178638f12b57e5b1a77b4ff7a134c18d"
	const prior = "2108cf36e3f8021b61ea8d91101b5725b317d4b02da7437cc080ff477aff4c0c"
	prev := types.BlockID{Hash: id(1), PartSetHeader: types.PartSetHeader{Total: 1, Hash: id(7)}}
	prevHex := hex.EncodeToString(prev.Hash)
	run(cmd("advance", "0", hex.EncodeToString(id(0)), genesis, "1", prevHex, prior, "--empty"))
	priorHash, err := hex.DecodeString(prior)
	check(t, err)
	h := types.Header{ChainID: "dh-lab", Height: 2, LastBlockID: prev, AppHash: priorHash, ValidatorsHash: id(12), ProposerAddress: id(13)[:20], Time: time.Unix(1700000000, 0).UTC(), NextValidatorsHash: id(14)}
	h.Version.Block = version.BlockProtocol
	tip := types.BlockMeta{Header: h, BlockID: types.BlockID{Hash: h.Hash(), PartSetHeader: prev.PartSetHeader}}
	tipHex := hex.EncodeToString(tip.BlockID.Hash)
	preview := run(cmd("preview-next", "1", prevHex, prior, tipHex, "--empty"))
	_, rest, ok := strings.Cut(preview, "AppHash=")
	if !ok {
		t.Fatal(preview)
	}
	next, _, _ := strings.Cut(rest, ".")
	hash, err := hex.DecodeString(next)
	check(t, err)
	data := filepath.Join(root, "engine data")
	check(t, os.Mkdir(data, 0700))
	blocks, err := leveldb.OpenFile(filepath.Join(data, "blockstore.db"), nil)
	check(t, err)
	put(t, blocks, "blockStore", &store.BlockStoreState{Base: 1, Height: 2})
	put(t, blocks, "H:2", tip.ToProto())
	check(t, blocks.Close())
	states, err := leveldb.OpenFile(filepath.Join(data, "state.db"), nil)
	check(t, err)
	put(t, states, "stateKey", &state.State{ChainID: h.ChainID, InitialHeight: 1, LastBlockHeight: 1, LastBlockID: prev.ToProto(), AppHash: h.AppHash})
	put(t, states, "lastABCIResponseKey", &state.ABCIResponsesInfo{Height: 2, ResponseFinalizeBlock: &abci.ResponseFinalizeBlock{AppHash: hash}})
	check(t, states.Close())

	retry := func(dir string) *exec.Cmd {
		return cmd("abci-resume-db", "1", prevHex, prior, "2", tipHex, next, helper, dir)
	}
	if out, err := retry(root).Output(); err == nil || len(out) != 0 {
		t.Fatal("missing databases must not announce a port")
	}
	c := retry(data)
	pipe, err := c.StdoutPipe()
	check(t, err)
	var diagnostic bytes.Buffer
	c.Stderr = &diagnostic
	check(t, c.Start())
	line, err := bufio.NewReader(pipe).ReadString('\n')
	if err != nil {
		_ = c.Wait()
		t.Fatalf("no listener: %v %s", err, diagnostic.String())
	}
	addr, ok := strings.CutPrefix(strings.TrimSpace(line), "ABCI_SERVER ")
	if !ok || !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatal(line)
	}
	var streams []net.Conn
	for i := 0; i < 4; i++ {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		check(t, err)
		defer conn.Close()
		check(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		streams = append(streams, conn)
	}
	call := func(req *abci.Request) *abci.Response {
		check(t, abci.WriteMessage(req, streams[0]))
		var reply abci.Response
		check(t, abci.ReadMessage(streams[0], &reply))
		return &reply
	}
	result := call(abci.ToRequestFinalizeBlock(&abci.RequestFinalizeBlock{Hash: h.Hash(), Height: h.Height, Time: h.Time, NextValidatorsHash: h.NextValidatorsHash, ProposerAddress: h.ProposerAddress})).GetFinalizeBlock()
	if result == nil || !bytes.Equal(result.AppHash, hash) {
		t.Fatal("unexpected application hash")
	}
	if call(abci.ToRequestCommit()).GetCommit() == nil {
		t.Fatal("no commit")
	}
	for _, conn := range streams {
		check(t, conn.Close())
	}
	check(t, c.Wait())
	if got := run(retry(data)); !strings.HasPrefix(got, "DHAC lab engine-needs-saved-response height=2 ") {
		t.Fatal(got)
	}
	run(cmd("check-at", "2", tipHex, next))
	// Advance the engine state only. The previous head now exists only
	// in the tip header, so mismatched prior pins must still fail.
	states, err = leveldb.OpenFile(filepath.Join(data, "state.db"), nil)
	check(t, err)
	put(t, states, "stateKey", &state.State{ChainID: h.ChainID, InitialHeight: 1, LastBlockHeight: 2, LastBlockID: tip.BlockID.ToProto(), AppHash: hash})
	check(t, states.Close())
	if got := run(retry(data)); !strings.HasPrefix(got, "DHAC lab already-aligned height=2 ") {
		t.Fatal(got)
	}
	for _, pair := range [][2]string{{hex.EncodeToString(id(5)), prior}, {prevHex, genesis}} {
		bad := cmd("abci-resume-db", "1", pair[0], pair[1], "2", tipHex, next, helper, data)
		if out, err := bad.Output(); err == nil || len(out) != 0 {
			t.Fatal("incorrect predecessor accepted")
		}
	}
}
