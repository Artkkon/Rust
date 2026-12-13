package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	ed "github.com/cometbft/cometbft/crypto/ed25519"
	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

func TestSignerFence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "priv_validator_state.json")
	signer := ed.GenPrivKey()
	key := fmt.Sprintf("%x", signer.PubKey().Bytes())
	keys := []string{key}
	for len(keys) < 5 {
		keys = append(keys, fmt.Sprintf("%x", ed.GenPrivKey().PubKey().Bytes()))
	}
	vals, err := fixedSet(keys)
	check(t, err)
	idx, _ := vals.GetByAddress(signer.PubKey().Address())
	commit := &types.Commit{Height: 3, Round: 2, BlockID: types.BlockID{Hash: id(7), PartSetHeader: types.PartSetHeader{Total: 1, Hash: id(8)}}, Signatures: make([]types.CommitSig, 5)}
	commit.Signatures[idx] = types.NewCommitSigAbsent()
	vote := pb.Vote{Type: pb.PrecommitType, Height: 3, Round: 2, BlockID: commit.BlockID.ToProto(), Timestamp: time.Unix(1800000000, 0).UTC()}
	sign := func(chain string, v pb.Vote) signState {
		msg := types.VoteSignBytes(chain, &v)
		sig, err := signer.Sign(msg)
		check(t, err)
		return signState{Height: v.Height, Round: v.Round, Step: 3, Signature: sig, SignBytes: fmt.Sprintf("%X", msg)}
	}
	encode := func(s signState) []byte { b, e := json.MarshalIndent(s, "", "  "); check(t, e); return b }
	good := sign("lab", vote)
	raw := encode(good)
	want := fmt.Sprintf("DHSIGN1 height=3 block=%x key=%s state=%x\n", []byte(commit.BlockID.Hash), key, sha256.Sum256(raw))
	verify := func(k string, data []byte, ok bool) {
		t.Helper()
		check(t, os.WriteFile(path, data, 0600))
		out, e := verifySigner(dir, "lab", k, vals, commit)
		if ok && (e != nil || out != want) || !ok && (e == nil || out != "") {
			t.Fatalf("unexpected signer result: %v %q", e, out)
		}
		after, err := os.ReadFile(path)
		check(t, err)
		if !bytes.Equal(data, after) {
			t.Fatal("state was modified")
		}
	}
	verify(key, raw, true)
	verify(keys[1], raw, false)
	// All of these alternate votes have valid signatures by the same key.
	old := vote
	old.Height--
	rolled := sign("lab", old)
	verify(key, encode(rolled), false)
	rolled.Height = 3
	verify(key, encode(rolled), false)
	for _, change := range []func(*pb.Vote){
		func(v *pb.Vote) { v.Round-- },
		func(v *pb.Vote) { v.Height++ },
		func(v *pb.Vote) { v.Type = pb.PrevoteType },
		func(v *pb.Vote) { v.BlockID.Hash = id(9) },
		func(v *pb.Vote) { v.BlockID.PartSetHeader.Hash = id(6) },
	} {
		v := vote
		change(&v)
		verify(key, encode(sign("lab", v)), false)
	}
	verify(key, encode(sign("other", vote)), false)
	wrong := good
	wrong.Step = 2
	verify(key, encode(wrong), false)
	for _, bad := range [][]byte{raw[:20], bytes.Repeat([]byte{1}, 4097), append([]byte("{\"step\":3,"), raw[1:]...)} {
		verify(key, bad, false)
	}
	commit.Signatures[idx] = types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, Timestamp: vote.Timestamp, ValidatorAddress: signer.PubKey().Address(), Signature: good.Signature}
	verify(key, raw, true)
	vote.Timestamp = vote.Timestamp.Add(time.Second)
	verify(key, encode(sign("lab", vote)), false)
}
