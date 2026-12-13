package main

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	ed "github.com/cometbft/cometbft/crypto/ed25519"
	store "github.com/cometbft/cometbft/proto/tendermint/store"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
	"github.com/syndtr/goleveldb/leveldb"
)

func signedHead(t *testing.T, mode string) []string {
	return headFixture(t, mode, false)
}

func headFixture(t *testing.T, mode string, offline bool) []string {
	t.Helper()
	root := t.TempDir()
	args := []string{root, "dh-lab", "2", fmt.Sprintf("%x", id(7)), fmt.Sprintf("%x", id(8))}
	keys := map[string]ed.PrivKey{}
	for i := 0; i < 5; i++ {
		k := ed.GenPrivKey()
		keys[string(k.PubKey().Address())] = k
		args = append(args, fmt.Sprintf("%x", k.PubKey().Bytes()))
	}
	vals, err := fixedSet(args[5:])
	check(t, err)
	parts := types.PartSetHeader{Total: 1, Hash: id(6)}
	h := types.Header{ChainID: args[1], Height: 3, Time: time.Unix(1800000000, 0).UTC(),
		LastBlockID: types.BlockID{Hash: id(7), PartSetHeader: parts}, AppHash: id(8),
		ValidatorsHash: vals.Hash(), NextValidatorsHash: vals.Hash(), ProposerAddress: vals.Validators[0].Address}
	h.Version.Block = version.BlockProtocol
	if mode == "rotation" {
		h.NextValidatorsHash = id(1)
	}
	meta := types.BlockMeta{Header: h, BlockID: types.BlockID{Hash: h.Hash(), PartSetHeader: parts}}
	c := types.Commit{Height: 3, Round: 2, BlockID: meta.BlockID, Signatures: make([]types.CommitSig, 5)}
	chain := args[1]
	if mode == "domain" {
		chain = "another"
	}
	for i, v := range vals.Validators {
		sig := types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: h.Time}
		if i == 1 && mode == "offline" || i == 4 && (mode == "four" || mode == "three" || mode == "nil") || i == 3 && mode == "three" {
			c.Signatures[i] = types.NewCommitSigAbsent()
			continue
		}
		if i == 3 && mode == "nil" {
			sig.BlockIDFlag = types.BlockIDFlagNil
		}
		c.Signatures[i] = sig
		c.Signatures[i].Signature, err = keys[string(v.Address)].Sign(c.VoteSignBytes(chain, int32(i)))
		check(t, err)
	}
	switch mode {
	case "corrupt":
		c.Signatures[4].Signature[0] ^= 1
	case "duplicate":
		c.Signatures[4] = c.Signatures[0]
	case "round":
		c.Round++
	case "header":
		meta.Header.DataHash = id(12)
	case "parts":
		c.BlockID.PartSetHeader.Hash = id(11)
	}
	db, err := leveldb.OpenFile(filepath.Join(root, "blockstore.db"), nil)
	check(t, err)
	put(t, db, "H:3", meta.ToProto())
	if mode != "missing" {
		put(t, db, "SC:3", c.ToProto())
	}
	check(t, db.Close())
	if offline {
		for i, v := range vals.Validators {
			args[5+i] = fmt.Sprintf("%x", v.PubKey.Bytes())
		}
		args[6], args[9] = args[9], args[6]
		args = append(args, fmt.Sprintf("%x", []byte(meta.BlockID.Hash)))
	}
	return args
}

func TestVerifyHeadQuorum(t *testing.T) {
	for _, mode := range []string{"four", "five", "three", "nil", "corrupt", "duplicate", "domain", "rotation", "round", "header", "parts", "missing"} {
		t.Run(mode, func(t *testing.T) {
			args := signedHead(t, mode)
			before := digest(t, args[0])
			out, err := verifyHead(args)
			if mode == "four" || mode == "five" {
				check(t, err)
				vals, e := fixedSet(args[5:])
				check(t, e)
				want := fmt.Sprintf("DHHEAD1 height=2 block=%s app=%s signed-height=3 validators=%x\n", args[3], args[4], vals.Hash())
				if out != want {
					t.Fatalf("unexpected report %q", out)
				}
			} else if err == nil || out != "" {
				t.Fatal("unexpected success")
			}
			if !reflect.DeepEqual(before, digest(t, args[0])) {
				t.Fatal("store changed")
			}
		})
	}
}

func TestVerifyHeadPins(t *testing.T) {
	args := signedHead(t, "four")
	args[5], args[6] = args[6], args[5]
	_, err := verifyHead(args)
	check(t, err)
	for _, tc := range []struct {
		index int
		value string
	}{
		{1, "different"}, {2, "1"}, {2, "3"}, {2, "02"}, {2, "9223372036854775807"},
		{3, args[4]}, {4, args[3]}, {5, args[6]}, {5, fmt.Sprintf("%x", id(0))},
		{5, fmt.Sprintf("%x", ed.GenPrivKey().PubKey().Bytes())},
	} {
		bad := append([]string(nil), args...)
		bad[tc.index] = tc.value
		if out, e := verifyHead(bad); e == nil || out != "" {
			t.Fatalf("accepted modified pin %d", tc.index)
		}
	}
}

func TestOfflineHead(t *testing.T) {
	args := headFixture(t, "offline", true)
	out, err := verifyHeadMode(args, true)
	check(t, err)
	vals, err := fixedSet(args[5:10])
	check(t, err)
	if out != fmt.Sprintf("DHFOUR1 height=2 block=%s app=%s signed-height=3 successor=%s absent=%s validators=%x\n", args[3], args[4], args[10], args[9], vals.Hash()) {
		t.Fatal(out)
	}
	rejectOffline := func(a []string) {
		if report, e := verifyHeadMode(a, true); e == nil || report != "" {
			t.Fatal("unexpected proof")
		}
	}
	rejectOffline(args[:10])
	args[5], args[9] = args[9], args[5]
	rejectOffline(args)
	args[5], args[9] = args[9], args[5]
	args[10] = args[3]
	rejectOffline(args)
	for _, mode := range []string{"five", "three", "nil", "four", "corrupt"} {
		rejectOffline(headFixture(t, mode, true))
	}
}

func TestPinnedTip(t *testing.T) {
	for _, mode := range []string{"five", "offline"} {
		t.Run(mode, func(t *testing.T) {
			args := append(headFixture(t, mode, true), "3")
			policy := headPolicy{tip: true, offline: mode == "offline"}
			reject := func(a []string) {
				t.Helper()
				if out, err := checkHead(a, policy); err == nil || out != "" {
					t.Fatalf("unexpected success %q", out)
				}
			}
			setIndex := func(base, height int64) {
				t.Helper()
				db, err := leveldb.OpenFile(filepath.Join(args[0], "blockstore.db"), nil)
				check(t, err)
				put(t, db, "blockStore", &store.BlockStoreState{Base: base, Height: height})
				check(t, db.Close())
			}
			reject(args) // a valid commit without a blockstore index
			setIndex(1, 3)
			before := digest(t, args[0])
			out, err := checkHead(args, policy)
			check(t, err)
			vals, err := fixedSet(args[5:10])
			check(t, err)
			tag, absent := "DHTIP1", ""
			if policy.offline {
				tag, absent = "DHFOURTIP1", " absent="+args[9]
			}
			want := fmt.Sprintf("%s height=2 block=%s app=%s signed-height=3 successor=%s%s validators=%x\n", tag, args[3], args[4], args[10], absent, vals.Hash())
			if out != want {
				t.Fatal(out)
			}
			reject(args[:11])
			reject(append(append([]string{}, args...), "extra"))
			for _, pin := range []string{"2", "4", "03", "-1", "9223372036854775808"} {
				bad := append([]string{}, args...)
				bad[11] = pin
				reject(bad)
			}
			wrong := append([]string{}, args...)
			wrong[10] = args[3]
			reject(wrong)
			if !reflect.DeepEqual(before, digest(t, args[0])) {
				t.Fatal("store changed")
			}
			for _, index := range [][2]int64{{0, 3}, {4, 3}, {1, 2}, {1, 4}} {
				setIndex(index[0], index[1])
				reject(args)
			}
			// The identical signed header remains valid for historical audit.
			_, err = verifyHead(args[:10])
			check(t, err)
		})
	}
}
