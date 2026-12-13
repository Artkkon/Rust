package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	pb "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

// Exact FilePVLastSignState emitted by the pinned v0.38 lab engine.
type signState struct {
	Height    int64  `json:"height,string"`
	Round     int32  `json:"round"`
	Step      int8   `json:"step"`
	Signature []byte `json:"signature"`
	SignBytes string `json:"signbytes"`
}

func verifySigner(data, chain, key string, vals *types.ValidatorSet, commit *types.Commit) (string, error) {
	if len(key) != 64 {
		return "", invalid
	}
	raw, err := hex.DecodeString(key)
	if err != nil {
		return "", invalid
	}
	path := filepath.Join(data, "priv_validator_state.json")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 4096 {
		return "", invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	buf, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || int64(len(buf)) != st.Size() {
		return "", invalid
	}
	var s signState
	if json.Unmarshal(buf, &s) != nil || s.Height != commit.Height || s.Round != commit.Round ||
		s.Step != 3 || len(s.Signature) != 64 || s.SignBytes != strings.ToUpper(s.SignBytes) {
		return "", invalid
	}
	encoded, err := json.MarshalIndent(s, "", "  ")
	if err != nil || !bytes.Equal(encoded, buf) {
		return "", invalid
	}
	msg, err := hex.DecodeString(s.SignBytes)
	if err != nil {
		return "", invalid
	}
	for i, v := range vals.Validators {
		if !bytes.Equal(raw, v.PubKey.Bytes()) {
			continue
		}
		if !v.PubKey.VerifySignature(msg, s.Signature) {
			return "", invalid
		}
		// A seen commit can reach quorum before collecting this validator's
		// own vote. Reconstruct the canonical bytes even in that case.
		size, n := binary.Uvarint(msg)
		var vote pb.CanonicalVote
		if n <= 0 || size != uint64(len(msg)-n) || vote.Unmarshal(msg[n:]) != nil {
			return "", invalid
		}
		expected := &pb.Vote{Type: pb.PrecommitType, Height: commit.Height, Round: commit.Round, BlockID: commit.BlockID.ToProto(), Timestamp: vote.Timestamp}
		if !bytes.Equal(types.VoteSignBytes(chain, expected), msg) {
			return "", invalid
		}
		sig := commit.Signatures[i]
		if sig.BlockIDFlag != types.BlockIDFlagAbsent && (sig.BlockIDFlag != types.BlockIDFlagCommit ||
			!bytes.Equal(sig.Signature, s.Signature) || !bytes.Equal(commit.VoteSignBytes(chain, int32(i)), msg)) {
			return "", invalid
		}
		return fmt.Sprintf("DHSIGN1 height=%d block=%x key=%x state=%x\n", commit.Height, []byte(commit.BlockID.Hash), raw, sha256.Sum256(buf)), nil
	}
	return "", invalid
}
