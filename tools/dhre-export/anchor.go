package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// The directory is private, trusted and outside all engine homes.
// Its checksum detects damage, not malicious replacement of local files.
type tipAnchor struct {
	Chain, Roster         [32]byte
	Height                int64
	Block, App, Successor [32]byte
}

func (a tipAnchor) follows(old tipAnchor) bool {
	return a.Chain == old.Chain && a.Roster == old.Roster &&
		a.Height == old.Height+1 && a.Block == old.Successor
}

const anchorMagic = "DHA1"

func readAnchor(path string) (tipAnchor, error) {
	var a tipAnchor
	n := len(anchorMagic) + binary.Size(a)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != int64(n+sha256.Size) {
		return a, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return a, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(n+sha256.Size+1)))
	if err != nil || len(data) != n+sha256.Size || !bytes.HasPrefix(data, []byte(anchorMagic)) {
		return a, invalid
	}
	sum := sha256.Sum256(data[:n])
	if !bytes.Equal(sum[:], data[n:]) || binary.Read(bytes.NewReader(data[len(anchorMagic):n]), binary.BigEndian, &a) != nil || a.Height < 1 {
		return a, invalid
	}
	return a, nil
}

func publishAnchor(root, path string, a tipAnchor) error {
	buf := bytes.NewBufferString(anchorMagic)
	if err := binary.Write(buf, binary.BigEndian, a); err != nil {
		return err
	}
	sum := sha256.Sum256(buf.Bytes())
	buf.Write(sum[:])
	f, err := os.CreateTemp(root, "pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(buf.Bytes())
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return invalid
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(root)
		if err != nil {
			return err
		}
		defer dir.Close()
		if err = dir.Sync(); err != nil {
			return err
		}
	}
	got, err := readAnchor(path)
	if err != nil || got != a {
		return invalid
	}
	return nil
}

// Lock before verifying so concurrent writers cannot both advance from
// the same predecessor. A crash may leave a lock. Never break it here.
func anchoredHead(mode string, args []string) (out string, resultErr error) {
	if len(args) != 13 || !filepath.IsAbs(args[0]) {
		return "", invalid
	}
	root, pins := filepath.Clean(args[0]), args[1:]
	init := mode == "--init-tip-anchor"
	if init {
		// Validate first so a malformed proof cannot claim a fresh path.
		if _, err := checkHead(pins, headPolicy{tip: true}); err != nil {
			return "", err
		}
		if err := os.Mkdir(root, 0700); err != nil {
			return "", err
		}
	}
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() {
		return "", invalid
	}
	lock := filepath.Join(root, "writer.lock")
	if err = os.Mkdir(lock, 0700); err != nil {
		return "", err
	}
	defer func() {
		if e := os.Remove(lock); e != nil {
			out, resultErr = "", e
		}
	}()
	report, err := checkHead(pins, headPolicy{tip: true})
	if err != nil {
		return "", err
	}
	vals, err := fixedSet(pins[5:10])
	if err != nil {
		return "", err
	}
	a := tipAnchor{Chain: sha256.Sum256([]byte(pins[1])), Roster: [32]byte(vals.Hash())}
	a.Height, err = strconv.ParseInt(pins[2], 10, 64)
	if err != nil {
		return "", invalid
	}
	// checkHead has already validated each 32-byte input.
	for i, field := range map[int]*[32]byte{3: &a.Block, 4: &a.App, 10: &a.Successor} {
		if _, e := hex.Decode(field[:], []byte(pins[i])); e != nil {
			return "", invalid
		}
	}
	path := filepath.Join(root, "head.bin")
	if !init {
		old, err := readAnchor(path)
		if err != nil {
			return "", invalid
		}
		switch mode {
		case "--check-tip-anchor":
			if old != a {
				return "", invalid
			}
			return strings.Replace(report, "DHTIP1 ", "DHACHECK1 ", 1), nil
		case "--advance-tip-anchor":
			if !a.follows(old) {
				return "", invalid
			}
		default:
			return "", invalid
		}
	}
	if err := publishAnchor(root, path, a); err != nil {
		return "", err
	}
	return strings.Replace(report, "DHTIP1 ", "DHASAVE1 ", 1), nil
}
