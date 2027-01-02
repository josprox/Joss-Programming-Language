package analyzer

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

// QueryCache stores pure, content-addressed analysis query entries inspired by
// Blood's Stage<R> model. Keys are length-framed SHA-256 digests over unit
// contents, dependency interface hashes, target, and build flags—never stat
// timestamps.
type QueryCache struct {
	Dir string
}

// QueryCacheKey holds the inputs that uniquely identify a cached unit query.
type QueryCacheKey struct {
	Domain            string
	UnitPath          string
	UnitContentHash   [32]byte
	DepsInterfaceHash [32]byte
	TargetOS          string
	TargetArch        string
	BuildFlags        []string
}

// Digest returns a length-framed 256-bit SHA-256 key so field boundaries can
// never collide across concatenations.
func (k QueryCacheKey) Digest() string {
	h := sha256.New()
	writeFramed := func(s string) {
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(s)))
		h.Write(lenBuf[:])
		h.Write([]byte(s))
	}
	writeFramed("joss-query-cache-v1")
	writeFramed(k.Domain)
	writeFramed(k.UnitPath)
	h.Write(k.UnitContentHash[:])
	h.Write(k.DepsInterfaceHash[:])
	writeFramed(k.TargetOS)
	writeFramed(k.TargetArch)
	sortedFlags := make([]string, len(k.BuildFlags))
	copy(sortedFlags, k.BuildFlags)
	sort.Strings(sortedFlags)
	var countBuf [4]byte
	binary.LittleEndian.PutUint32(countBuf[:], uint32(len(sortedFlags)))
	h.Write(countBuf[:])
	for _, f := range sortedFlags {
		writeFramed(f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func HashQueryBytes(data []byte) [32]byte {
	return sha256.Sum256(data)
}

func QueryCacheDisabled() bool {
	return os.Getenv("JOSS_NO_BUILD_CACHE") == "1"
}

func (c *QueryCache) entryPath(key QueryCacheKey) string {
	d := key.Digest()
	return filepath.Join(c.Dir, d[:2], d+".json")
}

// Get reads a cached JSON value. Returns (false, nil) on miss, corruption, or
// when JOSS_NO_BUILD_CACHE=1.
func (c *QueryCache) Get(key QueryCacheKey, out any) bool {
	if c == nil || c.Dir == "" || QueryCacheDisabled() {
		return false
	}
	data, err := os.ReadFile(c.entryPath(key))
	if err != nil {
		return false
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false
	}
	return true
}

// Put writes a cached JSON value atomically (write-temp + rename). No-op when
// JOSS_NO_BUILD_CACHE=1.
func (c *QueryCache) Put(key QueryCacheKey, val any) error {
	if c == nil || c.Dir == "" || QueryCacheDisabled() {
		return nil
	}
	data, err := json.Marshal(val)
	if err != nil {
		return err
	}
	target := c.entryPath(key)
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".qc-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
