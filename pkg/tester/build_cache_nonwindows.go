//go:build !windows

package tester

import (
	"fmt"
	"os"
)

func writeCacheTemp(dir string, digest, image []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return "", fmt.Errorf("create private cache file: %w", err)
	}
	writeErr := writeCacheImage(tmp, digest, image)
	return closedCacheImage(tmp.Name(), writeErr, tmp.Close())
}

func publishCacheFile(from, to string) error { return os.Rename(from, to) }
