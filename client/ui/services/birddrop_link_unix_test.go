//go:build !windows && !android && !ios && !freebsd && !js

package services

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBirdDropLinkZipSkipsFIFOAndPathLikeNames(t *testing.T) {
	h := newLinkHarness(t, true)
	h.noPIN(t)
	shared := filepath.Join(t.TempDir(), "shared")
	require.NoError(t, os.Mkdir(shared, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(shared, "ok.txt"), []byte("ok"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(shared, `..\..\evil.txt`), []byte("x"), 0o644))
	require.NoError(t, syscall.Mkfifo(filepath.Join(shared, "pipe"), 0o644))
	_, err := h.link.Share(context.Background(), shared)
	require.NoError(t, err)

	names := make(chan []string, 1)
	go func() { names <- h.zipNames(t) }()
	select {
	case got := <-names:
		assert.Equal(t, []string{"shared/ok.txt"}, got, "only the regular file with a plain name is sent")
	case <-time.After(5 * time.Second):
		t.Fatal("the download hung on the FIFO")
	}
}

func TestOpenRegularRefusesFIFO(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o644))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()
	_, _, err = openRegular(root, "pipe")
	assert.ErrorIs(t, err, errNotRegular, "a FIFO opens without blocking and is refused")
}
