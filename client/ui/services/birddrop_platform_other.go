//go:build !android && !ios && !freebsd && !js && !windows

package services

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func revealUserFile(path string) error {
	return revealFile(path)
}

func downloadsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	fallback := filepath.Join(home, "Downloads")
	if runtime.GOOS != "linux" {
		return fallback
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "xdg-user-dir", "DOWNLOAD").Output()
	if err != nil {
		return fallback
	}
	// xdg-user-dir prints the home directory when DOWNLOAD is not configured.
	dir := strings.TrimSpace(string(out))
	if !filepath.IsAbs(dir) || filepath.Clean(dir) == filepath.Clean(home) {
		return fallback
	}
	return dir
}
