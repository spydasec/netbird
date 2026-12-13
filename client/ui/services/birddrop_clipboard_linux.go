//go:build linux && !android

package services

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

var copiedFilesTypes = []string{"text/uri-list", "x-special/gnome-copied-files"}

type clipboardReader struct {
	listTypes []string
	readType  func(mime string) []string
}

func clipboardReaders() []clipboardReader {
	wayland := clipboardReader{
		listTypes: []string{"wl-paste", "--list-types"},
		readType:  func(mime string) []string { return []string{"wl-paste", "--no-newline", "--type", mime} },
	}
	x11 := clipboardReader{
		listTypes: []string{"xclip", "-selection", "clipboard", "-target", "TARGETS", "-out"},
		readType: func(mime string) []string {
			return []string{"xclip", "-selection", "clipboard", "-target", mime, "-out"}
		},
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		return []clipboardReader{wayland, x11}
	}
	return []clipboardReader{x11, wayland}
}

func readClipboardPaths(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	for _, r := range clipboardReaders() {
		types, err := runClipboardTool(ctx, r.listTypes)
		if err != nil {
			continue
		}
		for _, mime := range copiedFilesTypes {
			if !hasLine(types, mime) {
				continue
			}
			out, err := runClipboardTool(ctx, r.readType(mime))
			if err != nil {
				return nil, err
			}
			return parseCopiedFiles(out), nil
		}
		return nil, nil
	}
	return nil, nil
}

func runClipboardTool(ctx context.Context, argv []string) (string, error) {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return "", err
	}
	out, err := exec.CommandContext(ctx, path, argv[1:]...).Output()
	return string(out), err
}

func hasLine(text, want string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}
