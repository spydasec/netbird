//go:build !android && !ios && !freebsd && !js

package services

import (
	"net/url"
	"path/filepath"
	"strings"
)

// parseCopiedFiles turns a text/uri-list or x-special/gnome-copied-files
// payload into local paths.
func parseCopiedFiles(data string) []string {
	var paths []string
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "copy" || line == "cut" {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.Scheme != "file" {
			continue
		}
		if u.Host != "" && u.Host != "localhost" {
			continue
		}
		if !filepath.IsAbs(u.Path) {
			continue
		}
		paths = append(paths, filepath.Clean(u.Path))
	}
	return paths
}
