//go:build darwin && !ios

package services

import "C"

import (
	"context"
	"strings"
	"unsafe"
)

// readClipboardPaths returns the files and folders copied in Finder.
func readClipboardPaths(_ context.Context) ([]string, error) {
	cs := C.nbCopiedFilePaths()
	if cs == nil {
		return nil, nil
	}
	defer C.free(unsafe.Pointer(cs))

	var paths []string
	for _, p := range strings.Split(C.GoString(cs), "\n") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}
