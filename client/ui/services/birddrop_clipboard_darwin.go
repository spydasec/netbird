//go:build darwin && !ios

package services

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework AppKit

#import <AppKit/AppKit.h>
#include <stdlib.h>
#include <string.h>

// nbCopiedFilePaths returns the file URLs on the general pasteboard as
// newline-separated paths, or NULL when there are none. The caller frees it.
static char *nbCopiedFilePaths(void) {
	@autoreleasepool {
		NSArray<NSURL *> *urls = [[NSPasteboard generalPasteboard]
			readObjectsForClasses:@[ [NSURL class] ]
			options:@{ NSPasteboardURLReadingFileURLsOnlyKey : @YES }];
		NSMutableArray<NSString *> *paths = [NSMutableArray array];
		for (NSURL *url in urls) {
			NSString *path = url.path;
			// A newline would split one path into two on the Go side.
			if (path.length > 0 && [path rangeOfString:@"\n"].location == NSNotFound) {
				[paths addObject:path];
			}
		}
		if (paths.count == 0) {
			return NULL;
		}
		return strdup([[paths componentsJoinedByString:@"\n"] UTF8String]);
	}
}
*/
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
