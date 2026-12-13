//go:build !android && !ios && !freebsd && !js && !linux && !darwin && !windows

package services

import "context"

func readClipboardPaths(context.Context) ([]string, error) {
	return nil, nil
}
