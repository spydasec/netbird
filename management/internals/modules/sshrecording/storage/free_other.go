//go:build !linux && !darwin && !freebsd && !windows

package storage

import "math"

func (s *Store) FreeBytes() (uint64, error) {
	return math.MaxUint64, nil
}
