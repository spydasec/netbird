package storage

import "golang.org/x/sys/windows"

func (s *Store) FreeBytes() (uint64, error) {
	dir, err := windows.UTF16PtrFromString(s.recordingsDir)
	if err != nil {
		return 0, err
	}
	var free uint64
	if err := windows.GetDiskFreeSpaceEx(dir, &free, nil, nil); err != nil {
		return 0, err
	}
	return free, nil
}
