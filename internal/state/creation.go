package state

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Canonical names only become visible after their permissions and metadata are
// durable. Interrupted stages are non-authoritative; only our own stage is removed.
func stageDirectory(parent *os.File, name string) (*os.File, bool, error) {
	fd := int(parent.Fd())
	open := func(entry string) (*os.File, error) {
		childFD, err := unix.Openat(fd, entry, directoryHandleFlags, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(childFD), entry), nil
	}
	if child, err := open(name); !errors.Is(err, fs.ErrNotExist) {
		return child, false, err
	}
	stage := ".latchlane-dir-" + hex.EncodeToString(randomSuffix())
	if err := unix.Mkdirat(fd, stage, 0700); err != nil {
		return nil, false, err
	}
	child, err := open(stage)
	if err != nil {
		return nil, false, err
	}
	defer func() { removeNewDir(parent, stage, child); _ = child.Close() }()
	info, err := child.Stat()
	if err != nil {
		return nil, false, err
	}
	var entry unix.Stat_t
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || unix.Fstatat(fd, stage, &entry, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		uint64(entry.Dev) != uint64(stat.Dev) || entry.Ino != stat.Ino || entry.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, false, errACL
	}
	if err := normalizeNewDirFile(child, info); err != nil {
		return nil, false, err
	}
	read, err := openDirectoryRead(child)
	if err != nil {
		return nil, false, err
	}
	err = read.Sync()
	_ = read.Close()
	if err != nil {
		return nil, false, err
	}
	err = renameExclusive(fd, stage, name)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, false, err
	}
	created := err == nil
	winner, err := open(name)
	return winner, created, err
}

func openStateLock(root *os.Root, parent *os.File) (*os.File, error) {
	if _, err := root.Lstat(".lock"); errors.Is(err, fs.ErrNotExist) {
		stage := ".latchlane-lock-" + hex.EncodeToString(randomSuffix())
		file, err := root.OpenFile(stage, os.O_RDWR|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, err
		}
		defer func() { removeNewFile(root, stage, file); _ = file.Close() }()
		if err := normalizeNewFile(root, stage, file); err != nil {
			return nil, err
		}
		if err := file.Sync(); err != nil {
			return nil, err
		}
		if err := renameExclusive(int(parent.Fd()), stage, ".lock"); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	// Inspect shape and permissions before a permission-dependent RDWR open.
	// The winner is never replaced, normalized, or locked through a stage handle.
	if err := inspect(root, ".lock"); err != nil {
		return nil, err
	}
	info, err := root.Lstat(".lock")
	if err != nil {
		return nil, err
	}
	file, err := root.OpenFile(".lock", os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) || !safe(actual, false) {
		_ = file.Close()
		return nil, errACL
	}
	return file, nil
}
