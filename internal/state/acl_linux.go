package state

import (
	"golang.org/x/sys/unix"
	"os"
)

const directoryHandleFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// Linux POSIX access ACL grants are bounded by the checked group mode mask;
// newly opened private files/directories still require exact 0600/0700 modes.
func checkFileACL(_ *os.File, _ bool) error { return nil }
func checkDirACL(_ *os.Root, _ bool) error  { return nil }
