package state

import (
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

func renameExclusive(fd int, from, to string) error {
	return exclusiveRenameError(unix.Renameat2(fd, from, fd, to, unix.RENAME_NOREPLACE))
}

func exclusiveRenameError(err error) error {
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) {
		return PathError("State storage requires atomic no-replace rename support. Choose storage supporting atomic no-replace publication.")
	}
	return err
}

func chmodDirectoryHandle(file *os.File) error {
	err := unix.Fchmodat(int(file.Fd()), "", 0700, unix.AT_EMPTY_PATH)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		// Older kernels lack fchmodat2. procfs resolves this pinned O_PATH handle,
		// independent of entry names and directory read/search permission. Absence
		// of procfs fails closed; the caller removes only its verified new entry.
		return unix.Chmod("/proc/self/fd/"+strconv.FormatUint(uint64(file.Fd()), 10), 0700)
	}
	return err
}
