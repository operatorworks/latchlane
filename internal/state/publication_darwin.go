package state

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func renameExclusive(fd int, from, to string) error {
	return exclusiveRenameError(unix.RenameatxNp(fd, from, fd, to, unix.RENAME_EXCL))
}

func exclusiveRenameError(err error) error {
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		return PathError("State storage requires atomic no-replace rename support. Choose storage supporting atomic no-replace publication.")
	}
	return err
}

func chmodDirectoryHandle(file *os.File) error {
	return unix.Fchmod(int(file.Fd()), 0700)
}
