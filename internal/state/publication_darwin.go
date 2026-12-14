package state

import (
	"os"

	"golang.org/x/sys/unix"
)

func renameExclusive(fd int, from, to string) error {
	return unix.RenameatxNp(fd, from, fd, to, unix.RENAME_EXCL)
}

func chmodDirectoryHandle(file *os.File) error {
	return unix.Fchmod(int(file.Fd()), 0700)
}
