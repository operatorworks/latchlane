package qr

import "golang.org/x/sys/unix"

func terminalReadable(fd int) (bool, error) {
	var read unix.FdSet
	if fd < 0 || fd >= len(read.Bits)*32 {
		return false, unix.EINVAL
	}
	read.Set(fd)
	timeout := unix.Timeval{Usec: 50000}
	n, err := unix.Select(fd+1, &read, nil, nil, &timeout)
	return n > 0 && read.IsSet(fd), err
}
