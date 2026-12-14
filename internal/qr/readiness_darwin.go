package qr

import "golang.org/x/sys/unix"

func terminalReadable(fd int) (bool, error) {
	return terminalReady(fd, false)
}

func terminalWritable(fd int) (bool, error) {
	return terminalReady(fd, true)
}

func terminalReady(fd int, write bool) (bool, error) {
	var ready, exceptional unix.FdSet
	if fd < 0 || fd >= len(ready.Bits)*32 {
		return false, unix.EINVAL
	}
	ready.Set(fd)
	exceptional.Set(fd)
	timeout := unix.Timeval{Usec: 50000}
	var n int
	var err error
	if write {
		n, err = unix.Select(fd+1, nil, &ready, &exceptional, &timeout)
	} else {
		n, err = unix.Select(fd+1, &ready, nil, &exceptional, &timeout)
	}
	if err != nil {
		return false, err
	}
	if exceptional.IsSet(fd) {
		return false, unix.EIO
	}
	return n > 0 && ready.IsSet(fd), nil
}
