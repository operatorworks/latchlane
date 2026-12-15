package qr

import "golang.org/x/sys/unix"

func terminalReadable(fd int) (bool, error) {
	return terminalReady(fd, unix.POLLIN)
}

func terminalWritable(fd int) (bool, error) {
	return terminalReady(fd, unix.POLLOUT)
}

func terminalReady(fd int, event int16) (bool, error) {
	if fd < 0 || int64(fd) > 1<<31-1 {
		return false, unix.EINVAL
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: event}}
	_, err := unix.Poll(fds, 50)
	if err != nil {
		return false, err
	}
	if fds[0].Revents&(unix.POLLNVAL|unix.POLLERR|unix.POLLHUP) != 0 {
		return false, unix.EIO
	}
	return fds[0].Revents&event != 0, nil
}
