package qr

import "golang.org/x/sys/unix"

func terminalReadable(fd int) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	_, err := unix.Poll(fds, 50)
	if err != nil {
		return false, err
	}
	if fds[0].Revents&(unix.POLLNVAL|unix.POLLERR|unix.POLLHUP) != 0 {
		return false, unix.EIO
	}
	return fds[0].Revents&unix.POLLIN != 0, nil
}
