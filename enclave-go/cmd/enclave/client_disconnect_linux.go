//go:build linux

package main

import (
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

var errNoClientSocket = errors.New("no client socket to look at")

// peerConnected asks the kernel. It does not wait, and MSG_PEEK leaves the bytes
// of a next request on the connection.
func peerConnected(writer io.Writer) (bool, error) {
	conn, ok := clientSyscallConn(writer)
	if !ok {
		return false, errNoClientSocket
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false, err
	}
	connected, failure := false, errNoClientSocket
	if err := raw.Control(func(fd uintptr) {
		// A file descriptor never exceeds int32 on Linux, but narrow only after
		// proving it: a silent wraparound would poll the wrong descriptor.
		if fd <= math.MaxInt32 {
			connected, failure = socketConnected(int(fd))
		}
	}); err != nil {
		return false, err
	}
	return connected, failure
}

func socketConnected(fd int) (bool, error) {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}}
	for {
		_, err := unix.Poll(poll, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		break
	}
	events := poll[0].Revents
	if events&unix.POLLNVAL != 0 {
		return false, errNoClientSocket
	}
	if events&(unix.POLLERR|unix.POLLHUP|unix.POLLRDHUP) != 0 {
		return false, nil
	}
	if events&unix.POLLIN != 0 {
		var peek [1]byte
		if n, _, err := unix.Recvfrom(fd, peek[:], unix.MSG_PEEK|unix.MSG_DONTWAIT); err == nil && n == 0 {
			return false, nil
		}
	}
	return true, nil
}

func clientSyscallConn(writer io.Writer) (syscall.Conn, bool) {
	current := writer
	for range 8 {
		switch conn := current.(type) {
		case syscall.Conn:
			return conn, true
		case *responseStatsConn:
			current = conn.Conn
		case *tls.Conn:
			current = conn.NetConn()
		case interface{ NetConn() net.Conn }:
			current = conn.NetConn()
		default:
			return nil, false
		}
	}
	return nil, false
}
