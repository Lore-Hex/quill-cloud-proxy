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
	var connected bool
	var failure error
	if err := raw.Control(func(fd uintptr) { connected, failure = socketConnected(fd) }); err != nil {
		return false, err
	}
	return connected, failure
}

func socketConnected(fd uintptr) (bool, error) {
	// A file descriptor never exceeds int32 on Linux, but narrow only after
	// proving it: a silent wraparound would poll the wrong descriptor.
	if fd > math.MaxInt32 {
		return false, errNoClientSocket
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
	if _, err := again(func() (int, error) { return unix.Poll(poll, 0) }); err != nil {
		return false, err
	}
	events := poll[0].Revents
	if events&unix.POLLNVAL != 0 {
		return false, errNoClientSocket
	}
	if events&(unix.POLLERR|unix.POLLHUP|unix.POLLRDHUP) != 0 {
		return false, nil
	}
	var next [1]byte
	n, err := again(func() (int, error) {
		n, _, err := unix.Recvfrom(int(fd), next[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		return n, err
	})
	if errors.Is(err, unix.EAGAIN) {
		return true, nil
	}
	return n > 0, err
}

// again repeats a call that a signal interrupted.
func again(call func() (int, error)) (int, error) {
	for {
		if n, err := call(); !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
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
