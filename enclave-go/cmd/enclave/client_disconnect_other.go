//go:build !linux

package main

import (
	"errors"
	"io"
	"log"
)

func init() {
	// Non-Linux targets lack the poll/MSG_PEEK primitive used to detect a
	// buffered caller disappearing without consuming a pipelined next request.
	log.Printf("client disconnect detection is unavailable on this OS")
}

func peerConnected(io.Writer) (bool, error) {
	return false, errors.New("this OS cannot tell whether a client is connected")
}
