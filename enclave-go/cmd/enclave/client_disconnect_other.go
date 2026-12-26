//go:build !linux

package main

import (
	"context"
	"io"
	"log"
)

func init() {
	// Non-Linux targets lack the poll/MSG_PEEK primitive used to detect a
	// buffered caller disappearing without consuming a pipelined next request.
	log.Printf("client disconnect detection is unavailable on this OS")
}

func clientDisconnect(context.Context, io.Writer) <-chan struct{} { return nil }

func canWatchClient(io.Writer) bool { return false }
