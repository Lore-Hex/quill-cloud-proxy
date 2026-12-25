//go:build !linux

package maple

import (
	"context"
	"errors"
)

func HelperEntrypoint() bool { return false }

func startShared() (*sharedHelper, error) {
	return nil, errors.New("maple: shared adapter requires Linux")
}

func startProcess(context.Context, []byte, uint32) (process, error) {
	return process{}, errors.New("maple: encrypted adapter requires Linux")
}
