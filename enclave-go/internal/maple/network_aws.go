//go:build cloud_aws && linux

package maple

import (
	"context"
	"errors"
	"net"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"
)

func platformEnvironment(ctx context.Context, _ bool) ([]string, func(), error) {
	if err := enableLoopback(); err != nil {
		return nil, nil, err
	}
	tunnel, stop, err := startTunnel(ctx, func(port uint32) (net.Conn, error) { return vsock.Dial(3, port, nil) })
	if err != nil {
		return nil, nil, err
	}
	return []string{"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt", tunnel}, stop, nil
}

func enableLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err = unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req); err != nil {
		return err
	}
	if req.Uint16()&unix.IFF_UP != 0 {
		return nil
	}
	req.SetUint16(req.Uint16() | unix.IFF_UP)
	if unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req) != nil {
		return errors.New("maple: loopback unavailable")
	}
	return nil
}
