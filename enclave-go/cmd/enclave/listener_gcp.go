//go:build cloud_gcp

// GCP Confidential Space listener: ordinary TCP. Callers reach this port
// directly, or through Google's proxy Network Load Balancer, which relays
// TCP and terminates no TLS; TLS is negotiated end-to-end inside the attested
// workload — same property the AWS path has, just without the vsock
// gymnastics because CSP VMs have direct network identity.
package main

import (
	"net"
)

// EnclaveListenPort is the public TCP port. TLS terminates inside the
// workload, so the GCP network path must pass raw TCP through to this port.
const EnclaveListenPort uint32 = 443

// newRawListener binds the public port. A connection from one of Google's
// load balancer proxies must begin with a PROXY line naming the caller, which
// is read before TLS; see proxy_line_gcp.go.
func newRawListener() (net.Listener, error) {
	return listenForProxyLines("tcp", ":443") // #nosec G102 -- public prompt endpoint must bind all interfaces in CSP.
}
