package enclavetls

import (
	"crypto/tls"
	"errors"
	"slices"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
)

func withPQProtocol(base *tls.Config) *tls.Config {
	config := base.Clone()
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		strict := slices.Contains(hello.SupportedProtos, pqtransport.Protocol)
		if pqtransport.Required && !strict {
			return nil, errors.New("this gateway requires strict PQ ALPN")
		}
		if strict && len(hello.SupportedProtos) != 1 {
			return nil, errors.New("strict PQ ALPN must be offered alone")
		}
		var selected *tls.Config
		if choose := base.GetConfigForClient; choose != nil {
			var err error
			selected, err = choose(hello)
			if err != nil {
				return nil, err
			}
		}
		if !strict {
			return selected, nil
		}
		if selected == nil {
			selected = base
		}
		// Preserve SNI certificate selection and all verification callbacks,
		// without mutating the normal per-SNI session cache.
		c := pqtransport.Restrict(selected)
		c.NextProtos = []string{pqtransport.Protocol}
		c.GetConfigForClient = nil
		return c, nil
	}
	return config
}
