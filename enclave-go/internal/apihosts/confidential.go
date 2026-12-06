// Package apihosts owns the public confidential-only gateway names.
package apihosts

import (
	"net"
	"strings"
)

var publicDomains = [...]string{"trustedrouter.com", "quillrouter.com", "allyrouter.com", "uptimerouter.com", "nytokenexchange.com"}

const verifiedHost = "api.verified.trustedrouter.com"

func hostname(authority string) string {
	if host, _, err := net.SplitHostPort(authority); err == nil {
		authority = host
	}
	return strings.TrimSuffix(strings.ToLower(authority), ".")
}

// Confidential checks an HTTP authority or TLS server name, never forwarding headers.
func Confidential(authority string) bool {
	return hostname(authority) == verifiedHost || tierHost(authority, "confidential")
}

func Trusted(authority string) bool {
	return tierHost(authority, "trusted")
}

func tierHost(authority, tier string) bool {
	host := hostname(authority)
	for _, domain := range publicDomains {
		if host == "api."+tier+"."+domain {
			return true
		}
	}
	return false
}

// ChallengeRecord delegates only the new mirror-name challenges to the zone
// the enclave already controls. No private TLS key leaves the enclave.
func ChallengeRecord(name, managedZone string) string {
	if managedZone != "trustedrouter-com" {
		return ""
	}
	if hostname(name) == "api.nytokenexchange.com" {
		return "_acme-challenge.api-nytokenexchange.trustedrouter.com"
	}
	for _, domain := range publicDomains[1:] {
		for _, tier := range []string{"confidential", "trusted"} {
			if hostname(name) == "api."+tier+"."+domain {
				return "_acme-challenge.api-" + tier + "-" + strings.TrimSuffix(domain, ".com") + ".trustedrouter.com"
			}
		}
	}
	return ""
}

// WithConfidentialAliases preserves the primary certificate name and only adds
// aliases for public domains this deployment already serves.
func WithConfidentialAliases(configured string) string {
	names := strings.Split(configured, ",")
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		seen[hostname(strings.TrimSpace(name))] = true
	}
	for _, domain := range publicDomains {
		for _, tier := range []string{"confidential", "trusted"} {
			alias := "api." + tier + "." + domain
			if seen["api."+domain] && !seen[alias] {
				names = append(names, alias)
			}
		}
	}
	if seen["api.trustedrouter.com"] && !seen[verifiedHost] {
		names = append(names, verifiedHost)
	}
	return strings.Join(names, ",")
}
