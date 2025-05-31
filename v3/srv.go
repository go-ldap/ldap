package ldap

import (
	"context"
	"fmt"
	"math/rand"
	"net"
)

// ResolveSRV looks up the SRV records for service in domain. Servers are returned in the order they
// should be tried, and shuffled by weight on each call. Targets usually end in a dot, which must be
// removed before using one in a Kerberos SPN.
func ResolveSRV(service string, domain string, opts ...DialOpt) ([]*net.SRV, error) {
	var dc DialContext
	for _, opt := range opts {
		opt(&dc)
	}
	if dc.dialer == nil {
		dc.dialer = &net.Dialer{Timeout: DefaultTimeout}
	}

	resolver := dc.dialer.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	ctx := context.Background()
	if dc.dialer.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dc.dialer.Timeout)
		defer cancel()
	}
	if !dc.dialer.Deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, dc.dialer.Deadline)
		defer cancel()
	}

	_, servers, err := resolver.LookupSRV(ctx, service, "tcp", domain)
	if err != nil {
		// LookupSRV can return valid records alongside an error if others have invalid names. Those are
		// deliberately discarded, so that misconfigured or malicious DNS isn't hidden.
		return nil, NewError(ErrorNetwork, fmt.Errorf("ldap: failed to look up SRV records: %w", err))
	}

	// If no SRV records found
	if len(servers) == 0 {
		return nil, NewError(ErrorNetwork, fmt.Errorf("ldap: no SRV records found for domain: %s", domain))
	}

	shuffleUnweighted(servers)
	return servers, nil
}

// shuffleUnweighted randomizes each priority group whose weights are all zero, because
// net.LookupSRV only shuffles groups with a non-zero total weight. The servers must already be
// sorted by priority.
func shuffleUnweighted(servers []*net.SRV) {
	for start := 0; start < len(servers); {
		end, totalWeight := start, 0
		for end < len(servers) && servers[end].Priority == servers[start].Priority {
			totalWeight += int(servers[end].Weight)
			end++
		}
		if totalWeight == 0 {
			group := servers[start:end]
			rand.Shuffle(len(group), func(i, j int) { group[i], group[j] = group[j], group[i] })
		}
		start = end
	}
}
