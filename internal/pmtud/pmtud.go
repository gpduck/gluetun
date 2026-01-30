package pmtud

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/qdm12/gluetun/internal/pmtud/icmp"
	"github.com/qdm12/gluetun/internal/pmtud/tcp"
)

var ErrMTUNotFound = errors.New("MTU not found")

// PathMTUDiscover discovers the maximum MTU for the path to the given ip address.
// If the physicalLinkMTU is zero, it defaults to 1500 which is the ethernet standard MTU.
// If the pingTimeout is zero, it defaults to 1 second.
// If the logger is nil, a no-op logger is used.
// It returns [ErrMTUNotFound] if the MTU could not be determined.
func PathMTUDiscover(ctx context.Context, ip netip.Addr,
	physicalLinkMTU uint32, tryTimeout time.Duration, logger Logger) (
	mtu uint32, err error,
) {
	if physicalLinkMTU == 0 {
		const ethernetStandardMTU = 1500
		physicalLinkMTU = ethernetStandardMTU
	}
	if tryTimeout == 0 {
		tryTimeout = time.Second
	}
	if logger == nil {
		logger = &noopLogger{}
	}

	// Find a max ICMP-working MTU
	maxPossibleMTU, err := icmp.PathMTUDiscover(ctx, ip, physicalLinkMTU,
		tryTimeout, logger)
	switch {
	case err == nil:
	case errors.Is(err, icmp.ErrNotPermitted):
		logger.Debugf("skipping ICMP path MTU discovery: %s", err)
	default:
		if errors.Is(err, icmp.ErrMTUNotFound) {
			err = ErrMTUNotFound
		}
		return 0, fmt.Errorf("ICMP path MTU discovery: %w", err)
	}
	// const maxPossibleMTU uint32 = 1440 // invalid

	// TCP is sometimes treated differently than ICMP by hardware
	// so run some MTU checks using TCP to confirm our previous findings.
	const tcpPort = 8765 // doesn't matter
	addr := netip.AddrPortFrom(ip, tcpPort)
	const tcpSafetyMargin = 100
	minMTU := maxPossibleMTU - tcpSafetyMargin
	mtu, err = tcp.PathMTUDiscover(ctx, addr, minMTU, maxPossibleMTU, logger)
	if err != nil {
		if errors.Is(err, tcp.ErrMTUNotFound) {
			err = ErrMTUNotFound
		}
		return 0, fmt.Errorf("TCP path MTU discovery: %w", err)
	}

	return mtu, nil
}
