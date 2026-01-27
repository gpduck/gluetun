package pmtud

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

func tlsMTUMultiSizes(ctx context.Context, tlsDialer *tls.Dialer,
	addr netip.AddrPort, minMTU, maxPossibleMTU uint32, logger Logger,
) (maxMTU uint32, err error) {
	mtusToTest := makeMTUsToTest(minMTU, maxPossibleMTU)
	if len(mtusToTest) == 1 { // only minMTU because minMTU == maxPossibleMTU
		return minMTU, nil
	}
	logger.Debugf("TLS testing the following MTUs: %v", mtusToTest)

	tests := make([]pmtudTestUnit, len(mtusToTest))
	for i := range mtusToTest {
		tests[i] = pmtudTestUnit{mtu: mtusToTest[i]}
	}

	var wg sync.WaitGroup
	wg.Add(len(tests))
	for i := range tests {
		go func(i int) {
			defer wg.Done()
			err := testTLS(ctx, tlsDialer, addr, tests[i].mtu)
			tests[i].ok = err == nil
		}(i)
	}
	wg.Wait()

	if tests[len(tests)-1].ok {
		return tests[len(tests)-1].mtu, nil
	}

	for i := len(tests) - 2; i >= 0; i-- {
		if tests[i].ok {
			return tlsMTUMultiSizes(ctx, tlsDialer, addr,
				tests[i].mtu, tests[i+1].mtu-1, logger)
		}
	}

	return 0, fmt.Errorf("%w: TCP queries to %s might be dropped "+
		"by the VPN server firewall", ErrMTUNotFound, addr)
}

func makeTLSDialer(timeout time.Duration, logger Logger) *tls.Dialer {
	return &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout: timeout,
			Control: func(network, address string, c syscall.RawConn) error {
				return c.Control(func(fd uintptr) {
					err := setDontFragment(fd)
					if err != nil {
						logger.Warnf("failed setting DF flag: %s", err)
					}
				})
			},
		},
		Config: &tls.Config{
			InsecureSkipVerify: true,
		},
	}
}

// testTLS tests the MTU provided sending TLS encrypted traffic
// with the DF flag set.
func testTLS(ctx context.Context, tlsDialer *tls.Dialer,
	addr netip.AddrPort, mtu uint32,
) error {
	const network = "tcp"
	conn, err := tlsDialer.DialContext(ctx, network, addr.String())
	if err != nil {
		return fmt.Errorf("establishing TLS connection: %w", err)
	}

	minOverhead := tcpHeaderLength + tlsMinOverhead
	if addr.Addr().Is4() {
		minOverhead += ipv4HeaderLength
	} else {
		minOverhead += ipv6HeaderLength
	}
	payload := make([]byte, mtu-minOverhead)
	_, err = conn.Write(payload)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("writing TLS-encrypted data (%dB) to test MTU %d: %w",
			len(payload), mtu, err)
	}

	err = conn.Close()
	if err != nil {
		return fmt.Errorf("closing TLS connection: %w", err)
	}

	return nil
}
