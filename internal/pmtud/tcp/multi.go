package tcp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/qdm12/gluetun/internal/pmtud/test"
)

var ErrMTUNotFound = errors.New("MTU not found")

func PathMTUDiscover(ctx context.Context, addr netip.AddrPort,
	minMTU, maxPossibleMTU uint32, logger Logger,
) (maxMTU uint32, err error) {
	return pmtudMultiSizes(ctx, addr, minMTU, maxPossibleMTU, logger)
}

type testUnit struct {
	mtu uint32
	ok  bool
}

func pmtudMultiSizes(ctx context.Context, addr netip.AddrPort,
	minMTU, maxPossibleMTU uint32, logger Logger,
) (maxMTU uint32, err error) {
	mtusToTest := test.MakeMTUsToTest(minMTU, maxPossibleMTU)
	if len(mtusToTest) == 1 { // only minMTU because minMTU == maxPossibleMTU
		return minMTU, nil
	}
	logger.Debugf("TCP testing the following MTUs: %v", mtusToTest)

	tests := make([]testUnit, len(mtusToTest))
	for i := range mtusToTest {
		tests[i] = testUnit{mtu: mtusToTest[i]}
	}

	const timeout = time.Second
	var wg sync.WaitGroup
	wg.Add(len(tests))
	for i := range tests {
		go func(i int) {
			defer wg.Done()
			err := runTest(ctx, addr, tests[i].mtu, timeout)
			tests[i].ok = err == nil
		}(i)
	}
	wg.Wait()

	if tests[len(tests)-1].ok {
		return tests[len(tests)-1].mtu, nil
	}

	for i := len(tests) - 2; i >= 0; i-- { //nolint:mnd
		if tests[i].ok {
			return pmtudMultiSizes(ctx, addr,
				tests[i].mtu, tests[i+1].mtu-1, logger)
		}
	}

	return 0, fmt.Errorf("%w: TCP queries to %s might be dropped "+
		"by the VPN server firewall", ErrMTUNotFound, addr)
}
