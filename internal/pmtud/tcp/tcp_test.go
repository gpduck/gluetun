package tcp

import (
	"context"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_runTest(t *testing.T) {
	t.Parallel()
	const timeout = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	t.Cleanup(cancel)

	// reserve a TCP port without listening on it
	// port := reserveClosedPort(t)
	// dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
	const port uint16 = 52121
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 1, 1, 1}), port)

	fd, stop, err := startRawSocket(dst)
	require.NoError(t, err)
	t.Cleanup(stop)

	tracker := newTracker()
	trackerCh := make(chan error)
	go func() {
		trackerCh <- tracker.listen(ctx, fd, dst.Port(), dst.Addr().Is4())
	}()

	const mtu = 1200
	err = runTest(ctx, fd, tracker, dst, mtu)
	require.NoError(t, err)

	cancel() // stop listening
	err = <-trackerCh
	require.NoError(t, err)
}

func reserveClosedPort(t *testing.T) (port uint16) {
	t.Helper()

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	require.NoError(t, err)
	t.Cleanup(func() {
		err := syscall.Close(fd)
		assert.NoError(t, err)
	})

	addr := &syscall.SockaddrInet4{
		Port: 0,
		Addr: [4]byte{127, 0, 0, 1},
	}

	err = syscall.Bind(fd, addr)
	if err != nil {
		_ = syscall.Close(fd)
		t.Fatal(err)
	}

	sockAddr, err := syscall.Getsockname(fd)
	if err != nil {
		_ = syscall.Close(fd)
		t.Fatal(err)
	}

	sockAddr4, ok := sockAddr.(*syscall.SockaddrInet4)
	if !ok {
		_ = syscall.Close(fd)
		t.Fatal("not an IPv4 address")
	}

	return uint16(sockAddr4.Port) //nolint:gosec
}
