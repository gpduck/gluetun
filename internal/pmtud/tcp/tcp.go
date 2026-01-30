package tcp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"github.com/jsimonetti/rtnetlink"
	"github.com/qdm12/gluetun/internal/pmtud/constants"
)

// Craft and send a raw TCP packet to test the MTU.
// It expects either an RST reply (if no server is listening)
// or a SYN-ACK/ACK reply (if a server is listening).
func runTest(ctx context.Context, dst netip.AddrPort, mtu uint32, timeout time.Duration) error {
	src, cleanup, err := getSrc(dst)
	if err != nil {
		return fmt.Errorf("getting source address: %w", err)
	}
	defer cleanup()

	ipv4 := true
	family := syscall.AF_INET
	if dst.Addr().Is6() {
		ipv4 = false
		family = syscall.AF_INET6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return fmt.Errorf("creating raw socket: %w", err)
	}
	defer func() {
		if ctx.Err() == nil {
			_ = syscall.Close(fd)
		}
	}()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-ctx.Done():
			_ = syscall.Close(fd)
		}
	}()

	if dst.Addr().Is4() {
		err = setIPv4HeaderIncluded(fd)
	} else {
		err = setIPv6HeaderIncluded(fd)
	}
	if err != nil {
		return fmt.Errorf("setting header option on raw socket: %w", err)
	}

	packet := createPacket(src, dst, mtu)
	dstSockAddr := makeSockAddr(dst)
	err = syscall.Sendto(fd, packet, 0, dstSockAddr)
	if err != nil {
		return fmt.Errorf("sending packet: %w", err)
	}

	return receiveTCPReply(ctx, fileDescriptor(fd), ipv4, timeout, dst.Port(), src.Port())
}

func getSrc(dst netip.AddrPort) (src netip.AddrPort, cleanup func(), err error) {
	srcAddr, err := getSourceIP(dst.Addr())
	if err != nil {
		return netip.AddrPort{}, nil, fmt.Errorf("finding source IP: %w", err)
	}

	srcPort, cleanup, err := getSourcePort(srcAddr)
	if err != nil {
		return netip.AddrPort{}, nil, fmt.Errorf("reserving source port: %w", err)
	}

	return netip.AddrPortFrom(srcAddr, srcPort), cleanup, nil
}

var errNoRoute = fmt.Errorf("no route to destination")

func getSourceIP(dst netip.Addr) (netip.Addr, error) {
	conn, err := rtnetlink.Dial(nil)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	family := uint8(syscall.AF_INET)
	if dst.Is6() {
		family = syscall.AF_INET6
	}

	// Request route to destination
	requestMessage := &rtnetlink.RouteMessage{
		Family: family,
		Attributes: rtnetlink.RouteAttributes{
			Dst: dst.AsSlice(),
		},
	}
	messages, err := conn.Route.Get(requestMessage)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("getting routes to %s: %w", dst, err)
	}

	for _, message := range messages {
		if message.Attributes.Src == nil {
			continue
		}
		ipv6 := message.Attributes.Src.To4() == nil
		if ipv6 {
			return netip.AddrFrom16([16]byte(message.Attributes.Src)), nil
		}
		return netip.AddrFrom4([4]byte(message.Attributes.Src)), nil
	}

	return netip.Addr{}, fmt.Errorf("%w: in %d route(s)", errNoRoute, len(messages))
}

// getSourcePort reserves an ephemeral source port by opening a TCP socket
// bound to the provided source address. It doesn't actually listen on the port.
// The cleanup function returned should be called to release the port when done.
func getSourcePort(srcAddr netip.Addr) (srcPort uint16, cleanup func(), err error) {
	family := syscall.AF_INET
	if srcAddr.Is6() {
		family = syscall.AF_INET6
	}

	fd, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, nil, fmt.Errorf("creating reservation socket: %w", err)
	}
	cleanup = func() {
		_ = syscall.Close(fd)
	}

	// Bind to port 0 to get an ephemeral port
	addrPort := netip.AddrPortFrom(srcAddr, 0)
	bindAddr := makeSockAddr(addrPort)

	err = syscall.Bind(fd, bindAddr)
	if err != nil {
		cleanup()
		return 0, nil, fmt.Errorf("binding reservation socket: %w", err)
	}

	sockAddr, err := syscall.Getsockname(fd)
	if err != nil {
		cleanup()
		return 0, nil, fmt.Errorf("getting bound socket name: %w", err)
	}

	switch typedSockAddr := sockAddr.(type) {
	case *syscall.SockaddrInet4:
		srcPort = uint16(typedSockAddr.Port) //nolint:gosec
	case *syscall.SockaddrInet6:
		srcPort = uint16(typedSockAddr.Port) //nolint:gosec
	default:
		panic(fmt.Sprintf("unexpected sockaddr type: %T", typedSockAddr))
	}
	return srcPort, cleanup, nil
}

func makeSockAddr(addr netip.AddrPort) syscall.Sockaddr {
	if addr.Addr().Is4() {
		return &syscall.SockaddrInet4{
			Port: int(addr.Port()),
			Addr: addr.Addr().As4(),
		}
	}
	return &syscall.SockaddrInet6{
		Port: int(addr.Port()),
		Addr: addr.Addr().As16(),
	}
}

var errReceiveTimeout = errors.New("timeout whilst receiving from socket")

// receiveTCPReply waits for a TCP reply on the given raw socket file descriptor.
// It returns nil if an RST or SYN-ACK/ACK packet is received from the expected source port.
// It returns an error if the timeout is reached or if any other error occurs.
// Note the srcPort is the expected source port of the packet we will eventually receive,
// and dstPort is the expected destination port of the packet we will eventually receive.
func receiveTCPReply(ctx context.Context, fd fileDescriptor, ipv4 bool,
	timeout time.Duration, srcPort, dstPort uint16,
) error {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("%w: after %s", errReceiveTimeout, timeout)
		}

		err := setSocketTimeout(fd, remaining)
		if err != nil {
			return fmt.Errorf("setting socket receive timeout: %w", err)
		}

		reply := make([]byte, constants.MaxEthernetFrameSize)
		n, _, err := recvFrom(fd, reply, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				const sleepBetweenPolls = 10 * time.Millisecond
				timer := time.NewTimer(sleepBetweenPolls)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
				continue
			}
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			return fmt.Errorf("receiving on socket: %w", err)
		}
		reply = reply[:n]

		if ipv4 {
			var ok bool
			reply, ok = stripIPv4Header(reply)
			if !ok {
				continue // not an IPv4 packet
			}
		}

		const minTCPHeaderLength = 20
		switch {
		case len(reply) < minTCPHeaderLength, // not enough data for TCP
			srcPort != binary.BigEndian.Uint16(reply[0:2]), // unexpected source port
			dstPort != binary.BigEndian.Uint16(reply[2:4]): // unexpected destination port
			continue
		}

		const tcpFlagsOffset = 13
		flags := reply[tcpFlagsOffset]

		const (
			rstFlag byte = 0x04
			synFlag byte = 0x02
			ackFlag byte = 0x10
		)

		if (flags&rstFlag) != 0 || ((flags&synFlag) != 0 && (flags&ackFlag) != 0) {
			return nil
		}
	}
}
