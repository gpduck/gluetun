package tcp

import (
	"context"
	"fmt"
	"net/netip"
	"syscall"

	"github.com/jsimonetti/rtnetlink"
)

func startRawSocket(dst netip.AddrPort) (fd fileDescriptor, stop func(), err error) {
	fdPlatform, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return 0, nil, fmt.Errorf("creating raw socket: %w", err)
	}
	if dst.Addr().Is4() {
		err = setIPv4HeaderIncluded(fdPlatform)
	} else {
		err = setIPv6HeaderIncluded(fdPlatform)
	}
	if err != nil {
		_ = syscall.Close(fdPlatform)
		return 0, nil, fmt.Errorf("setting header option on raw socket: %w", err)
	}
	stop = func() {
		_ = syscall.Close(fdPlatform)
	}
	return fileDescriptor(fdPlatform), stop, nil
}

func htons(i uint16) uint16 {
	return (i<<8)&0xff00 | i>>8 //nolint:mnd
}

// Craft and send a raw TCP packet to test the MTU.
// It expects either an RST reply (if no server is listening)
// or a SYN-ACK/ACK reply (if a server is listening).
func runTest(ctx context.Context, fd fileDescriptor,
	tracker *tracker, dst netip.AddrPort, mtu uint32,
) error {
	src, cleanup, err := getSrc(dst)
	if err != nil {
		return fmt.Errorf("getting source address: %w", err)
	}
	defer cleanup()

	ch := make(chan []byte, 1)
	tracker.register(src.Port(), ch)
	defer tracker.unregister(src.Port())

	packet := createPacket(src, dst, mtu)
	dstSockAddr := makeSockAddr(dst)
	err = sendTo(fd, packet, 0, dstSockAddr)
	if err != nil {
		return fmt.Errorf("sending packet: %w", err)
	}
	fmt.Println("sent from", src.Port())

	var reply []byte
	select {
	case <-ctx.Done():
		return ctx.Err()
	case reply = <-ch:
	}
	const tcpFlagsOffset = 13
	flags := reply[tcpFlagsOffset]

	const (
		rstFlag byte = 0x04
		synFlag byte = 0x02
		ackFlag byte = 0x10
	)
	isRST := (flags & rstFlag) != 0
	isSYNACK := (flags&synFlag) != 0 && (flags&ackFlag) != 0
	if isRST || isSYNACK {
		fmt.Println("DEBUGX: valid!")
		return nil
	}
	return fmt.Errorf("invalid TCP flags received: 0x%02x", flags)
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
