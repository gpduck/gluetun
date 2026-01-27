//go:build linux

package pmtud

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"time"
)

// Craft and send a raw TCP packet to test the MTU.
// It expects either an RST reply (if no server is listening)
// or a SYN-ACK/ACK reply (if a server is listening).
func testMTUTCP(src, dst netip.AddrPort,
	mtu uint32, timeout time.Duration,
) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return fmt.Errorf("creating raw socket: %w", err)
	}
	defer syscall.Close(fd)

	// Ensure the socket sets the IP_HDRINCL option so the kernel does not prepend its own IP header
	err = syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1)
	if err != nil {
		return fmt.Errorf("setting IP_HDRINCL option on raw socket: %w", err)
	}

	packet, err := createPacket(src, dst, mtu)
	if err != nil {
		return fmt.Errorf("creating packet: %w", err)
	}

	var dstSockAddr syscall.Sockaddr
	if dst.Addr().Is4() {
		dstSockAddr = &syscall.SockaddrInet4{
			Port: int(dst.Port()),
			Addr: dst.Addr().As4(),
		}
	} else {
		dstSockAddr = &syscall.SockaddrInet6{
			Port: int(dst.Port()),
			Addr: dst.Addr().As16(),
		}
	}

	err = syscall.Sendto(fd, packet, 0, dstSockAddr)
	if err != nil {
		return fmt.Errorf("sending packet: %w", err)
	}

	// Wait for the reply (RST if no server, SYN-ACK if server is listening)
	const maxEthernetFrameSize = 1500
	reply := make([]byte, maxEthernetFrameSize)
	fdSet := &syscall.FdSet{}
	fdSet.Bits[fd/64] |= 1 << (fd % 64)

	timeval := syscall.Timeval{
		Usec: timeout.Microseconds(),
	}
	n, err := syscall.Select(fd+1, fdSet, nil, nil, &timeval)
	if err != nil {
		return fmt.Errorf("waiting for reply: %w", err)
	} else if n == 0 {
		return fmt.Errorf("no reply received (timeout), MTU may be invalid")
	}

	bytesReceived, _, err := syscall.Recvfrom(fd, reply, 0)
	if err != nil {
		return fmt.Errorf("reading reply: %w", err)
	}

	fmt.Println("received", bytesReceived, "bytes in reply")
	return nil
}

// createPacket creates a raw TCP packet for MTU testing.
func createPacket(src, dst netip.AddrPort, mtu uint32) ([]byte, error) {
	var ipHeaderLength uint32
	if dst.Addr().Is4() {
		ipHeaderLength = ipv4HeaderLength
	} else {
		ipHeaderLength = ipv6HeaderLength
	}
	if mtu <= ipHeaderLength+tcpHeaderLength {
		panic("MTU too small to hold IP and TCP headers")
	}
	payloadLength := mtu - ipHeaderLength

	var ipHeader []byte
	if dst.Addr().Is4() {
		ipHeader = makeIPv4Header(src.Addr(), dst.Addr(), payloadLength)
	} else {
		ipHeader = makeIPv6Header(src.Addr(), dst.Addr(),
			uint16(payloadLength), byte(syscall.IPPROTO_TCP))
	}

	tcpHeader := makeTCPHeader(src.Port(), dst.Port())

	// payload is just zeroes
	dataLength := payloadLength - tcpHeaderLength
	data := make([]byte, dataLength)

	checksum := tcpChecksum(ipHeader, tcpHeader, data)
	tcpHeader[16] = byte(checksum >> 8)
	tcpHeader[17] = byte(checksum & 0xff)

	packet := make([]byte, ipHeaderLength+tcpHeaderLength+dataLength)
	copy(packet, ipHeader)
	copy(packet[len(ipHeader):], tcpHeader)
	copy(packet[len(ipHeader)+len(tcpHeader):], data)
	return packet, nil
}

func makeIPv4Header(srcIP, dstIP netip.Addr, payloadLength uint32) []byte {
	ipHeader := make([]byte, ipv4HeaderLength)
	ipHeader[0] = 0x45 // version (4) + header length (5 for 20 bytes)
	ipHeader[1] = 0    // type of Service
	binary.BigEndian.PutUint16(ipHeader[2:], uint16(ipv4HeaderLength+payloadLength))
	ipHeader[4], ipHeader[5] = 0, 0 // identification
	ipHeader[6] = 0x40              // flags (DF set, no fragmentation)
	ipHeader[8] = 64                // ttl
	ipHeader[9] = syscall.IPPROTO_TCP
	copy(ipHeader[12:16], srcIP.AsSlice())
	copy(ipHeader[16:20], dstIP.AsSlice())

	checksum := ipChecksum(ipHeader)
	ipHeader[10] = byte(checksum >> 8)
	ipHeader[11] = byte(checksum & 0xff)

	return ipHeader
}

// ipChecksum calculates the checksum for the IP header.
func ipChecksum(header []byte) uint16 {
	sum := uint32(0)
	for i := 0; i < len(header)-1; i += 2 {
		sum += uint32(header[i])<<8 + uint32(header[i+1])
	}
	if len(header)%2 != 0 {
		sum += uint32(header[len(header)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// makeIPv6Header makes an IPv6 header.
// payloadLen is the length of the payload following the header.
// nextHeader can be byte([syscall.IPPROTO_TCP]) for example.
func makeIPv6Header(srcIP, dstIP netip.Addr,
	payloadLen uint16, nextHeader byte,
) []byte {
	ipv6Header := make([]byte, ipv6HeaderLength)
	ipv6Header[0] = 0x60 // version (4 bits) | traffic Class (4 bits)
	ipv6Header[1] = 0x00 // traffic Class (4 bits) | flow label (4 bits)

	// Flow Label (remaining 16 bits)
	ipv6Header[2] = 0x00
	ipv6Header[3] = 0x00

	binary.BigEndian.PutUint16(ipv6Header[4:], payloadLen)
	ipv6Header[6] = nextHeader
	const hopLimit = 64
	ipv6Header[7] = hopLimit
	copy(ipv6Header[8:24], srcIP.AsSlice())
	copy(ipv6Header[24:40], dstIP.AsSlice())
	return ipv6Header
}

func makeTCPHeader(srcPort, dstPort uint16) []byte {
	header := make([]byte, tcpHeaderLength)
	binary.BigEndian.PutUint16(header[0:], srcPort)
	binary.BigEndian.PutUint16(header[2:], dstPort)
	binary.BigEndian.PutUint32(header[4:], 0) // sequence number
	binary.BigEndian.PutUint32(header[8:], 0) // ACK number
	header[12] = byte(tcpHeaderLength) << 2   // data offset
	header[13] = 0x02                         // Flags (SYN)
	// windowSize can be left to 1460 even for IPv6, it doesn't matter.
	const windowSize = ethernetMTU - ipv4HeaderLength - tcpHeaderLength
	binary.BigEndian.PutUint16(header[14:], 1460) // Window Size
	// Skipping setting urgent pointer (not needed for MTU)
	return header
}

func tcpChecksum(ipHeader, tcpHeader, payload []byte) uint16 {
	pseudoHeader := make([]byte, 12)
	copy(pseudoHeader[0:4], ipHeader[12:16]) // source IP
	copy(pseudoHeader[4:8], ipHeader[16:20]) // destination IP
	pseudoHeader[8] = 0
	pseudoHeader[9] = ipHeader[9] // protocol (TCP)
	binary.BigEndian.PutUint16(pseudoHeader[10:], uint16(len(tcpHeader)+len(payload)))

	sum := uint32(0)
	for _, slice := range [][]byte{pseudoHeader, tcpHeader, payload} {
		for i := 0; i < len(slice)-1; i += 2 {
			sum += uint32(slice[i])<<8 + uint32(slice[i+1])
		}
		if len(slice)%2 != 0 {
			sum += uint32(slice[len(slice)-1]) << 8
		}
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
