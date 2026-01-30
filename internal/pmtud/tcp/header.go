package tcp

import (
	"encoding/binary"
	"net/netip"
	"syscall"

	"github.com/qdm12/gluetun/internal/pmtud/constants"
)

// createPacket creates a raw TCP packet for MTU testing.
func createPacket(src, dst netip.AddrPort, mtu uint32) []byte {
	var ipHeaderLength uint32
	if dst.Addr().Is4() {
		ipHeaderLength = constants.IPv4HeaderLength
	} else {
		ipHeaderLength = constants.IPv6HeaderLength
	}
	if mtu <= ipHeaderLength+constants.TCPHeaderLength {
		panic("MTU too small to hold IP and TCP headers")
	}
	payloadLength := mtu - ipHeaderLength

	var ipHeader []byte
	if dst.Addr().Is4() {
		ipHeader = makeIPv4Header(src.Addr(), dst.Addr(), payloadLength)
	} else {
		ipHeader = makeIPv6Header(src.Addr(), dst.Addr(),
			uint16(payloadLength), byte(syscall.IPPROTO_TCP)) //nolint:gosec
	}

	tcpHeader := makeTCPHeader(src.Port(), dst.Port())

	// payload is just zeroes
	dataLength := payloadLength - constants.TCPHeaderLength
	data := make([]byte, dataLength)

	checksum := tcpChecksum(ipHeader, tcpHeader, data)
	tcpHeader[16] = byte(checksum >> 8)   //nolint:mnd
	tcpHeader[17] = byte(checksum & 0xff) //nolint:mnd

	packet := make([]byte, ipHeaderLength+constants.TCPHeaderLength+dataLength)
	copy(packet, ipHeader)
	copy(packet[len(ipHeader):], tcpHeader)
	copy(packet[len(ipHeader)+len(tcpHeader):], data)
	return packet
}

func makeIPv4Header(srcIP, dstIP netip.Addr, payloadLength uint32) []byte {
	ipHeader := make([]byte, constants.IPv4HeaderLength)
	const version byte = 4
	const headerLength byte = 20 / 4                                          // in 32-bit words
	ipHeader[0] = (version << 4) | headerLength                               //nolint:mnd
	ipHeader[1] = 0                                                           // type of Service
	putUint16(ipHeader[2:], uint16(constants.IPv4HeaderLength+payloadLength)) //nolint:gosec
	ipHeader[4], ipHeader[5] = 0, 0                                           // identification
	const flagsAndOffset uint16 = 0x4000                                      // DF bit set
	putUint16(ipHeader[6:], flagsAndOffset)
	ipHeader[8] = 64 // ttl
	ipHeader[9] = syscall.IPPROTO_TCP
	copy(ipHeader[12:16], srcIP.AsSlice())
	copy(ipHeader[16:20], dstIP.AsSlice())

	checksum := ipChecksum(ipHeader)
	ipHeader[10] = byte(checksum >> 8)   //nolint:mnd
	ipHeader[11] = byte(checksum & 0xff) //nolint:mnd

	return ipHeader
}

// ipChecksum calculates the checksum for the IP header.
//
//nolint:mnd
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
	return ^uint16(sum) //nolint:gosec
}

// makeIPv6Header makes an IPv6 header.
// payloadLen is the length of the payload following the header.
// nextHeader can be byte([syscall.IPPROTO_TCP]) for example.
func makeIPv6Header(srcIP, dstIP netip.Addr,
	payloadLen uint16, nextHeader byte,
) []byte {
	ipv6Header := make([]byte, constants.IPv6HeaderLength)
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
	header := make([]byte, constants.TCPHeaderLength)
	binary.BigEndian.PutUint16(header[0:], srcPort)
	binary.BigEndian.PutUint16(header[2:], dstPort)
	binary.BigEndian.PutUint32(header[4:], 0) // sequence number
	binary.BigEndian.PutUint32(header[8:], 0) // ACK number
	//nolint:mnd
	header[12] = byte(constants.TCPHeaderLength) << 2 // data offset
	header[13] = 0x02                                 // Flags (SYN)
	// windowSize can be left to 1460 even for IPv6, it doesn't matter.
	const windowSize = 1460
	binary.BigEndian.PutUint16(header[14:], windowSize)
	// Skipping setting urgent pointer (not needed for MTU)
	return header
}

//nolint:mnd
func tcpChecksum(ipHeader, tcpHeader, payload []byte) uint16 {
	pseudoHeader := make([]byte, 12)
	copy(pseudoHeader[0:4], ipHeader[12:16]) // source IP
	copy(pseudoHeader[4:8], ipHeader[16:20]) // destination IP
	pseudoHeader[8] = 0
	pseudoHeader[9] = ipHeader[9]                   // protocol (TCP)
	length := uint16(len(tcpHeader) + len(payload)) //nolint:gosec
	binary.BigEndian.PutUint16(pseudoHeader[10:], length)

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
	return ^uint16(sum) //nolint:gosec
}
