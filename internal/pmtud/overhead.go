package pmtud

import (
	"net/netip"

	"github.com/qdm12/gluetun/internal/constants"
	"github.com/qdm12/gluetun/internal/constants/vpn"
)

const (
	ethernetMTU        uint32 = 1500
	ipv4HeaderLength   uint32 = 20
	ipv6HeaderLength   uint32 = 40
	udpOverhead        uint32 = 8
	tcpHeaderLength    uint32 = 20
	wireguardOverhead  uint32 = 32
	openvpnMaxOverhead uint32 = 1 + // opcode
		8 + // session id
		4 + // packet id
		28 // max possible auth tag/iv
	tlsMinOverhead uint32 = 5 + // TLS header
		16 // minimum AEAD tag
		// tlsMaxOverhead is the maximum possible TLS-associated
		// IP packet overhead. In this case it's the overhead from
		// TLS 1.2 with TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384.
		// It could be even higher with TLS 1.2 allowing extra
		// padding of up to 255 bytes, but this is very unlikely to
		// be used.
	tlsMaxOverhead uint32 = 5 + // legacy record header
		16 + // CBC mode in TLS 1.1/1.2
		48 + // HMAC-SHA384
		16 + // max padding
		1 // padding length
)

// MaxTheoreticalVPNMTU returns the theoretical maximum MTU for a VPN tunnel
// given the VPN type, network protocol, and VPN gateway IP address.
// This is notably useful to skip testing MTU values higher than this value.
// The function panics if the network or VPN type is unknown.
func MaxTheoreticalVPNMTU(vpnType, network string, vpnGateway netip.Addr) uint32 {
	const physicalLinkMTU uint32 = 1500
	vpnLinkMTU := physicalLinkMTU
	if vpnGateway.Is4() {
		vpnLinkMTU -= ipv4HeaderLength
	} else {
		vpnLinkMTU -= ipv6HeaderLength
	}
	switch network {
	case constants.TCP:
		vpnLinkMTU -= tcpHeaderLength
	case constants.UDP:
		vpnLinkMTU -= udpOverhead
	default:
		panic("unknown network protocol: " + network)
	}
	switch vpnType {
	case vpn.Wireguard:
		vpnLinkMTU -= wireguardOverhead
	case vpn.OpenVPN:
		vpnLinkMTU -= openvpnMaxOverhead
	default:
		panic("unknown VPN type: " + vpnType)
	}
	return vpnLinkMTU
}
