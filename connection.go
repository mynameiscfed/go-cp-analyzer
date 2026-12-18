package main

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// connKey uniquely identifies a bidirectional 5-tuple without hash collisions.
// Endpoints are canonicalized so both Client->Server and Server->Client packets
// map to the same key.
type connKey struct {
	ipA, ipB     [16]byte
	portA, portB uint16
	proto        uint8
}

// connTable maps canonical 5-tuple keys to connection records.
type connTable map[connKey]*connection

// TCPFlagMask is a bitmask of TCP flags observed across a flow.
type TCPFlagMask uint8

const (
	FlagSYN TCPFlagMask = 1 << iota
	FlagSYNACK
	FlagACK
	FlagPSH
	FlagFIN
	FlagRST
)

// String formats observed TCP flags as a comma-separated list.
func (f TCPFlagMask) String() string {
	if f == 0 {
		return "none"
	}
	var parts []string
	if f&FlagSYN != 0 {
		parts = append(parts, "SYN")
	}
	if f&FlagSYNACK != 0 {
		parts = append(parts, "SYN-ACK")
	}
	if f&FlagACK != 0 {
		parts = append(parts, "ACK")
	}
	if f&FlagPSH != 0 {
		parts = append(parts, "PSH")
	}
	if f&FlagFIN != 0 {
		parts = append(parts, "FIN")
	}
	if f&FlagRST != 0 {
		parts = append(parts, "RST")
	}
	return strings.Join(parts, ", ")
}

// connection represents a network connection with its source and destination information,
// protocol details, connection state, observed flags, timestamps, and directional accounting.
type connection struct {
	srcAddr   net.IP      // Source IP address (initiator)
	dstAddr   net.IP      // Destination IP address (responder)
	srcPort   uint16      // Source port number
	dstPort   uint16      // Destination port number
	protocol  uint8       // IP protocol number (e.g., TCP=6, UDP=17)
	connState TCPState    // Current connection state
	flagsSeen TCPFlagMask // Bitmask of TCP flags observed on this flow
	firstSeen time.Time   // Timestamp of first packet in flow
	lastSeen  time.Time   // Timestamp of last packet in flow
	account   accounting  // Traffic accounting information
}

// accounting holds total and directional traffic statistics for a connection.
type accounting struct {
	bytes      int64 // Total number of bytes transferred
	packets    int   // Total number of packets transferred
	c2sBytes   int64 // Client -> Server bytes
	s2cBytes   int64 // Server -> Client bytes
	c2sPackets int   // Client -> Server packets
	s2cPackets int   // Server -> Client packets
}

// tcpState represents the TCP flags present in a packet.
type tcpState struct {
	SYN bool // Synchronize sequence numbers
	ACK bool // Acknowledgment field significant
	PSH bool // Push function
	FIN bool // No more data from sender
	RST bool // Reset the connection
}

// ConnectionDirection represents the direction of a network connection.
type ConnectionDirection uint8

const (
	NoDirection    ConnectionDirection = iota // No connection direction determined
	ClientToServer                            // Connection from client to server
	ServerToClient                            // Connection from server to client
)

// TCPState represents the possible states of a TCP connection.
type TCPState uint8

const (
	StateUnknown     TCPState = iota // Initial or unknown state
	StateSynSent                     // SYN packet sent, waiting for SYN-ACK
	StateSynReceived                 // SYN-ACK received, waiting for ACK
	StateEstablished                 // Connection is established and active
	StateClosing                     // FIN seen, connection closing
	StateReset                       // Connection was reset
)

// String returns the compact TAC-style label for a TCPState.
func (s TCPState) String() string {
	switch s {
	case StateSynSent:
		return "SYN_SENT"
	case StateSynReceived:
		return "SYN_RCVD"
	case StateEstablished:
		return "ESTAB"
	case StateClosing:
		return "CLOSING"
	case StateReset:
		return "RESET"
	default:
		return "UNKNOWN"
	}
}

func (c connection) duration() time.Duration {
	if c.firstSeen.IsZero() || !c.lastSeen.After(c.firstSeen) {
		return 0
	}
	return c.lastSeen.Sub(c.firstSeen)
}

func (c connection) isReset() bool {
	return c.protocol == ipProtoTCP && (c.connState == StateReset || c.flagsSeen&FlagRST != 0)
}

func (c connection) isUnansweredSYN() bool {
	return c.protocol == ipProtoTCP && c.flagsSeen&FlagSYN != 0 && c.flagsSeen&FlagSYNACK == 0 && c.account.s2cPackets == 0
}

func (c connection) isAsymmetric() bool {
	return c.account.s2cPackets == 0
}

func (c connection) isIPv6() bool {
	return c.srcAddr != nil && c.srcAddr.To4() == nil
}

func (c connection) stateLabel() string {
	if c.protocol == ipProtoUDP {
		return "UDP"
	}
	return c.connState.String()
}

func (c connection) wiresharkFilter() string {
	ipField := "ip.addr"
	if c.isIPv6() {
		ipField = "ipv6.addr"
	}

	protoField := ""
	switch c.protocol {
	case ipProtoTCP:
		protoField = "tcp.port"
	case ipProtoUDP:
		protoField = "udp.port"
	}

	parts := []string{
		fmt.Sprintf("%s == %s", ipField, c.srcAddr.String()),
		fmt.Sprintf("%s == %s", ipField, c.dstAddr.String()),
	}
	if protoField != "" {
		parts = append(parts, fmt.Sprintf("%s == %d", protoField, c.srcPort))
		if c.dstPort != c.srcPort {
			parts = append(parts, fmt.Sprintf("%s == %d", protoField, c.dstPort))
		}
	}
	return strings.Join(parts, " && ")
}

// flowSortField selects the sort column for Flow Explorer.
type flowSortField int

const (
	sortByBytes flowSortField = iota
	sortByPackets
	sortByDuration
	sortBySrcIP
	sortByDstIP
	sortByDstPort
	sortByState
)

func (f flowSortField) String() string {
	switch f {
	case sortByBytes:
		return "Bytes"
	case sortByPackets:
		return "Packets"
	case sortByDuration:
		return "Duration"
	case sortBySrcIP:
		return "Src IP"
	case sortByDstIP:
		return "Dst IP"
	case sortByDstPort:
		return "Dst Port"
	case sortByState:
		return "State"
	default:
		return "Bytes"
	}
}

// normalizeIP converts an IPv4 or IPv6 address to a 16-byte representation.
// IPv4 addresses are normalized via To16() (::ffff:a.b.c.d) so they never
// collide with native IPv6 addresses such as ::a.b.c.d.
func normalizeIP(ip net.IP) [16]byte {
	var out [16]byte
	if ip16 := ip.To16(); ip16 != nil {
		copy(out[:], ip16)
	}
	return out
}

// cloneIP returns a copy of ip so stored connections do not alias gopacket backing buffers.
func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		dup := make(net.IP, len(ip4))
		copy(dup, ip4)
		return dup
	}
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}

// makeConnKey builds a canonical, direction-independent key for a 5-tuple.
func makeConnKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, proto uint8) connKey {
	ip1 := normalizeIP(srcIP)
	ip2 := normalizeIP(dstIP)

	cmp := bytes.Compare(ip1[:], ip2[:])
	if cmp > 0 || (cmp == 0 && srcPort > dstPort) {
		ip1, ip2 = ip2, ip1
		srcPort, dstPort = dstPort, srcPort
	}

	return connKey{
		ipA:   ip1,
		ipB:   ip2,
		portA: srcPort,
		portB: dstPort,
		proto: proto,
	}
}

// connectionLookup searches the connection table for an existing connection
// matching the 5-tuple in either direction.
func connectionLookup(srcIP, dstIP net.IP, srcPort, dstPort uint16, ipProto uint8) (*connection, connKey, ConnectionDirection) {
	key := makeConnKey(srcIP, dstIP, srcPort, dstPort, ipProto)
	conn, ok := connectionTable[key]
	if !ok || conn == nil {
		return nil, key, NoDirection
	}

	if conn.srcAddr.Equal(srcIP) && conn.srcPort == srcPort {
		return conn, key, ClientToServer
	}
	return conn, key, ServerToClient
}

// checkTCPState determines the simplified TCP connection state from packet flags.
func checkTCPState(t tcpState) TCPState {
	if t.RST {
		return StateReset
	}
	if t.SYN && !t.ACK {
		return StateSynSent
	}
	if t.SYN && t.ACK {
		return StateSynReceived
	}
	if t.FIN {
		return StateClosing
	}
	if t.ACK {
		return StateEstablished
	}
	return StateUnknown
}

// formatHostPort formats an IP and port safely for both IPv4 and IPv6.
func formatHostPort(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// protocolName returns a human-readable protocol name for common IP protocols.
func protocolName(proto uint8) string {
	switch proto {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return strconv.Itoa(int(proto))
	}
}

// formatBytes formats byte counts into human-readable decimal units.
func formatBytes(b int64) string {
	switch {
	case b >= 1_000_000_000:
		return fmt.Sprintf("%.2f GB", float64(b)/1_000_000_000)
	case b >= 1_000_000:
		return fmt.Sprintf("%.2f MB", float64(b)/1_000_000)
	case b >= 1_000:
		return fmt.Sprintf("%.1f KB", float64(b)/1_000)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// formatCount formats packet/event counts compactly for tight tables.
func formatCount(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1_000_000)
	case n >= 10_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return strconv.Itoa(n)
	}
}

// formatDurationShort formats a duration cleanly for table cells.
func formatDurationShort(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	if d < time.Millisecond {
		return "<1ms"
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	return d.Round(time.Millisecond).String()
}

var wellKnownServices = map[uint16]string{
	20:   "FTP-Data",
	21:   "FTP",
	22:   "SSH",
	23:   "Telnet",
	25:   "SMTP",
	53:   "DNS",
	67:   "DHCP",
	68:   "DHCP",
	80:   "HTTP",
	123:  "NTP",
	161:  "SNMP",
	162:  "SNMP-Trap",
	179:  "BGP",
	389:  "LDAP",
	443:  "HTTPS",
	445:  "SMB",
	500:  "ISAKMP",
	514:  "Syslog",
	587:  "SMTP-Sub",
	636:  "LDAPS",
	1812: "RADIUS",
	1900: "SSDP",
	3389: "RDP",
	4500: "IPsec-NAT-T",
	4789: "VXLAN",
	5060: "SIP",
	5353: "mDNS",
	8009: "Cast/AJP",
	8080: "HTTP-Alt",
	8443: "HTTPS-Alt",
}

func serviceName(_ uint8, port uint16) string {
	return wellKnownServices[port]
}

func formatService(proto uint8, port uint16) string {
	base := fmt.Sprintf("%d/%s", port, protocolName(proto))
	if name := serviceName(proto, port); name != "" {
		return fmt.Sprintf("%s (%s)", base, name)
	}
	return base
}

// ipMatchesFilter supports CIDR matching (e.g., 192.168.68.0/24, fe80::/10)
// and falls back to case-insensitive substring matching.
func ipMatchesFilter(ip net.IP, filter string) bool {
	f := strings.TrimSpace(filter)
	if f == "" {
		return true
	}
	f = strings.Trim(f, "[]")
	if f == "" {
		return true
	}
	if strings.Contains(f, "/") {
		if _, ipNet, err := net.ParseCIDR(f); err == nil && ipNet != nil {
			return ipNet.Contains(ip)
		}
	}
	return strings.Contains(strings.ToLower(ip.String()), strings.ToLower(f))
}

func compareConnTieBreak(a, b connection) bool {
	if a.account.bytes != b.account.bytes {
		return a.account.bytes > b.account.bytes
	}
	if a.account.packets != b.account.packets {
		return a.account.packets > b.account.packets
	}
	aSrc, bSrc := a.srcAddr.String(), b.srcAddr.String()
	if aSrc != bSrc {
		return aSrc < bSrc
	}
	if a.srcPort != b.srcPort {
		return a.srcPort < b.srcPort
	}
	aDst, bDst := a.dstAddr.String(), b.dstAddr.String()
	if aDst != bDst {
		return aDst < bDst
	}
	if a.dstPort != b.dstPort {
		return a.dstPort < b.dstPort
	}
	return a.protocol < b.protocol
}

// sortConnections sorts a slice of connections in place by field and direction with deterministic tie-breakers.
func sortConnections(conns []connection, field flowSortField, desc bool) {
	sort.Slice(conns, func(i, j int) bool {
		a, b := conns[i], conns[j]
		cmp := 0
		switch field {
		case sortByBytes:
			switch {
			case a.account.bytes < b.account.bytes:
				cmp = -1
			case a.account.bytes > b.account.bytes:
				cmp = 1
			}
		case sortByPackets:
			switch {
			case a.account.packets < b.account.packets:
				cmp = -1
			case a.account.packets > b.account.packets:
				cmp = 1
			}
		case sortByDuration:
			da, db := a.duration(), b.duration()
			switch {
			case da < db:
				cmp = -1
			case da > db:
				cmp = 1
			}
		case sortBySrcIP:
			cmp = strings.Compare(a.srcAddr.String(), b.srcAddr.String())
		case sortByDstIP:
			cmp = strings.Compare(a.dstAddr.String(), b.dstAddr.String())
		case sortByDstPort:
			switch {
			case a.dstPort < b.dstPort:
				cmp = -1
			case a.dstPort > b.dstPort:
				cmp = 1
			}
		case sortByState:
			cmp = strings.Compare(a.stateLabel(), b.stateLabel())
		}
		if cmp != 0 {
			if desc {
				return cmp > 0
			}
			return cmp < 0
		}
		return compareConnTieBreak(a, b)
	})
}

// sortedConnections returns all tracked connections in deterministic bytes-descending order.
func sortedConnections() []*connection {
	conns := make([]*connection, 0, len(connectionTable))
	for _, conn := range connectionTable {
		if conn != nil {
			conns = append(conns, conn)
		}
	}
	sort.Slice(conns, func(i, j int) bool {
		return compareConnTieBreak(*conns[i], *conns[j])
	})
	return conns
}
