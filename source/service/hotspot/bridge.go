package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var local = netip.MustParsePrefix("198.19.250.1/30")
var peer = netip.MustParseAddr("198.19.250.2")
var internet = netip.MustParsePrefix("0.0.0.0/0")
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
}

func public(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

type dialFunc func(context.Context, string, string) (net.Conn, error)
type bridge struct {
	nic   *channel.Endpoint
	stack *stack.Stack
	dial  dialFunc
	dns   func([]byte) []byte
	slots chan struct{}
}

func newBridge(dial dialFunc) (*bridge, error) {
	n := channel.New(1024, 1500, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	b := &bridge{nic: n, stack: s, dial: dial, slots: make(chan struct{}, 2048)}
	tf := tcp.NewForwarder(s, 0, 512, b.tcp)
	uf := udp.NewForwarder(s, b.udp)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	if err := s.CreateNIC(1, n); err != nil {
		return nil, net.ErrClosed
	}
	if err := s.SetPromiscuousMode(1, true); err != nil {
		return nil, net.ErrClosed
	}
	if err := s.SetSpoofing(1, true); err != nil {
		return nil, net.ErrClosed
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return b, nil
}
func (b *bridge) input(p []byte) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return
	}
	src := netip.AddrFrom4([4]byte(p[12:16]))
	dst := netip.AddrFrom4([4]byte(p[16:20]))
	// The host and the ICS NAT send with the adapter's own IPv4 address.
	if src != local.Addr() || (!public(dst) && dst != peer) {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), p...))})
	b.nic.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}
func (b *bridge) acquire() bool {
	select {
	case b.slots <- struct{}{}:
		return true
	default:
		return false
	}
}
func (b *bridge) connect(id stack.TransportEndpointID, network string) (net.Conn, error) {
	a := netip.AddrFrom4(id.LocalAddress.As4())
	if (!public(a) && !(a == peer && id.LocalPort == 53)) || id.LocalPort == 0 {
		return nil, net.InvalidAddrError("destination")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	return b.dial(ctx, network, net.JoinHostPort(a.String(), strconv.Itoa(int(id.LocalPort))))
}
func (b *bridge) tcp(req *tcp.ForwarderRequest) {
	if !b.acquire() {
		req.Complete(true)
		return
	}
	defer func() { <-b.slots }()
	conn, err := b.connect(req.ID(), "tcp4")
	if err != nil {
		req.Complete(true)
		return
	}
	defer conn.Close()
	var q waiter.Queue
	ep, terr := req.CreateEndpoint(&q)
	req.Complete(terr != nil)
	if terr != nil {
		return
	}
	c := gonet.NewTCPConn(&q, ep)
	defer c.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(conn, c)
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	}()
	_, _ = io.Copy(c, conn)
	c.Close()
	conn.Close()
	<-done
}
func (b *bridge) udp(req *udp.ForwarderRequest) bool {
	if !b.acquire() {
		return false
	}
	var q waiter.Queue
	ep, err := req.CreateEndpoint(&q)
	if err != nil {
		<-b.slots
		return false
	}
	c := gonet.NewUDPConn(&q, ep)
	id := req.ID()
	go func() {
		defer func() { <-b.slots }()
		defer c.Close()
		if b.dns != nil && id.LocalPort == 53 && netip.AddrFrom4(id.LocalAddress.As4()) == peer {
			b.serveDNS(c)
			return
		}
		up, err := b.connect(id, "udp4")
		if err != nil {
			return
		}
		defer up.Close()
		copyDatagrams := func(dst, src net.Conn) {
			defer dst.Close()
			defer src.Close()
			buf := make([]byte, 65535)
			for {
				_ = src.SetReadDeadline(time.Now().Add(2 * time.Minute))
				n, err := src.Read(buf)
				if err != nil {
					return
				}
				if _, err = dst.Write(buf[:n]); err != nil {
					return
				}
			}
		}
		go copyDatagrams(up, c)
		copyDatagrams(c, up)
	}()
	return true
}

// A connected UDP socket can succeed even when the DNS server never replies.
// Try a second configured resolver on timeout or SERVFAIL, never on NXDOMAIN.
func queryDNS(q []byte, servers []netip.Addr, dial dialFunc, timeout time.Duration) []byte {
	if len(q) < 12 || q[2]&0x80 != 0 {
		return nil
	}
	var fallback []byte
	for _, server := range servers {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		deadline, _ := ctx.Deadline()
		conn, err := dial(ctx, "udp4", net.JoinHostPort(server.String(), "53"))
		cancel()
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(deadline)
		_, err = conn.Write(q)
		reply := make([]byte, 65535)
		n := 0
		if err == nil {
			n, err = conn.Read(reply)
		}
		conn.Close()
		if err != nil || n < 12 || reply[0] != q[0] || reply[1] != q[1] || reply[2]&0x80 == 0 {
			continue
		}
		if reply[3]&15 != 2 {
			return reply[:n]
		}
		fallback = reply[:n]
	}
	// Some routers offer only one DNS server. When UDP is silent, try
	// that same resolver over TCP. Preserve a normal UDP client's 512-byte
	// limit and let it request a full reply explicitly if needed.
	if fallback == nil && len(servers) > 0 && len(q) <= 65535 {
		return dnsOverTCP(q, servers[0], dial, timeout)
	}
	return fallback
}

func dnsOverTCP(q []byte, server netip.Addr, dial dialFunc, timeout time.Duration) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := dial(ctx, "tcp4", net.JoinHostPort(server.String(), "53"))
	if err != nil {
		return nil
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	frame := make([]byte, len(q)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	if n, err := c.Write(frame); err != nil || n != len(frame) {
		return nil
	}
	if _, err := io.ReadFull(c, frame[:2]); err != nil {
		return nil
	}
	size := int(binary.BigEndian.Uint16(frame[:2]))
	if size < 12 {
		return nil
	}
	a := make([]byte, size)
	if _, err := io.ReadFull(c, a); err != nil || a[0] != q[0] || a[1] != q[1] || a[2]&0x80 == 0 {
		return nil
	}
	if size > 512 {
		// Copy the original uncompressed question so the client can match
		// the truncated answer to its query and retry with DNS over TCP.
		if binary.BigEndian.Uint16(q[4:6]) != 1 {
			return nil
		}
		i := 12
		for i < len(q) && q[i] != 0 {
			if q[i] > 63 {
				return nil
			}
			i += 1 + int(q[i])
		}
		if i+5 > len(q) || i+5 > 512 {
			return nil
		}
		reply := append([]byte(nil), q[:i+5]...)
		reply[2] = a[2] | 2
		reply[3] = a[3]
		clear(reply[6:12])
		return reply
	}
	return a
}

// Windows ICS may multiplex DNS requests over one socket. Keep requests
// independent so an unresponsive server cannot stall the TV's other lookups.
func (b *bridge) serveDNS(c net.Conn) {
	buf := make([]byte, 65535)
	for {
		c.SetReadDeadline(time.Now().Add(12 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if n < 12 || !b.acquire() {
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-b.slots }()
			if reply := b.dns(query); len(reply) > 0 {
				_, _ = c.Write(reply)
			}
		}()
	}
}
