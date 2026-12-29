package main

import (
	"context"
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
