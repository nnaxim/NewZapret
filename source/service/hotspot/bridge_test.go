package main

import (
	"bytes"
	"context"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestNoBypass(t *testing.T) {
	r := route{path: path{6, netip.MustParseAddr("192.168.1.2"), 35}, hardware: true}
	if selectPath([]route{r}).index != 6 {
		t.Fatal("missing uplink")
	}
	for _, v := range []route{{path: path{index: 23, cost: 2}, prefix: 1}, {path: path{index: 3, cost: 4}}} {
		if selectPath([]route{r, v}).index != 0 {
			t.Fatal("would bypass a tunnel")
		}
	}
	for _, ip := range []string{"127.0.0.1", "169.254.1.1", "192.168.0.1", "224.0.0.250", "198.19.250.2", "::1", "10.0.0.2", "0.0.0.0", "100.65.1.3"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
}

// Two isolated network stacks with a simulated Wintun link. There is no
// physical adapter and no external network connection anywhere in this test.
func TestPacketRoundTrip(t *testing.T) {
	for _, dest := range []netip.AddrPort{netip.MustParseAddrPort("203.0.113.1:443"), netip.AddrPortFrom(peer, 53)} {
		for _, proto := range []string{"tcp4", "udp4"} {
			t.Run(proto+"_"+dest.String(), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				relay, err := newBridge(func(c context.Context, n, d string) (net.Conn, error) {
					if n != proto || d != dest.String() {
						t.Errorf("bad destination %s %s", n, d)
						return nil, net.ErrClosed
					}
					x, y := net.Pipe()
					go func() { defer y.Close(); _, _ = io.Copy(y, y) }()
					return x, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				defer relay.stack.Close()
				nic := channel.New(512, 1500, "")
				client := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
				defer client.Close()
				if e := client.CreateNIC(1, nic); e != nil {
					t.Fatal(e)
				}
				a := tcpip.AddrFrom4(local.Addr().As4())
				if e := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a.WithPrefix()}, stack.AddressProperties{}); e != nil {
					t.Fatal(e)
				}
				client.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
				go func() {
					for {
						p := nic.ReadContext(ctx)
						if p == nil {
							return
						}
						v := p.ToView()
						relay.input(v.AsSlice())
						v.Release()
						p.DecRef()
					}
				}()
				go func() {
					for {
						p := relay.nic.ReadContext(ctx)
						if p == nil {
							return
						}
						wire := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: p.ToBuffer()})
						nic.InjectInbound(ipv4.ProtocolNumber, wire)
						wire.DecRef()
						p.DecRef()
					}
				}()
				remote := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dest.Addr().As4()), Port: dest.Port()}
				var conn net.Conn
				if proto == "tcp4" {
					conn, err = gonet.DialContextTCP(ctx, client, remote, ipv4.ProtocolNumber)
				} else {
					conn, err = gonet.DialUDP(client, nil, &remote, ipv4.ProtocolNumber)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				for i := 0; i < 16; i++ {
					data := bytes.Repeat([]byte{byte(i + 1)}, 1200)
					if _, e := conn.Write(data); e != nil {
						t.Fatal(e)
					}
					got := make([]byte, len(data))
					if _, e := io.ReadFull(conn, got); e != nil {
						t.Fatal(e)
					}
					if !bytes.Equal(data, got) {
						t.Fatal("data changed")
					}
				}
			})
		}
	}
}
