package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	ip "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const standby = 4096
const sharing = 1

type path struct {
	index  int
	source netip.Addr
	cost   uint64
}
type route struct {
	path
	prefix   int
	hardware bool
}

func selectPath(rows []route) path {
	var best route
	for _, r := range rows {
		// Do not bypass full tunnels or split-default VPNs.
		if r.prefix == 1 {
			return path{}
		}
		if r.prefix == 0 && (best.index == 0 || r.cost < best.cost) {
			best = r
		}
	}
	if !best.hardware || best.cost <= 2 || best.cost >= standby || !best.source.Is4() {
		return path{}
	}
	return best.path
}
func uplink(self ip.LUID) path {
	table, err := ip.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return path{}
	}
	var routes []route
	for _, row := range table {
		dev := row.InterfaceLUID
		pre := row.DestinationPrefix.Prefix()
		if dev == self || pre.Bits() > 1 || !pre.IsValid() {
			continue
		}
		in, err := dev.IPInterface(windows.AF_INET)
		if err != nil || !in.Connected {
			continue
		}
		iface, err := dev.Interface()
		if err != nil || iface.OperStatus != ip.IfOperStatusUp {
			continue
		}
		r := route{path: path{index: int(iface.InterfaceIndex), cost: uint64(in.Metric) + uint64(row.Metric)}, prefix: pre.Bits(), hardware: iface.InterfaceAndOperStatusFlags&ip.IAOSFHardwareInterface != 0}
		if i, err := net.InterfaceByIndex(r.index); err == nil {
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				p, err := netip.ParsePrefix(a.String())
				if err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() && !local.Contains(p.Addr()) {
					r.source = p.Addr()
					if p.Contains(row.NextHop.Addr()) {
						break
					}
				}
			}
		}
		routes = append(routes, r)
	}
	return selectPath(routes)
}
func dialOn(p path, ctx context.Context, network, dest string) (net.Conn, error) {
	if !p.source.Is4() || p.index <= 0 {
		return nil, net.ErrClosed
	}
	addr := net.IP(p.source.AsSlice())
	d := net.Dialer{Timeout: 9 * time.Second, KeepAlive: 30 * time.Second}
	if network == "tcp4" {
		d.LocalAddr = &net.TCPAddr{IP: addr}
	} else if network == "udp4" {
		d.LocalAddr = &net.UDPAddr{IP: addr}
	} else {
		return nil, net.ErrClosed
	}
	d.Control = func(_, _ string, raw syscall.RawConn) error {
		var inner error
		err := raw.Control(func(fd uintptr) {
			// IP_UNICAST_IF requires the index in network byte order.
			inner = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(uint32(p.index))))
		})
		if err != nil {
			return err
		}
		return inner
	}
	return d.DialContext(ctx, network, dest)
}

type router struct {
	id        ip.LUID
	active    atomic.Pointer[path]
	owns      bool
	resolvers atomic.Pointer[[]netip.Addr]
	ownDNS    bool
	lastDNS   time.Time
	lastPath  path
}

// DNS has its own internal endpoint, reachable only on this Wintun.
// The only allowed upstream is the IPv4 DNS configured on the chosen uplink.
func (r *router) configureDNS(p path) {
	if p == r.lastPath && time.Since(r.lastDNS) < 15*time.Second {
		return
	}
	r.lastPath = p
	r.lastDNS = time.Now()
	var resolvers []netip.Addr
	if luid, e := ip.LUIDFromIndex(uint32(p.index)); e == nil {
		if list, e := luid.DNS(); e == nil {
			for _, addr := range list {
				addr = addr.Unmap()
				if addr.Is4() && addr.IsGlobalUnicast() && !local.Contains(addr) && addr != p.source {
					if len(resolvers) == 0 || resolvers[0] != addr {
						resolvers = append(resolvers, addr)
					}
					if len(resolvers) == 2 {
						break
					}
				}
			}
		}
	}
	if len(resolvers) == 0 {
		r.clearDNS()
		return
	}
	r.resolvers.Store(&resolvers)
	if !r.ownDNS {
		if list, e := r.id.DNS(); e != nil {
			return
		} else {
			for _, a := range list {
				if a.Unmap().Is4() && a.Unmap() != peer {
					return
				}
			}
		}
		r.ownDNS = r.id.SetDNS(windows.AF_INET, []netip.Addr{peer}, nil) == nil
	}
}
func (r *router) clearDNS() {
	r.resolvers.Store(nil)
	if r.ownDNS {
		if list, e := r.id.DNS(); e != nil {
			return
		} else {
			for _, a := range list {
				if a.Unmap().Is4() && a.Unmap() != peer {
					r.ownDNS = false
					return
				}
			}
		}
		if r.id.FlushDNS(windows.AF_INET) == nil {
			r.ownDNS = false
		}
	}
}
func (r *router) dial(ctx context.Context, n, d string) (net.Conn, error) {
	p := r.active.Load()
	if p == nil {
		return nil, net.ErrClosed
	}
	if d == net.JoinHostPort(peer.String(), "53") {
		servers := r.resolvers.Load()
		if servers == nil {
			return nil, net.ErrClosed
		}
		for _, addr := range *servers {
			try, cancel := context.WithTimeout(ctx, 2*time.Second)
			conn, err := dialOn(*p, try, n, net.JoinHostPort(addr.String(), "53"))
			cancel()
			if err == nil {
				return conn, nil
			}
		}
		return nil, net.ErrClosed
	}
	return dialOn(*p, ctx, n, d)
}
func (r *router) dnsRequest(q []byte) []byte {
	p := r.active.Load()
	servers := r.resolvers.Load()
	if p == nil || servers == nil {
		return nil
	}
	return queryDNS(q, *servers, func(ctx context.Context, n, d string) (net.Conn, error) {
		return dialOn(*p, ctx, n, d)
	}, 1200*time.Millisecond)
}
func (r *router) withdraw() error {
	r.active.Store(nil)
	r.lastPath = path{}
	defer r.clearDNS()
	if !r.owns {
		return nil
	}
	e := r.id.DeleteRoute(internet, peer)
	if e == nil || errors.Is(e, windows.ERROR_NOT_FOUND) {
		r.owns = false
		return nil
	}
	return e
}
func (r *router) update(shared bool) error {
	p := uplink(r.id)
	if p.index == 0 {
		return r.withdraw()
	}
	cost := uint32(standby)
	if shared {
		cost = sharing
	}
	r.configureDNS(p)
	r.active.Store(&p)
	if !r.owns {
		if err := r.id.AddRoute(internet, peer, cost); err != nil {
			return err
		}
		r.owns = true
		return nil
	}
	row, err := r.id.Route(internet, peer)
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		// Network transitions can remove a route without stopping the adapter.
		r.owns = false
		if err = r.id.AddRoute(internet, peer, cost); err != nil {
			return err
		}
		r.owns = true
		return nil
	}
	if err != nil {
		return err
	}
	if row.Metric != cost {
		row.Metric = cost
		return row.Set()
	}
	return nil
}
func configure(id ip.LUID) error {
	iface, err := id.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	iface.Metric = 1
	iface.UseAutomaticMetric = false
	iface.SitePrefixLength = 0
	iface.DadTransmits = 0
	if err = iface.Set(); err != nil {
		return err
	}
	return id.AddIPAddress(local)
}
func serve(id ip.LUID, pulse, stop windows.Handle) error {
	obj, err := id.Interface()
	if err != nil || obj.Alias() != "NewZapret" {
		return errors.New("adapter mismatch")
	}
	a, err := wintun.OpenAdapter("NewZapret")
	if err != nil {
		return err
	}
	defer a.Close()
	if a.LUID() != uint64(id) {
		return errors.New("unexpected adapter")
	}
	r := router{id: id}
	b, err := newBridge(r.dial)
	if err != nil {
		return err
	}
	b.dns = r.dnsRequest
	defer b.stack.Close()
	session, err := a.StartSession(4 << 20)
	if err != nil {
		return err
	}
	defer session.End()
	if err = configure(id); err != nil {
		return err
	}
	defer func() {
		for i := 0; i < 3; i++ {
			if r.withdraw() == nil && !r.ownDNS {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = id.DeleteIPAddress(local)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	defer func() { cancel(); <-exited }()
	go func() {
		defer close(exited)
		for {
			p := b.nic.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			data := v.AsSlice()
			if len(data) <= 65535 {
				if buf, e := session.AllocateSendPacket(len(data)); e == nil {
					copy(buf, data)
					session.SendPacket(buf)
				}
			}
			v.Release()
			p.DecRef()
		}
	}()
	wait := session.ReadWaitEvent()
	var next, lease time.Time
	var checkStop time.Time
	for {
		if time.Now().After(checkStop) {
			st, e := windows.WaitForSingleObject(stop, 0)
			if e != nil {
				return e
			}
			if st == windows.WAIT_OBJECT_0 {
				return nil
			}
			checkStop = time.Now().Add(200 * time.Millisecond)
		}
		if time.Now().After(next) {
			status, err := windows.WaitForSingleObject(pulse, 0)
			if err != nil {
				return err
			}
			if status == windows.WAIT_OBJECT_0 {
				lease = time.Now().Add(8 * time.Second)
			}
			if e := r.update(time.Now().Before(lease)); e != nil {
				return e
			}
			next = time.Now().Add(2 * time.Second)
		}
		p, e := session.ReceivePacket()
		if errors.Is(e, windows.ERROR_NO_MORE_ITEMS) {
			if _, err := windows.WaitForSingleObject(wait, 500); err != nil {
				return err
			}
			continue
		}
		if e != nil {
			return e
		}
		if len(p) >= 20 && int(binary.BigEndian.Uint16(p[2:4])) == len(p) {
			b.input(p)
		}
		session.ReleaseReceivePacket(p)
	}
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--check" {
		p := uplink(0)
		fmt.Println("eligible physical IPv4 uplink:", p.index != 0)
		table, _ := ip.GetIPForwardTable2(windows.AF_INET)
		for _, row := range table {
			if row.DestinationPrefix.Prefix().Bits() == 0 {
				intf, _ := row.InterfaceLUID.Interface()
				if intf != nil {
					fmt.Println("IPv4 gateway adapter", intf.InterfaceIndex, "physical", intf.InterfaceAndOperStatusFlags&ip.IAOSFHardwareInterface != 0)
				}
			}
		}
		return
	}
	if len(os.Args) != 4 || os.Args[1] != "--link" || !strings.HasPrefix(os.Args[3], "Local\\NewZapret-") {
		os.Exit(2)
	}
	id, err := strconv.ParseUint(os.Args[2], 10, 64)
	if err != nil || id == 0 {
		os.Exit(2)
	}
	exe, err := os.Executable()
	if err != nil || !strings.HasPrefix(filepath.Base(filepath.Dir(exe)), "NewZapret-") {
		os.Exit(2)
	}
	name, err := windows.UTF16PtrFromString(os.Args[3])
	if err != nil {
		os.Exit(2)
	}
	pulse, err := windows.OpenEvent(windows.SYNCHRONIZE, false, name)
	if err != nil {
		os.Exit(3)
	}
	stopName, _ := windows.UTF16PtrFromString(os.Args[3] + "-stop")
	stop, err := windows.OpenEvent(windows.SYNCHRONIZE, false, stopName)
	if err != nil {
		os.Exit(3)
	}
	if err = serve(ip.LUID(id), pulse, stop); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(4)
	}
}
