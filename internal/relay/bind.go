package relay

import (
	"golang.zx2c4.com/wireguard/conn"
	"net"
	"net/netip"
	"sync"
)

// Only virtual peer addresses exist in this bind. WireGuard roaming cannot
// create a direct path, even if a legacy profile contains a public endpoint.
type Bind struct {
	server  string
	mu      sync.RWMutex
	links   map[string]*Link
	stop    chan struct{}
	packets chan packet
}
type packet struct {
	p  []byte
	ep conn.Endpoint
}

func NewBind(server string) *Bind {
	return &Bind{links: map[string]*Link{}, packets: make(chan packet, 256), server: server}
}
func (b *Bind) ParseEndpoint(a string) (conn.Endpoint, error) {
	addr, e := netip.ParseAddrPort(a)
	if e != nil {
		return nil, e
	}
	return &conn.StdNetEndpoint{AddrPort: addr}, nil
}
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stop != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	stop := make(chan struct{})
	b.stop = stop
	return []conn.ReceiveFunc{func(buf [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-stop:
			return 0, net.ErrClosed
		case p := <-b.packets:
			sizes[0] = copy(buf[0], p.p)
			eps[0] = p.ep
			return 1, nil
		}
	}}, port, nil
}
func (b *Bind) BatchSize() int       { return 1 }
func (b *Bind) SetMark(uint32) error { return nil }
func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
	}
	return nil
}
func (b *Bind) Send(buf [][]byte, ep conn.Endpoint) error {
	b.mu.RLock()
	l := b.links[ep.DstToString()]
	b.mu.RUnlock()
	if l == nil {
		return net.ErrClosed
	}
	for _, p := range buf {
		l.Send(p)
	}
	return nil
}
func (b *Bind) Set(addr string, t Ticket) (*Link, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.links[addr]
	if old != nil && old.ticket.ID() == t.ID() {
		return old, nil
	}
	ep, e := b.ParseEndpoint(addr)
	if e != nil {
		return nil, e
	}
	l, e := Dial(b.server, t, func(p []byte) {
		select {
		case b.packets <- packet{append([]byte(nil), p...), ep}:
		default:
		}
	})
	if e != nil {
		return nil, e
	}
	if old != nil {
		old.Close()
	}
	b.links[addr] = l
	return l, nil
}
func (b *Bind) Retain(keep map[string]bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, l := range b.links {
		if !keep[k] {
			l.Close()
			delete(b.links, k)
		}
	}
}
