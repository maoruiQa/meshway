package relay

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"sync"
	"time"
)

// Rules arrive only over the owner-only local control socket. No forward-to
// address is ever accepted from an Internet packet.
type Rule struct {
	Client, Exit Ticket
	Account      int64
	Up, Down     int
}
type Stats struct {
	Active    bool   `json:"active"`
	Upload    uint64 `json:"upload_bytes"`
	Download  uint64 `json:"download_bytes"`
	Transport string `json:"transport"`
}
type bucket struct {
	last   time.Time
	credit float64
}

func (q *bucket) allow(now time.Time, kbps, n int) bool {
	if kbps == 0 {
		return true
	}
	rate := float64(kbps) * 125
	burst := max(rate/4, 2048)
	q.credit = min(burst, q.credit+now.Sub(q.last).Seconds()*rate)
	q.last = now
	if q.credit < float64(n) {
		return false
	}
	q.credit -= float64(n)
	return true
}

type leg struct {
	key        Ticket
	peer       *leg
	window     window
	seq, bytes uint64
	last       time.Time
	udp        *net.UDPAddr
	stream     *stream
	limit      int
	bucket     *bucket
}
type stream struct {
	c    net.Conn
	out  chan []byte
	done chan struct{}
}
type Hub struct {
	mu      sync.Mutex
	udp     *net.UDPConn
	legs    map[ID]*leg
	quotas  map[int64]*[2]bucket
	renewed time.Time
}

func NewHub(u *net.UDPConn) *Hub { return &Hub{udp: u} }
func (h *Hub) Sync(rules map[int64]Rule, stats *map[int64]Stats) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	next := map[ID]*leg{}
	qs := map[int64]*[2]bucket{}
	*stats = map[int64]Stats{}
	for id, r := range rules {
		q := h.quotas[r.Account]
		if q == nil {
			q = qs[r.Account]
		}
		if q == nil {
			q = &[2]bucket{}
		}
		qs[r.Account] = q
		get := func(t Ticket) *leg {
			l := h.legs[t.ID()]
			if l == nil {
				l = &leg{key: t}
			}
			next[t.ID()] = l
			return l
		}
		c, x := get(r.Client), get(r.Exit)
		c.peer = x
		x.peer = c
		c.limit = r.Up
		x.limit = r.Down
		c.bucket = &q[0]
		x.bucket = &q[1]
		mode := "UDP"
		if c.stream != nil || x.stream != nil {
			mode = "TLS"
		}
		(*stats)[id] = Stats{now.Sub(c.last) < 10*time.Second && now.Sub(x.last) < 10*time.Second, c.bytes, x.bytes, mode}
	}
	h.legs = next
	h.quotas = qs
	h.renewed = now
	return nil
}
func (h *Hub) send(l *leg, p []byte) {
	l.seq++
	b := l.key.seal(l.seq, true, p)
	if s := l.stream; s != nil {
		select {
		case s.out <- b:
		default:
		}
	} else if l.udp != nil {
		h.udp.WriteToUDP(b, l.udp)
	}
}
func (h *Hub) accept(b []byte, addr *net.UDPAddr, s *stream) bool {
	if len(b) < header {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.legs[ID(b[:16])]
	now := time.Now()
	if l == nil || now.Sub(h.renewed) > 6*time.Second || !l.window.open(l.key, false, b) {
		return false
	}
	if binary.BigEndian.Uint64(b[16:]) == l.window.high {
		l.udp = addr
		l.stream = s
	}
	l.last = now
	ready := now.Sub(l.peer.last) < 10*time.Second
	if len(b) == header {
		flag := byte(0)
		if ready {
			flag = 1
		}
		h.send(l, []byte{flag})
		return true
	}
	if ready && l.bucket.allow(now, l.limit, len(b)-header) {
		l.bytes += uint64(len(b) - header)
		h.send(l.peer, b[header:])
	}
	return true
}
func (h *Hub) ServeUDP() error {
	b := make([]byte, maxPacket+1)
	for {
		n, a, e := h.udp.ReadFromUDP(b)
		if e != nil {
			return e
		}
		h.accept(b[:n], a, nil)
	}
}
func (h *Hub) ServeTLS(listener net.Listener) error {
	slots := make(chan struct{}, 512)
	for {
		c, e := listener.Accept()
		if e != nil {
			return e
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-slots; c.Close() }()
			c.SetDeadline(time.Now().Add(6 * time.Second))
			if c.(*tls.Conn).Handshake() != nil {
				return
			}
			s := &stream{c, make(chan []byte, 128), make(chan struct{})}
			defer close(s.done)
			go func() {
				for {
					select {
					case b := <-s.out:
						if writeFrame(c, b) != nil {
							c.Close()
							return
						}
					case <-s.done:
						return
					}
				}
			}()
			for {
				b, e := readFrame(c)
				if e != nil || !h.accept(b, nil, s) {
					return
				}
			}
		}()
	}
}
