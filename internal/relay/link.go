package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"strconv"
	"sync"
	"time"
)

type Link struct {
	mu                sync.Mutex
	ticket            Ticket
	host, addr        string
	udp, stream       net.Conn
	recv              func([]byte)
	seq               uint64
	window            window
	lastUDP, lastPeer time.Time
	closed, dialing   bool
}

func Dial(origin string, t Ticket, recv func([]byte)) (*Link, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || len(t.Key) != 32 || t.Port < 1 || t.Port > 65535 {
		return nil, errors.New("invalid relay configuration")
	}
	a, e := net.ResolveUDPAddr("udp", net.JoinHostPort(u.Hostname(), strconv.Itoa(t.Port)))
	if e != nil {
		return nil, e
	}
	l := &Link{ticket: t, host: u.Hostname(), addr: a.String(), recv: recv}
	go l.run()
	return l, nil
}
func (l *Link) Address() string { return l.addr }
func (l *Link) Healthy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.closed && time.Since(l.lastPeer) < 10*time.Second
}
func (l *Link) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.udp != nil {
		l.udp.Close()
	}
	if l.stream != nil {
		l.stream.Close()
	}
}
func (l *Link) run() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	start := time.Now()
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return
		}
		if l.udp == nil {
			if c, e := net.Dial("udp", l.addr); e == nil {
				l.udp = c
				go l.read(c, false)
			}
		}
		if time.Since(l.lastUDP) > 5*time.Second && time.Since(start) > time.Second && l.stream == nil && !l.dialing {
			l.dialing = true
			go l.dialTLS()
		}
		l.send(nil)
		l.mu.Unlock()
		<-ticker.C
	}
}
func (l *Link) dialTLS() {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: l.host, MinVersion: tls.VersionTLS12}}
	c, e := d.DialContext(ctx, "tcp", l.addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dialing = false
	if e != nil {
		return
	}
	if l.closed || time.Since(l.lastUDP) < 5*time.Second {
		c.Close()
		return
	}
	l.stream = c
	go l.read(c, true)
	l.send(nil)
}
func (l *Link) Send(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.send(p)
	}
}
func (l *Link) send(p []byte) {
	l.seq++
	b := l.ticket.seal(l.seq, false, p)
	if l.udp != nil && (len(p) == 0 || l.stream == nil) {
		l.udp.Write(b)
	}
	if l.stream != nil {
		if len(p) == 0 {
			l.seq++
			b = l.ticket.seal(l.seq, false, p)
		}
		if writeFrame(l.stream, b) != nil {
			l.stream.Close()
		}
	}
}
func (l *Link) read(c net.Conn, stream bool) {
	defer func() {
		c.Close()
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.stream == c {
			l.stream = nil
		}
		if l.udp == c {
			l.udp = nil
		}
	}()
	buf := make([]byte, maxPacket+1)
	for {
		var b []byte
		var e error
		if stream {
			b, e = readFrame(c)
		} else {
			var n int
			n, e = c.Read(buf)
			b = buf[:n]
		}
		if e != nil {
			return
		}
		l.mu.Lock()
		if l.closed || !l.window.open(l.ticket, true, b) {
			l.mu.Unlock()
			continue
		}
		p := b[header:]
		if !stream {
			l.lastUDP = time.Now()
			if l.stream != nil {
				l.stream.Close()
				l.stream = nil
			}
		}
		if len(p) > 1 || len(p) == 1 && p[0] == 1 {
			l.lastPeer = time.Now()
		}
		l.mu.Unlock()
		if len(p) > 1 {
			l.recv(p)
		}
	}
}
