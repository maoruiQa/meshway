package relay

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// Each leg has an independent secret issued over HTTPS. The envelope authenticates
// the NAT binding, not the inner traffic: only WireGuard peers can read that.
type Ticket struct {
	Key  []byte `json:"key"`
	Port int    `json:"port"`
}

func NewTicket(port int) Ticket { k := make([]byte, 32); rand.Read(k); return Ticket{k, port} }

type ID [16]byte

func (t Ticket) ID() ID { h := sha256.Sum256(t.Key); return ID(h[:16]) }

const header = 24 + sha256.Size
const maxPacket = 2048

func (t Ticket) seal(seq uint64, fromServer bool, payload []byte) []byte {
	b := make([]byte, header+len(payload))
	id := t.ID()
	copy(b, id[:])
	binary.BigEndian.PutUint64(b[16:], seq)
	copy(b[header:], payload)
	copy(b[24:], t.mac(fromServer, b))
	return b
}
func (t Ticket) mac(server bool, b []byte) []byte {
	m := hmac.New(sha256.New, t.Key)
	if server {
		m.Write([]byte{1})
	} else {
		m.Write([]byte{0})
	}
	m.Write(b[:24])
	m.Write(b[header:])
	return m.Sum(nil)
}

// Accept modest reordering without allowing duplicate packets to move the binding.
type window struct{ high, bits uint64 }

func (w *window) open(t Ticket, server bool, b []byte) bool {
	if len(b) < header || len(b) > maxPacket || ID(b[:16]) != t.ID() || !hmac.Equal(b[24:header], t.mac(server, b)) {
		return false
	}
	n := binary.BigEndian.Uint64(b[16:])
	if n == 0 {
		return false
	}
	if n > w.high {
		w.bits <<= n - w.high
		w.high = n
	}
	d := w.high - n
	if d >= 64 || w.bits&(1<<d) != 0 {
		return false
	}
	w.bits |= 1 << d
	return true
}
func readFrame(c net.Conn) ([]byte, error) {
	var size [2]byte
	c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, e := io.ReadFull(c, size[:]); e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < header || n > maxPacket {
		return nil, errors.New("invalid relay frame")
	}
	b := make([]byte, n)
	_, e := io.ReadFull(c, b)
	return b, e
}
func writeFrame(c net.Conn, b []byte) error {
	c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, e := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return e
}
