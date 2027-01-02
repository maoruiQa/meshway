package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"
)

func testTLSListener(t *testing.T) net.Listener {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func dialRelayTLS(t *testing.T, address string) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) //nolint:gosec // test-only local certificate
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func sendSealed(t *testing.T, conn net.Conn, ticket Ticket, seq uint64, payload []byte) {
	t.Helper()
	if err := writeFrame(conn, ticket.seal(seq, false, payload)); err != nil {
		t.Fatal(err)
	}
}

func TestRelayTLSForwardsBothDirectionsAndRejectsReplays(t *testing.T) {
	listener := testTLSListener(t)
	hub := NewHub(nil)
	go func() { _ = hub.ServeTLS(listener) }()

	rule := Rule{Client: NewTicket(51901), Exit: NewTicket(51901), Account: 7}
	var stats map[int64]Stats
	if err := hub.Sync(map[int64]Rule{1: rule}, &stats); err != nil {
		t.Fatal(err)
	}
	client := dialRelayTLS(t, listener.Addr().String())
	exit := dialRelayTLS(t, listener.Addr().String())

	// Register the two TLS legs. The empty frame is an authenticated keepalive.
	sendSealed(t, client, rule.Client, 1, nil)
	if frame, err := readFrame(client); err != nil || len(frame) != header+1 || frame[header] != 0 {
		t.Fatalf("first client keepalive reply = %x, %v", frame, err)
	}
	sendSealed(t, exit, rule.Exit, 1, nil)
	if frame, err := readFrame(exit); err != nil || len(frame) != header+1 || frame[header] != 1 {
		t.Fatalf("exit keepalive reply = %x, %v", frame, err)
	}
	// The client's next keepalive now observes a ready peer.
	sendSealed(t, client, rule.Client, 2, nil)
	if frame, err := readFrame(client); err != nil || len(frame) != header+1 || frame[header] != 1 {
		t.Fatalf("ready client keepalive reply = %x, %v", frame, err)
	}

	readPayload := func(conn net.Conn, want []byte) {
		t.Helper()
		frame, err := readFrame(conn)
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		if payload := frame[header:]; !bytes.Equal(payload, want) {
			t.Fatalf("relayed payload = %q, want %q", payload, want)
		}
	}
	sendSealed(t, client, rule.Client, 3, []byte("client-to-exit"))
	readPayload(exit, []byte("client-to-exit"))
	sendSealed(t, exit, rule.Exit, 2, []byte("exit-to-client"))
	readPayload(client, []byte("exit-to-client"))

	// Sync observes authenticated traffic and keeps aggregate counters per rule.
	time.Sleep(20 * time.Millisecond)
	if err := hub.Sync(map[int64]Rule{1: rule}, &stats); err != nil {
		t.Fatal(err)
	}
	if !stats[1].Active || stats[1].Transport != "TLS" || stats[1].Upload == 0 || stats[1].Download == 0 {
		t.Fatalf("unexpected TLS relay stats: %+v", stats[1])
	}

	// A duplicate sequence number is never forwarded; the offending stream is closed.
	sendSealed(t, client, rule.Client, 3, []byte("replayed"))
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("replaying stream was kept open")
	}
	exit.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if n, err := exit.Read(make([]byte, 1)); err == nil {
		t.Fatalf("replayed payload was forwarded (%d bytes)", n)
	}

	// A fresh TLS stream with a fresh sequence number resumes the same binding.
	reconnected := dialRelayTLS(t, listener.Addr().String())
	sendSealed(t, reconnected, rule.Client, 4, []byte("next-valid"))
	readPayload(exit, []byte("next-valid"))

	// Removing a rule stops forwarding immediately even on an established stream.
	if err := hub.Sync(nil, &stats); err != nil {
		t.Fatal(err)
	}
	sendSealed(t, reconnected, rule.Client, 5, []byte("after-revoke"))
	sendSealed(t, exit, rule.Exit, 3, []byte("exit-still-works"))
	for name, conn := range map[string]net.Conn{"client": reconnected, "exit": exit} {
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatalf("%s received %d bytes after its relay rule was removed", name, n)
		}
	}
}

func TestRelayTLSRejectsBadFrames(t *testing.T) {
	listener := testTLSListener(t)
	hub := NewHub(nil)
	go func() { _ = hub.ServeTLS(listener) }()
	rule := Rule{Client: NewTicket(51901), Exit: NewTicket(51901), Account: 1}
	var stats map[int64]Stats
	_ = hub.Sync(map[int64]Rule{1: rule}, &stats)
	exit := dialRelayTLS(t, listener.Addr().String())
	client := dialRelayTLS(t, listener.Addr().String())

	// Oversized length prefix is rejected and closes the stream.
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], maxPacket+1)
	if _, err := client.Write(size[:]); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("relay kept an invalid oversized frame stream open")
	}

	// A modified frame must not register the client's binding.
	forged := rule.Client.seal(1, false, []byte("x"))
	forged[header] ^= 0xff
	other := dialRelayTLS(t, listener.Addr().String())
	if err := writeFrame(other, forged); err != nil {
		t.Fatal(err)
	}
	// exit can still register, but no peer becomes ready from the forged client.
	sendSealed(t, exit, rule.Exit, 1, nil)
	if frame, err := readFrame(exit); err != nil || frame[header] != 0 {
		t.Fatalf("exit became ready from a forged client frame: %x, %v", frame, err)
	}
}
