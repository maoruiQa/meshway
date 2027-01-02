package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"meshway/internal/control"
	"meshway/internal/relay"
	"net/netip"
	"os"
	"testing"
	"time"
)

// Opt in only with a dedicated test account and an approved Linux exit.
// Exercise real WireGuard and Internet routing without touching host routes.
func TestInternetExit(t *testing.T) {
	server := os.Getenv("MW_TEST_SERVER")
	if server == "" {
		t.Skip("no integration server")
	}
	var login struct {
		Token string `json:"access_token"`
	}
	if e := call(server, "POST", "/api/v1/auth/login", "", map[string]string{"name": os.Getenv("MW_TEST_USER"), "password": os.Getenv("MW_TEST_PASSWORD")}, &login); e != nil {
		t.Fatal(e)
	}
	key, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	var client struct {
		Token string       `json:"access_token"`
		Node  control.Node `json:"node"`
	}
	if e := call(server, "POST", "/api/v1/client", login.Token, map[string]string{"name": "test", "public_key": base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())}, &client); e != nil {
		t.Fatal(e)
	}
	defer call(server, "POST", "/api/v1/auth/logout", client.Token, struct{}{}, nil)
	var exits []control.Node
	if e := call(server, "GET", "/api/v1/exits", client.Token, nil, &exits); e != nil || len(exits) != 1 {
		t.Fatal("expected a single test exit", e)
	}
	var result struct {
		Relay relay.Ticket `json:"relay"`
	}
	if e := call(server, "POST", "/api/v1/connect", client.Token, map[string]int64{"client_id": client.Node.ID, "exit_id": exits[0].ID}, &result); e != nil {
		t.Fatal(e)
	}
	bind := relay.NewBind(server)
	l, e := bind.Set("127.0.0.1:1", result.Relay)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	tun := tuntest.NewChannelTUN()
	d := device.NewDevice(tun.TUN(), bind, device.NewLogger(device.LogLevelError, "test: "))
	defer d.Close()
	peer, _ := base64.StdEncoding.DecodeString(exits[0].PublicKey)
	if e := d.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:1\nallowed_ip=0.0.0.0/0\n", key.Bytes(), peer)); e != nil {
		t.Fatal(e)
	}
	if e := d.Up(); e != nil {
		t.Fatal(e)
	}
	dst := netip.MustParseAddr("1.1.1.1")
	src := netip.MustParseAddr(client.Node.Address)
	deadline := time.After(28 * time.Second)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-deadline:
			t.Fatal("no egress reply; relay ready:", l.Healthy())
		case <-tick.C:
			b := tuntest.Ping(dst, src)
			fixChecksum(b[:20], 10)
			fixChecksum(b[20:], 2)
			tun.Outbound <- b
		case b := <-tun.Inbound:
			if len(b) >= 28 && b[9] == 1 && b[20] == 0 && netip.AddrFrom4([4]byte(b[12:16])) == dst && netip.AddrFrom4([4]byte(b[16:20])) == src {
				t.Log("WireGuard ICMP reply", dst, "to", src)
				return
			}
		}
	}
}

func fixChecksum(b []byte, offset int) {
	binary.BigEndian.PutUint16(b[offset:], 0)
	var s uint32
	for i := 0; i < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s > 65535 {
		s = (s & 65535) + (s >> 16)
	}
	binary.BigEndian.PutUint16(b[offset:], ^uint16(s))
}
