package relay_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"meshway/internal/relay"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestWireGuardThroughRelay(t *testing.T) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	hub := relay.NewHub(u)
	go hub.ServeUDP()
	port := u.LocalAddr().(*net.UDPAddr).Port
	rule := relay.Rule{Client: relay.NewTicket(port), Exit: relay.NewTicket(port), Account: 1}
	var stats map[int64]relay.Stats
	hub.Sync(map[int64]relay.Rule{1: rule}, &stats)
	a, _ := ecdh.X25519().GenerateKey(rand.Reader)
	b, _ := ecdh.X25519().GenerateKey(rand.Reader)
	start := func(k, peer *ecdh.PrivateKey, ticket relay.Ticket) *tuntest.ChannelTUN {
		bind := relay.NewBind("https://127.0.0.1")
		l, e := bind.Set("127.0.0.1:1", ticket)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(l.Close)
		tun := tuntest.NewChannelTUN()
		d := device.NewDevice(tun.TUN(), bind, device.NewLogger(device.LogLevelError, "test: "))
		t.Cleanup(d.Close)
		if e := d.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:1\nallowed_ip=0.0.0.0/0\n", k.Bytes(), peer.PublicKey().Bytes())); e != nil {
			t.Fatal(e)
		}
		if e := d.Up(); e != nil {
			t.Fatal(e)
		}
		return tun
	}
	x := start(b, a, rule.Exit)
	c := start(a, b, rule.Client)
	time.Sleep(150 * time.Millisecond)
	src, dst := netip.MustParseAddr("10.239.0.1"), netip.MustParseAddr("1.1.1.1")
	check := func(sender, receiver *tuntest.ChannelTUN, want []byte) {
		t.Helper()
		sender.Outbound <- want
		select {
		case got := <-receiver.Inbound:
			if !bytes.Equal(want, got) {
				t.Fatal("packet mismatch")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("packet not relayed")
		}
	}
	check(c, x, tuntest.Ping(dst, src))
	check(x, c, tuntest.Ping(src, dst))
	hub.Sync(map[int64]relay.Rule{1: rule}, &stats)
	if !stats[1].Active || stats[1].Download == 0 || stats[1].Upload == 0 {
		t.Fatal(stats)
	}
	hub.Sync(nil, &stats)
	c.Outbound <- tuntest.Ping(dst, src)
	select {
	case <-x.Inbound:
		t.Fatal("revoked mapping still forwarded")
	case <-time.After(200 * time.Millisecond):
	}
}
