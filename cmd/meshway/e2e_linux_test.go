//go:build linux

package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"meshway/internal/control"
	"meshway/internal/relay"
)

// TestIsolatedExitE2E is an opt-in end-to-end exercise of a disposable Meshway
// stack. It runs a channel TUN so it never changes host routes. Required env:
//
//	MW_E2E_SERVER           HTTPS origin of the disposable control service
//	MW_E2E_USER/PASSWORD    temporary normal account
//	MW_E2E_ADMIN_PASSWORD   disposable administrator password
//
// Optional: MW_E2E_NFT_BLOCK=1 lets the root-run test temporarily drop relay
// UDP for one port in its own nftables table to verify TLS fallback.
func TestIsolatedExitE2E(t *testing.T) {
	server := strings.TrimRight(os.Getenv("MW_E2E_SERVER"), "/")
	if server == "" {
		t.Skip("set MW_E2E_SERVER to run the isolated exit E2E")
	}
	user, password := os.Getenv("MW_E2E_USER"), os.Getenv("MW_E2E_PASSWORD")
	adminPassword := os.Getenv("MW_E2E_ADMIN_PASSWORD")
	if user == "" || password == "" || adminPassword == "" {
		t.Fatal("MW_E2E_USER, MW_E2E_PASSWORD and MW_E2E_ADMIN_PASSWORD are required")
	}

	adminToken := e2eLogin(t, server, "admin", adminPassword)
	accountToken := e2eLogin(t, server, user, password)
	var exits []control.Node
	if err := call(server, http.MethodGet, "/api/v1/exits", accountToken, nil, &exits); err != nil {
		t.Fatalf("list exits: %v", err)
	}
	if len(exits) < 2 {
		t.Fatalf("expected two approved online exits, got %d", len(exits))
	}
	exitA, exitB := exits[0], exits[1]

	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	var enrolled struct {
		Node        control.Node `json:"node"`
		Token       string       `json:"access_token"`
		DeviceToken string       `json:"device_token"`
	}
	if err := call(server, http.MethodPost, "/api/v1/client", accountToken, map[string]string{
		"name": "e2e-linux-client", "public_key": publicKey,
	}, &enrolled); err != nil {
		t.Fatalf("enroll client: %v", err)
	}
	clientID := enrolled.Node.ID
	deviceToken := enrolled.Token

	var config struct {
		RelayPort int `json:"relay_port"`
	}
	if err := call(server, http.MethodGet, "/api/v1/config", "", nil, &config); err != nil || config.RelayPort < 1 {
		t.Fatalf("read server config: %v", err)
	}

	bind := relay.NewBind(server)
	channelTUN := tuntest.NewChannelTUN()
	engine := device.NewDevice(channelTUN.TUN(), bind, device.NewLogger(device.LogLevelError, "e2e: "))
	defer engine.Close()
	if err := engine.IpcSet(fmt.Sprintf("private_key=%x\n", privateKey.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := engine.Up(); err != nil {
		t.Fatal(err)
	}
	defer bind.Retain(nil)

	clientV4 := netip.MustParseAddr(enrolled.Node.Address)
	clientV6 := netip.MustParseAddr(enrolled.Node.Address6)
	targetV4 := netip.MustParseAddr("1.1.1.1")
	targetV6 := netip.MustParseAddr("2606:4700:4700::1111")

	setExit := func(t *testing.T, exit control.Node, ticket relay.Ticket) {
		t.Helper()
		peerKey, err := base64.StdEncoding.DecodeString(exit.PublicKey)
		if err != nil || len(peerKey) != 32 {
			t.Fatalf("invalid exit public key for %d", exit.ID)
		}
		if _, err := bind.Set("127.0.0.1:1", ticket); err != nil {
			t.Fatalf("set relay link: %v", err)
		}
		if err := engine.IpcSet(fmt.Sprintf("replace_peers=true\npublic_key=%x\nendpoint=127.0.0.1:1\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n", peerKey)); err != nil {
			t.Fatalf("configure exit peer: %v", err)
		}
		e2eDrain(channelTUN)
	}
	connect := func(t *testing.T, exit control.Node) {
		t.Helper()
		var result struct {
			Status         string       `json:"status"`
			Exit           control.Node `json:"exit"`
			Relay          relay.Ticket `json:"relay"`
			ClientAddress  string       `json:"client_address"`
			ClientAddress6 string       `json:"client_address6"`
		}
		if err := call(server, http.MethodPost, "/api/v1/connect", deviceToken, map[string]int64{
			"client_id": clientID, "exit_id": exit.ID,
		}, &result); err != nil {
			t.Fatalf("connect to exit %d: %v", exit.ID, err)
		}
		if result.Status != "selected" || result.Exit.ID != exit.ID || len(result.Relay.Key) != 32 || result.Relay.Port != config.RelayPort || result.ClientAddress != enrolled.Node.Address || result.ClientAddress6 != enrolled.Node.Address6 {
			t.Fatalf("unexpected connect response for exit %d: %+v", exit.ID, result)
		}
		setExit(t, exit, result.Relay)
	}
	v4Packet := func(seq uint16) []byte {
		b := tuntest.Ping(targetV4, clientV4)
		binary.BigEndian.PutUint16(b[24:], 0x4d57)
		binary.BigEndian.PutUint16(b[26:], seq)
		fixChecksum(b[:20], 10)
		fixChecksum(b[20:], 2)
		return b
	}
	matchV4Seq := func(seq uint16) func([]byte) bool {
		return func(b []byte) bool {
			return len(b) >= 28 && b[0]>>4 == 4 && b[9] == 1 && b[20] == 0 &&
				binary.BigEndian.Uint16(b[24:]) == 0x4d57 && binary.BigEndian.Uint16(b[26:]) == seq &&
				netip.AddrFrom4([4]byte(b[12:16])) == targetV4 && netip.AddrFrom4([4]byte(b[16:20])) == clientV4
		}
	}
	// Unique ICMP sequence numbers keep a late reply to an earlier probe from
	// being mistaken for traffic that crossed a revoked or disconnected path.
	exchangeV4 := func(seq uint16, timeout time.Duration) bool {
		return e2eExchange(t, channelTUN, func() []byte { return v4Packet(seq) }, matchV4Seq(seq), timeout)
	}
	v6Ping := func() []byte { return e2eIPv6Ping(targetV6, clientV6, 0x51e2, 1) }
	matchV6 := func(b []byte) bool { return e2eMatchIPv6PingReply(b, targetV6, clientV6, 0x51e2, 1) }

	// 1. Exit A: real IPv4, IPv6 and DNS-over-UDP traffic must return over WireGuard.
	connect(t, exitA)
	if !exchangeV4(1, 30*time.Second) {
		t.Fatal("exit A: no IPv4 ICMP reply through tunnel")
	}
	t.Logf("PASS exit A IPv4 ICMP through exit %d", exitA.ID)
	if !e2eExchange(t, channelTUN, v6Ping, matchV6, 20*time.Second) {
		t.Fatal("exit A: no IPv6 ICMPv6 reply through tunnel")
	}
	t.Logf("PASS exit A IPv6 ICMPv6 through exit %d", exitA.ID)
	const dnsPort = 41053
	const dnsID = 0x4d57
	dnsPacket := func() []byte { return e2eDNSQuery(clientV4, targetV4, dnsPort, dnsID) }
	matchDNS := func(b []byte) bool { return e2eMatchDNSReply(b, targetV4, clientV4, dnsPort, dnsID) }
	if !e2eExchange(t, channelTUN, dnsPacket, matchDNS, 20*time.Second) {
		t.Fatal("exit A: no DNS answer through tunnel")
	}
	t.Log("PASS exit A DNS-over-UDP answer with A record")
	stats := e2eWaitSession(t, server, adminToken, clientID, 10*time.Second, func(exit int64, s relay.Stats) bool {
		return exit == exitA.ID && s.Active && s.Transport == "UDP" && s.Upload > 0 && s.Download > 0
	})
	t.Logf("PASS exit A control session reports UDP upload=%d download=%d", stats.Upload, stats.Download)

	// 2. Disconnect: forwarding stops and the live session disappears.
	if err := call(server, http.MethodPost, "/api/v1/disconnect", deviceToken, struct{}{}, nil); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	e2eWaitNoSession(t, server, adminToken, clientID, 6*time.Second)
	time.Sleep(2 * time.Second)
	e2eDrain(channelTUN)
	if exchangeV4(2, 3*time.Second) {
		t.Fatal("disconnected client still received tunnel traffic")
	}
	t.Log("PASS disconnect removes live session and stops forwarding")

	// 3. Switch to exit B and verify fresh traffic.
	connect(t, exitB)
	if !exchangeV4(3, 30*time.Second) {
		t.Fatal("exit B: no IPv4 reply after switching exits")
	}
	t.Logf("PASS switched to exit %d; IPv4 reply received", exitB.ID)
	e2eWaitSession(t, server, adminToken, clientID, 10*time.Second, func(exit int64, s relay.Stats) bool {
		return exit == exitB.ID && s.Active && s.Transport == "UDP"
	})

	// 4. UDP block: clamp relay UDP in a disposable nftables table; the client
	// must fall back to TLS on TCP and keep forwarding.
	if os.Getenv("MW_E2E_NFT_BLOCK") == "1" {
		const blockTable = "mw_e2e_block"
		e2eNFTRun(t, "add", "table", "inet", blockTable)
		fallbackCleanup := func() { _ = exec.Command("nft", "delete", "table", "inet", blockTable).Run() }
		defer fallbackCleanup()
		e2eNFTRun(t, "add", "chain", "inet", blockTable, "output", "{", "type", "filter", "hook", "output", "priority", "0", ";", "policy", "accept", ";", "}")
		e2eNFTRun(t, "add", "rule", "inet", blockTable, "output", "udp", "dport", fmt.Sprint(config.RelayPort), "drop")
		e2eDrain(channelTUN)
		if !exchangeV4(4, 40*time.Second) {
			t.Fatal("after dropping relay UDP, traffic did not recover over TLS")
		}
		stats = e2eWaitSession(t, server, adminToken, clientID, 12*time.Second, func(exit int64, s relay.Stats) bool {
			return exit == exitB.ID && s.Active && s.Transport == "TLS"
		})
		t.Logf("PASS UDP blocked; TLS/TCP fallback carries traffic (upload=%d download=%d)", stats.Upload, stats.Download)
		fallbackCleanup()
	} else {
		t.Log("SKIP UDP fallback check: MW_E2E_NFT_BLOCK is not 1")
	}

	// 5. Revoke the connected exit while traffic is flowing.
	revokeAt := time.Now()
	if err := call(server, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%d/revoke", exitB.ID), adminToken, struct{}{}, nil); err != nil {
		t.Fatalf("revoke exit B: %v", err)
	}
	e2eWaitNoSession(t, server, adminToken, clientID, 6*time.Second)
	t.Logf("revoked exit %d; session gone after %s", exitB.ID, time.Since(revokeAt))
	time.Sleep(2 * time.Second)
	e2eDrain(channelTUN)
	probeAt := time.Now()
	if exchangeV4(5, 3*time.Second) {
		t.Fatalf("revoked exit kept forwarding traffic (reply after %s, %s after revoke)", time.Since(probeAt), time.Since(revokeAt))
	}
	if err := call(server, http.MethodPost, "/api/v1/connect", deviceToken, map[string]int64{"client_id": clientID, "exit_id": exitB.ID}, nil); !e2eAPIStatus(err, http.StatusConflict) {
		t.Fatalf("connect to revoked exit error = %v, want HTTP 409", err)
	}
	t.Logf("PASS revoking connected exit %d stops forwarding and rejects reconnect", exitB.ID)

	// 6. The remaining exit still works for the same device.
	connect(t, exitA)
	if !exchangeV4(6, 30*time.Second) {
		t.Fatal("remaining exit did not work after revoking the other exit")
	}
	t.Logf("PASS remaining exit %d still forwards traffic", exitA.ID)

	// 7. Revoke the client device: device session and forwarding end immediately.
	freshAccount := e2eLogin(t, server, user, password)
	if err := call(server, http.MethodPost, fmt.Sprintf("/api/v1/nodes/%d/revoke", clientID), freshAccount, struct{}{}, nil); err != nil {
		t.Fatalf("revoke client: %v", err)
	}
	e2eWaitNoSession(t, server, adminToken, clientID, 6*time.Second)
	if err := call(server, http.MethodGet, "/api/v1/me", deviceToken, nil, nil); !e2eAPIStatus(err, http.StatusUnauthorized) {
		t.Fatalf("revoked device token error = %v, want HTTP 401", err)
	}
	time.Sleep(2 * time.Second)
	e2eDrain(channelTUN)
	if exchangeV4(7, 3*time.Second) {
		t.Fatal("revoked client kept receiving tunnel traffic")
	}
	t.Log("PASS revoking client device invalidates session and stops forwarding")
}

func e2eLogin(t *testing.T, server, name, password string) string {
	t.Helper()
	var out struct {
		User  control.User `json:"user"`
		Token string       `json:"access_token"`
	}
	if err := call(server, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"name": name, "password": password}, &out); err != nil {
		t.Fatalf("login %s: %v", name, err)
	}
	if out.Token == "" || out.User.MustChange {
		t.Fatalf("login %s returned an unusable session (must_change=%v)", name, out.User.MustChange)
	}
	return out.Token
}

type e2eAdminView struct {
	Sessions map[int64]struct {
		Exit  int64       `json:"exit"`
		Stats relay.Stats `json:"stats"`
	} `json:"sessions"`
}

func e2eWaitSession(t *testing.T, server, adminToken string, clientID int64, timeout time.Duration, ready func(exit int64, stats relay.Stats) bool) relay.Stats {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last relay.Stats
	for {
		var view e2eAdminView
		if err := call(server, http.MethodGet, "/api/v1/admin", adminToken, nil, &view); err != nil {
			t.Fatalf("read admin sessions: %v", err)
		}
		if session, ok := view.Sessions[clientID]; ok {
			last = session.Stats
			if ready(session.Exit, session.Stats) {
				return session.Stats
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("client %d session did not reach expected state; last stats=%+v", clientID, last)
		}
		time.Sleep(400 * time.Millisecond)
	}
}

func e2eWaitNoSession(t *testing.T, server, adminToken string, clientID int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		var view e2eAdminView
		if err := call(server, http.MethodGet, "/api/v1/admin", adminToken, nil, &view); err != nil {
			t.Fatalf("read admin sessions: %v", err)
		}
		if _, ok := view.Sessions[clientID]; !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("client %d session was not removed", clientID)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func e2eAPIStatus(err error, status int) bool {
	var detail *apiError
	return errors.As(err, &detail) && detail.Status == status
}

func e2eDrain(tun *tuntest.ChannelTUN) int {
	n := 0
	for {
		select {
		case <-tun.Inbound:
			n++
		default:
			return n
		}
	}
}

func e2eExchange(t *testing.T, tun *tuntest.ChannelTUN, packet func() []byte, match func([]byte) bool, timeout time.Duration) bool {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(700 * time.Millisecond)
	defer tick.Stop()
	send := func() {
		select {
		case tun.Outbound <- packet():
		default:
		}
	}
	send()
	for {
		select {
		case b := <-tun.Inbound:
			if match(b) {
				return true
			}
		case <-tick.C:
			send()
		case <-deadline.C:
			return false
		}
	}
}

func e2eNFTRun(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
		t.Fatalf("nft %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
}

func e2eChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func e2eIPv6Ping(dst, src netip.Addr, id, seq uint16) []byte {
	icmp := make([]byte, 16)
	icmp[0] = 128 // echo request
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], []byte("meshway!"))
	pseudo := make([]byte, 0, 40+len(icmp))
	pseudo = append(pseudo, src.AsSlice()...)
	pseudo = append(pseudo, dst.AsSlice()...)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(icmp)))
	pseudo = append(pseudo, length[:]...)
	pseudo = append(pseudo, 0, 0, 0, 58)
	pseudo = append(pseudo, icmp...)
	binary.BigEndian.PutUint16(icmp[2:], e2eChecksum(pseudo))
	packet := make([]byte, 40+len(icmp))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:], uint16(len(icmp)))
	packet[6] = 58
	packet[7] = 64
	copy(packet[8:24], src.AsSlice())
	copy(packet[24:40], dst.AsSlice())
	copy(packet[40:], icmp)
	return packet
}

func e2eMatchIPv6PingReply(b []byte, target, client netip.Addr, id, seq uint16) bool {
	if len(b) < 48 || b[0]>>4 != 6 || b[6] != 58 {
		return false
	}
	if string(b[8:24]) != string(target.AsSlice()) || string(b[24:40]) != string(client.AsSlice()) {
		return false
	}
	icmp := b[40:]
	return icmp[0] == 129 && binary.BigEndian.Uint16(icmp[4:]) == id && binary.BigEndian.Uint16(icmp[6:]) == seq
}

func e2eDNSQuery(src, dst netip.Addr, sport, id uint16) []byte {
	name := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	dns := make([]byte, 12+len(name)+4)
	binary.BigEndian.PutUint16(dns[0:], id)
	binary.BigEndian.PutUint16(dns[2:], 0x0100)
	binary.BigEndian.PutUint16(dns[4:], 1)
	copy(dns[12:], name)
	off := 12 + len(name)
	binary.BigEndian.PutUint16(dns[off:], 1)
	binary.BigEndian.PutUint16(dns[off+2:], 1)
	udp := make([]byte, 8+len(dns))
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], 53)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], dns)
	packet := make([]byte, 20+len(udp))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	binary.BigEndian.PutUint16(packet[4:], 0x1234)
	binary.BigEndian.PutUint16(packet[6:], 0x4000)
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], src.AsSlice())
	copy(packet[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(packet[10:], e2eChecksum(packet[:20]))
	copy(packet[20:], udp)
	return packet
}

func e2eMatchDNSReply(b []byte, server, client netip.Addr, sport, id uint16) bool {
	if len(b) < 20+8+12 || b[0]>>4 != 4 || b[9] != 17 {
		return false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl+8+12 {
		return false
	}
	if string(b[12:16]) != string(server.AsSlice()) || string(b[16:20]) != string(client.AsSlice()) {
		return false
	}
	udp := b[ihl:]
	if binary.BigEndian.Uint16(udp[0:]) != 53 || binary.BigEndian.Uint16(udp[2:]) != sport {
		return false
	}
	dns := udp[8:]
	if binary.BigEndian.Uint16(dns[0:]) != id {
		return false
	}
	flags := binary.BigEndian.Uint16(dns[2:])
	if flags&0x8000 == 0 || flags&0x000f != 0 {
		return false
	}
	questions := int(binary.BigEndian.Uint16(dns[4:]))
	answers := int(binary.BigEndian.Uint16(dns[6:]))
	if questions != 1 || answers == 0 {
		return false
	}
	off, ok := e2eSkipDNSName(dns, 12)
	if !ok || off+4 > len(dns) {
		return false
	}
	off += 4
	for i := 0; i < answers; i++ {
		off, ok = e2eSkipDNSName(dns, off)
		if !ok || off+10 > len(dns) {
			return false
		}
		recordType := binary.BigEndian.Uint16(dns[off:])
		recordClass := binary.BigEndian.Uint16(dns[off+2:])
		rdLength := int(binary.BigEndian.Uint16(dns[off+8:]))
		off += 10
		if off+rdLength > len(dns) {
			return false
		}
		if recordType == 1 && recordClass == 1 && rdLength == 4 && binary.BigEndian.Uint32(dns[off:]) != 0 {
			return true
		}
		off += rdLength
	}
	return false
}

func e2eSkipDNSName(message []byte, off int) (int, bool) {
	for off < len(message) {
		length := int(message[off])
		if length == 0 {
			return off + 1, true
		}
		if length&0xc0 == 0xc0 {
			if off+2 > len(message) {
				return 0, false
			}
			return off + 2, true
		}
		off += 1 + length
	}
	return 0, false
}
