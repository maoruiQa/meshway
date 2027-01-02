package exitagent

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"meshway/internal/control"
	"meshway/internal/relay"
	"strings"
	"testing"
)

func testPeer(t *testing.T, id int64, address, address6 string) (control.Node, string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	ticket := relay.NewTicket(51901)
	return control.Node{ID: id, Role: "client", Address: address, Address6: address6, PublicKey: public, Relay: &ticket}, hex.EncodeToString(key.PublicKey().Bytes())
}

func TestPrepareExitPeersInitialUpdateAndRemoval(t *testing.T) {
	first, key1 := testPeer(t, 10, "10.239.0.1", "fd42:6d65:7368:1::1")
	second, key2 := testPeer(t, 11, "10.239.0.2", "fd42:6d65:7368:1::2")
	prepared, config, err := prepareExitPeers(99, []control.Node{first, second}, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared) != 2 {
		t.Fatalf("prepared %d peers, want 2", len(prepared))
	}
	for _, want := range []string{
		"public_key=" + key1, "endpoint=10.239.0.1:1", "allowed_ip=10.239.0.1/32", "allowed_ip=fd42:6d65:7368:1::1/128",
		"public_key=" + key2, "endpoint=10.239.0.2:1", "allowed_ip=10.239.0.2/32", "allowed_ip=fd42:6d65:7368:1::2/128",
	} {
		if !strings.Contains(config, want) {
			t.Errorf("initial config missing %q:\n%s", want, config)
		}
	}
	if strings.Contains(config, "remove=true") || strings.Contains(config, "update_only=true") {
		t.Fatalf("initial config should only add peers:\n%s", config)
	}

	third, key3 := testPeer(t, 12, "10.239.0.3", "fd42:6d65:7368:1::3")
	configured := map[string]bool{key1: true, key2: true}
	prepared, config, err = prepareExitPeers(99, []control.Node{first, third}, configured)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared) != 2 || prepared[0].virtual != "10.239.0.1:1" || prepared[1].virtual != "10.239.0.3:1" {
		t.Fatalf("prepared peers = %+v", prepared)
	}
	if !strings.Contains(config, "public_key="+key1+"\nupdate_only=true\nreplace_allowed_ips=true\n") {
		t.Errorf("existing peer was not updated in place:\n%s", config)
	}
	if !strings.Contains(config, "public_key="+key2+"\nremove=true\n") {
		t.Errorf("vanished peer was not removed:\n%s", config)
	}
	if !strings.Contains(config, "public_key="+key3+"\nendpoint=10.239.0.3:1\n") || strings.Contains(config, "public_key="+key3+"\nupdate_only=true") {
		t.Errorf("new peer has wrong add/update framing:\n%s", config)
	}
	if strings.Contains(config, "endpoint="+first.PublicKey) {
		t.Errorf("peer public key leaked into endpoint:\n%s", config)
	}
}

func TestPrepareExitPeersRejectsUnsafeOrMalformedPeers(t *testing.T) {
	valid, _ := testPeer(t, 10, "10.239.0.1", "fd42:6d65:7368:1::1")
	noRelay := valid
	noRelay.Relay = nil
	ipv6Prefix := valid
	ipv6Prefix.Address = "fd42:6d65:7368:1::9"
	ipv4AsV6 := valid
	ipv4AsV6.Address6 = "10.239.0.9"
	badKey := valid
	badKey.PublicKey = "not-a-wireguard-key"
	badTicket := valid
	ticket := *valid.Relay
	ticket.Key = []byte{1, 2, 3}
	badTicket.Relay = &ticket
	duplicateAddress, _ := testPeer(t, 11, "10.239.0.1", "fd42:6d65:7368:1::2")
	duplicateKey, _ := testPeer(t, 12, "10.239.0.3", "fd42:6d65:7368:1::3")
	duplicateKey.PublicKey = valid.PublicKey

	cases := map[string]struct {
		nodeID int64
		peers  []control.Node
		cached map[string]bool
	}{
		"nil peer state":  {99, []control.Node{valid}, nil},
		"no relay ticket": {99, []control.Node{noRelay}, map[string]bool{}},
		"self peer":       {10, []control.Node{valid}, map[string]bool{}},
		"ipv6 as ipv4":    {99, []control.Node{ipv6Prefix}, map[string]bool{}},
		"ipv4 as ipv6":    {99, []control.Node{ipv4AsV6}, map[string]bool{}},
		"bad public key":  {99, []control.Node{badKey}, map[string]bool{}},
		"bad ticket":      {99, []control.Node{badTicket}, map[string]bool{}},
		"duplicate addr":  {99, []control.Node{valid, duplicateAddress}, map[string]bool{}},
		"duplicate key":   {99, []control.Node{valid, duplicateKey}, map[string]bool{}},
	}
	for name, tc := range cases {
		if _, _, err := prepareExitPeers(tc.nodeID, tc.peers, tc.cached); err == nil {
			t.Errorf("%s: invalid peer snapshot was accepted", name)
		}
	}

	// An empty valid snapshot removes every peer the agent previously installed.
	key := hex.EncodeToString(mustKeyBytes(t, valid.PublicKey))
	prepared, config, err := prepareExitPeers(99, nil, map[string]bool{key: true})
	if err != nil || len(prepared) != 0 {
		t.Fatalf("empty snapshot: prepared=%d err=%v", len(prepared), err)
	}
	if !strings.Contains(config, "public_key="+key+"\nremove=true\n") {
		t.Fatalf("empty snapshot did not remove the old peer:\n%s", config)
	}
}

func mustKeyBytes(t *testing.T, encoded string) []byte {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		t.Fatal("test key is invalid")
	}
	return key
}
