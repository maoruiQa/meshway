package exitagent

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"meshway/internal/control"
	"meshway/internal/relay"
	"net"
	"strings"
)

type preparedPeer struct {
	virtual   string
	keyHex    string
	address   string
	address6  string
	publicKey string
	ticket    relay.Ticket
}

// prepareExitPeers validates the control-plane peer snapshot and renders the
// incremental WireGuard configuration. Existing peers are updated in place;
// peers absent from the snapshot are removed. It never trusts a client-supplied
// endpoint: the only endpoint is the local virtual address consumed by relay.Bind.
func prepareExitPeers(nodeID int64, peers []control.Node, configured map[string]bool) ([]preparedPeer, string, error) {
	if configured == nil {
		return nil, "", errors.New("peer state is unavailable")
	}
	var config strings.Builder
	prepared := make([]preparedPeer, 0, len(peers))
	current := make(map[string]bool, len(peers))
	seenVirtual := make(map[string]bool, len(peers))
	for _, peer := range peers {
		if peer.Relay == nil || peer.ID == nodeID {
			return nil, "", errors.New("invalid relayed peer")
		}
		address := net.ParseIP(peer.Address)
		address6 := net.ParseIP(peer.Address6)
		if address.To4() == nil || address6 == nil || address6.To4() != nil {
			return nil, "", errors.New("invalid relayed peer")
		}
		if len(peer.Relay.Key) != 32 || peer.Relay.Port < 1 || peer.Relay.Port > 65535 {
			return nil, "", errors.New("invalid relayed peer ticket")
		}
		key, err := base64.StdEncoding.DecodeString(peer.PublicKey)
		if err != nil || len(key) != 32 {
			return nil, "", errors.New("control service sent an invalid peer key")
		}
		keyHex := hex.EncodeToString(key)
		virtual := address.String() + ":1"
		if seenVirtual[virtual] || current[keyHex] {
			return nil, "", errors.New("control service sent a duplicate peer")
		}
		seenVirtual[virtual] = true
		current[keyHex] = true
		prepared = append(prepared, preparedPeer{virtual: virtual, keyHex: keyHex, address: address.String(), address6: address6.String(), publicKey: peer.PublicKey, ticket: *peer.Relay})
		fmt.Fprintf(&config, "public_key=%s\n", keyHex)
		if configured[keyHex] {
			config.WriteString("update_only=true\nreplace_allowed_ips=true\n")
		}
		fmt.Fprintf(&config, "endpoint=%s\n", virtual)
		fmt.Fprintf(&config, "allowed_ip=%s/32\nallowed_ip=%s/128\n", address.String(), address6.String())
	}
	for key := range configured {
		if !current[key] {
			fmt.Fprintf(&config, "public_key=%s\nremove=true\n", key)
		}
	}
	config.WriteString("\n")
	return prepared, config.String(), nil
}
