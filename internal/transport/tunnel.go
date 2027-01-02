package transport

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"meshway/internal/relay"
)

type Tunnel struct {
	link    *relay.Link
	device  *device.Device
	cleanup func()
}

const tunnelMTU = 1280

func NewKeyPair() (private, public string, err error) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(privateKey.Bytes()), base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()), nil
}

func Start(privateKey, peerKey, controlServer, address, address6 string, ticket relay.Ticket) (*Tunnel, error) {
	private, err := decodeKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	peer, err := decodeKey(peerKey)
	if err != nil {
		return nil, fmt.Errorf("invalid exit key: %w", err)
	}
	bind := relay.NewBind(controlServer)
	const endpoint = "127.0.0.1:1"
	link, err := bind.Set(endpoint, ticket)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			link.Close()
		}
	}()
	interfaceDevice, err := tun.CreateTUN("Meshway", tunnelMTU)
	if err != nil {
		return nil, fmt.Errorf("create Meshway tunnel interface: %w", err)
	}
	engine := device.NewDevice(interfaceDevice, bind, device.NewLogger(device.LogLevelError, "meshway: "))
	configuration := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n", hex.EncodeToString(private), hex.EncodeToString(peer), endpoint)
	if err := engine.IpcSet(configuration); err != nil {
		engine.Close()
		return nil, fmt.Errorf("configure WireGuard tunnel: %w", err)
	}
	if err := engine.Up(); err != nil {
		engine.Close()
		return nil, fmt.Errorf("start WireGuard tunnel: %w", err)
	}
	interfaceName, err := interfaceDevice.Name()
	if err != nil {
		engine.Close()
		return nil, fmt.Errorf("get tunnel interface name: %w", err)
	}
	cleanup, err := installRoutes(interfaceName, address, address6, link.Address(), controlServer)
	if err != nil {
		engine.Close()
		return nil, err
	}
	success = true
	return &Tunnel{link: link, device: engine, cleanup: cleanup}, nil
}

func (t *Tunnel) Healthy() bool {
	if !t.link.Healthy() {
		return false
	}
	st, e := t.device.IpcGet()
	if e != nil {
		return false
	}
	for _, l := range strings.Split(st, "\n") {
		if strings.HasPrefix(l, "last_handshake_time_sec=") && l != "last_handshake_time_sec=0" {
			return true
		}
	}
	return false
}
func (t *Tunnel) Close() {
	if t == nil {
		return
	}
	t.link.Close()
	if t.cleanup != nil {
		t.cleanup()
	}
	if t.device != nil {
		t.device.Close()
	}
}

func decodeKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("expected a base64-encoded 32-byte key")
	}
	return key, nil
}

func ResolveEndpoint(endpoint string) ([]net.IP, error) {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return []net.IP{ip}, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("endpoint did not resolve")
	}
	return ips, nil
}
