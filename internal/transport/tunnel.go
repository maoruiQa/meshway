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

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type Tunnel struct {
	device    *device.Device
	cleanup   func()
}

const tunnelMTU = 1280

func NewKeyPair() (private, public string, err error) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(privateKey.Bytes()), base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()), nil
}

func Start(privateKey, peerKey, endpoint, controlServer, address, address6 string) (*Tunnel, error) {
	if endpoint == "" {
		return nil, errors.New("exit endpoint is empty")
	}
	private, err := decodeKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	peer, err := decodeKey(peerKey)
	if err != nil {
		return nil, fmt.Errorf("invalid exit key: %w", err)
	}
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return nil, errors.New("exit endpoint must be host:port")
	}
	interfaceDevice, err := tun.CreateTUN("Meshway", tunnelMTU)
	if err != nil {
		return nil, fmt.Errorf("create Meshway tunnel interface: %w", err)
	}
	engine := device.NewDevice(interfaceDevice, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "meshway: "))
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
	cleanup, err := installRoutes(interfaceName, address, address6, endpoint, controlServer)
	if err != nil {
		engine.Close()
		return nil, err
	}
	return &Tunnel{device: engine, cleanup: cleanup}, nil
}

func (t *Tunnel) Close() {
	if t == nil {
		return
	}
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
