//go:build linux

package exitagent

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"meshway/internal/control"
)

func Run(ctx context.Context, server, token string, nodeID int64, privateKey, address, address6, listenPort string) error {
	if os.Geteuid() != 0 {
		return errors.New("running a Meshway exit node requires root")
	}
	if err := requireURL(server); err != nil {
		return err
	}
	private, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(private) != 32 {
		return errors.New("invalid WireGuard private key")
	}
	port, err := strconv.Atoi(listenPort)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("exit endpoint must include a UDP port")
	}
	iface, err := tun.CreateTUN("MeshwayExit", 1380)
	if err != nil {
		return fmt.Errorf("create exit tunnel: %w", err)
	}
	name, err := iface.Name()
	if err != nil {
		iface.Close()
		return err
	}
	if strings.ContainsAny(name, " \t\r\n") {
		iface.Close()
		return errors.New("invalid exit interface name")
	}
	engine := device.NewDevice(iface, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "meshway-exit: "))
	defer engine.Close()
	if err := engine.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(private), port)); err != nil {
		return fmt.Errorf("configure exit tunnel: %w", err)
	}
	if err := engine.Up(); err != nil {
		return fmt.Errorf("start exit tunnel: %w", err)
	}
	cleanup, err := enableForwarding(name, address, address6, nodeID)
	if err != nil {
		return err
	}
	defer cleanup()
	client := &http.Client{Timeout: 12 * time.Second}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	configuredPeers := map[string]bool{}
	for {
		if err := syncPeers(client, server, token, nodeID, engine, configuredPeers); err != nil {
			fmt.Fprintln(os.Stderr, "Meshway exit sync:", err)
		}
		if err := heartbeat(client, server, token, nodeID); err != nil {
			fmt.Fprintln(os.Stderr, "Meshway exit heartbeat:", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func enableForwarding(iface, address, address6 string, nodeID int64) (func(), error) {
	if err := run("ip", "address", "replace", address+"/32", "dev", iface); err != nil {
		return nil, err
	}
	if err := run("ip", "-6", "address", "replace", address6+"/128", "dev", iface); err != nil {
		return nil, err
	}
	if err := run("ip", "link", "set", "dev", iface, "up"); err != nil {
		return nil, err
	}
	if err := run("ip", "route", "replace", "10.239.0.0/16", "dev", iface); err != nil {
		return nil, err
	}
	if err := run("ip", "-6", "route", "replace", "fd42:6d65:7368:1::/64", "dev", iface); err != nil {
		return nil, err
	}
	ipv4, err := output("sysctl", "-n", "net.ipv4.ip_forward")
	if err != nil {
		return nil, err
	}
	ipv6, err := output("sysctl", "-n", "net.ipv6.conf.all.forwarding")
	if err != nil {
		return nil, err
	}
	restoreForwarding := func() {
		_ = run("sysctl", "-w", "net.ipv4.ip_forward="+ipv4)
		_ = run("sysctl", "-w", "net.ipv6.conf.all.forwarding="+ipv6)
	}
	if err := run("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		return nil, err
	}
	if err := run("sysctl", "-w", "net.ipv6.conf.all.forwarding=1"); err != nil {
		restoreForwarding()
		return nil, err
	}
	table := fmt.Sprintf("meshway_%d_%d", nodeID, os.Getpid())
	if err := run("nft", "add", "table", "inet", table); err != nil {
		restoreForwarding()
		return nil, err
	}
	if err := run("nft", "add", "chain", "inet", table, "postrouting", "{", "type", "nat", "hook", "postrouting", "priority", "srcnat", ";", "policy", "accept", ";", "}"); err != nil {
		_ = run("nft", "delete", "table", "inet", table)
		restoreForwarding()
		return nil, err
	}
	if err := run("nft", "add", "rule", "inet", table, "postrouting", "oifname", "!=", iface, "ip", "saddr", "10.239.0.0/16", "masquerade"); err != nil {
		_ = run("nft", "delete", "table", "inet", table)
		restoreForwarding()
		return nil, err
	}
	if err := run("nft", "add", "rule", "inet", table, "postrouting", "oifname", "!=", iface, "ip6", "saddr", "fd42:6d65:7368:1::/64", "masquerade"); err != nil {
		_ = run("nft", "delete", "table", "inet", table)
		restoreForwarding()
		return nil, err
	}
	return func() {
		_ = run("nft", "delete", "table", "inet", table)
		_ = run("sysctl", "-w", "net.ipv4.ip_forward="+ipv4)
		_ = run("sysctl", "-w", "net.ipv6.conf.all.forwarding="+ipv6)
		_ = run("ip", "route", "del", "10.239.0.0/16", "dev", iface)
		_ = run("ip", "-6", "route", "del", "fd42:6d65:7368:1::/64", "dev", iface)
	}, nil
}

func syncPeers(client *http.Client, server, token string, nodeID int64, engine *device.Device, configuredPeers map[string]bool) error {
	request, err := http.NewRequest(http.MethodGet, server+"/api/v1/exit/peers?node_id="+strconv.FormatInt(nodeID, 10), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			if err := engine.IpcSet("replace_peers=true\n\n"); err == nil {
				for key := range configuredPeers {
					delete(configuredPeers, key)
				}
			}
		}
		return fmt.Errorf("control service returned %s", response.Status)
	}
	var peers []control.Node
	if err := json.NewDecoder(response.Body).Decode(&peers); err != nil {
		return err
	}
	var config strings.Builder
	if configuredPeers == nil {
		return errors.New("peer state is unavailable")
	}
	currentPeers := make(map[string]bool, len(peers))
	for _, peer := range peers {
		key, err := base64.StdEncoding.DecodeString(peer.PublicKey)
		if err != nil || len(key) != 32 {
			return errors.New("control service sent an invalid peer key")
		}
		keyHex := hex.EncodeToString(key)
		currentPeers[keyHex] = true
		fmt.Fprintf(&config, "public_key=%s\n", keyHex)
		if configuredPeers[keyHex] {
			config.WriteString("update_only=true\nreplace_allowed_ips=true\n")
		}
		fmt.Fprintf(&config, "allowed_ip=%s/32\nallowed_ip=%s/128\n", peer.Address, peer.Address6)
	}
	for key := range configuredPeers {
		if !currentPeers[key] {
			fmt.Fprintf(&config, "public_key=%s\nremove=true\n", key)
		}
	}
	config.WriteString("\n")
	if err := engine.IpcSet(config.String()); err != nil {
		return err
	}
	for key := range configuredPeers {
		delete(configuredPeers, key)
	}
	for key := range currentPeers {
		configuredPeers[key] = true
	}
	return nil
}

func heartbeat(client *http.Client, server, token string, nodeID int64) error {
	body, _ := json.Marshal(map[string]int64{"node_id": nodeID})
	request, err := http.NewRequest(http.MethodPost, server+"/api/v1/nodes/heartbeat", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("control service returned %s", response.Status)
	}
	return nil
}

func requireURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Scheme != "https" {
		return errors.New("exit agent requires an HTTPS Meshway server")
	}
	return nil
}

func run(name string, args ...string) error {
	if _, err := output(name, args...); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func output(name string, args ...string) (string, error) {
	b, err := exec.Command(name, args...).CombinedOutput()
	text := strings.TrimSpace(string(b))
	if err != nil {
		return text, fmt.Errorf("%s: %w: %s", name, err, text)
	}
	return text, nil
}
