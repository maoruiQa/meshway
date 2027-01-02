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

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"meshway/internal/control"
	"meshway/internal/relay"
	"net"
)

func Run(ctx context.Context, server, token string, nodeID int64, privateKey, address, address6 string) error {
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
	if _, e := net.InterfaceByName("Meshway"); e == nil {
		return errors.New("disconnect the local VPN before sharing")
	}
	bind := relay.NewBind(server)
	defer bind.Retain(nil)
	iface, err := tun.CreateTUN("MeshwayExit", 1280)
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
	engine := device.NewDevice(iface, bind, device.NewLogger(device.LogLevelError, "meshway-exit: "))
	defer engine.Close()
	if err := engine.IpcSet(fmt.Sprintf("private_key=%s\n", hex.EncodeToString(private))); err != nil {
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
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	configuredPeers := map[string]bool{}
	for {
		if err := syncPeers(client, server, token, nodeID, engine, configuredPeers, bind); err != nil {
			fmt.Fprintln(os.Stderr, "Meshway exit sync:", err)
		}
		if err := heartbeat(client, server, token, nodeID); err != nil {
			return fmt.Errorf("exit stopped: %w", err)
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
	if err := run("ip", "route", "add", "10.239.0.0/16", "dev", iface); err != nil {
		return nil, err
	}
	if err := run("ip", "-6", "route", "add", "fd42:6d65:7368:1::/64", "dev", iface); err != nil {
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
	if err := run("nft", "add", "chain", "inet", table, "forward", "{", "type", "filter", "hook", "forward", "priority", "filter", ";", "policy", "accept", ";", "}"); err != nil {
		_ = run("nft", "delete", "table", "inet", table)
		restoreForwarding()
		return nil, err
	}
	for _, rule := range [][]string{{"oifname", iface, "drop"}, {"ip", "daddr", "{ 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 }", "drop"}, {"ip6", "daddr", "{ ::1, fc00::/7, fe80::/10, ff00::/8 }", "drop"}} {
		if err := run("nft", append([]string{"add", "rule", "inet", table, "forward", "iifname", iface}, rule...)...); err != nil {
			_ = run("nft", "delete", "table", "inet", table)
			restoreForwarding()
			return nil, err
		}
	}
	if err := run("nft", "add", "chain", "inet", table, "input", "{", "type", "filter", "hook", "input", "priority", "filter", ";", "policy", "accept", ";", "}"); err != nil {
		_ = run("nft", "delete", "table", "inet", table)
		restoreForwarding()
		return nil, err
	}
	if err := run("nft", "add", "rule", "inet", table, "input", "iifname", iface, "drop"); err != nil {
		_ = run("nft", "delete", "table", "inet", table)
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

func syncPeers(client *http.Client, server, token string, nodeID int64, engine *device.Device, configuredPeers map[string]bool, bind *relay.Bind) error {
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
	prepared, config, err := prepareExitPeers(nodeID, peers, configuredPeers)
	if err != nil {
		return err
	}
	keep := make(map[string]bool, len(prepared))
	for _, peer := range prepared {
		if _, err := bind.Set(peer.virtual, peer.ticket); err != nil {
			return err
		}
		keep[peer.virtual] = true
	}
	if err := engine.IpcSet(config); err != nil {
		return err
	}
	for key := range configuredPeers {
		delete(configuredPeers, key)
	}
	bind.Retain(keep)
	for _, peer := range prepared {
		configuredPeers[peer.keyHex] = true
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
