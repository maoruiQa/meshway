//go:build windows

package exitagent

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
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
)

func Run(ctx context.Context, server, token string, nodeID int64, privateKey, address, address6 string) error {
	if err := requireURL(server); err != nil {
		return err
	}
	if elevated, err := output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"); err != nil || !strings.EqualFold(strings.TrimSpace(elevated), "true") {
		return errors.New("running a Meshway exit node requires an elevated administrator window")
	}
	private, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil || len(private) != 32 {
		return errors.New("invalid WireGuard private key")
	}
	if _, err := net.InterfaceByName("Meshway"); err == nil {
		return errors.New("disconnect the local Meshway VPN before sharing")
	}
	bind := relay.NewBind(server)
	defer bind.Retain(nil)
	iface, err := tun.CreateTUN("MeshwayExit", 1280)
	if err != nil {
		return fmt.Errorf("create exit tunnel (ensure wintun.dll is beside meshway.exe): %w", err)
	}
	name, err := iface.Name()
	if err != nil {
		iface.Close()
		return err
	}
	engine := device.NewDevice(iface, bind, device.NewLogger(device.LogLevelError, "meshway-exit: "))
	defer engine.Close()
	if err := engine.IpcSet(fmt.Sprintf("private_key=%s\n", hex.EncodeToString(private))); err != nil {
		return fmt.Errorf("configure exit tunnel: %w", err)
	}
	if err := engine.Up(); err != nil {
		return fmt.Errorf("start exit tunnel: %w", err)
	}
	cleanup, err := enableWindowsForwarding(name, address, address6, nodeID)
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

func enableWindowsForwarding(iface, address, address6 string, nodeID int64) (func(), error) {
	addr4, err := netip.ParseAddr(address)
	if err != nil || !addr4.Is4() {
		return nil, errors.New("invalid exit IPv4 address")
	}
	addr6, err := netip.ParseAddr(address6)
	if err != nil || !addr6.Is6() {
		return nil, errors.New("invalid exit IPv6 address")
	}
	if strings.ContainsAny(iface, "'\r\n") {
		return nil, errors.New("invalid exit interface name")
	}
	indexText, err := output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-NetAdapter -Name '"+iface+"' | Select-Object -ExpandProperty ifIndex")
	if err != nil {
		return nil, fmt.Errorf("find exit adapter: %w", err)
	}
	index, err := strconv.Atoi(strings.TrimSpace(indexText))
	if err != nil || index < 1 {
		return nil, errors.New("invalid exit adapter index")
	}
	command := "New-NetIPAddress -InterfaceIndex " + strconv.Itoa(index) + " -IPAddress '" + addr4.String() + "' -PrefixLength 32 -AddressFamily IPv4 -PolicyStore ActiveStore | Out-Null"
	if _, err := output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command); err != nil {
		return nil, fmt.Errorf("assign exit tunnel addresses: %w", err)
	}
	command = "New-NetIPAddress -InterfaceIndex " + strconv.Itoa(index) + " -IPAddress '" + addr6.String() + "' -PrefixLength 128 -AddressFamily IPv6 -PolicyStore ActiveStore | Out-Null"
	if _, err := output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command); err != nil {
		_, _ = output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Remove-NetIPAddress -InterfaceIndex "+strconv.Itoa(index)+" -IPAddress '"+addr4.String()+"' -Confirm:$false -ErrorAction SilentlyContinue")
		return nil, fmt.Errorf("assign exit tunnel IPv6 address: %w", err)
	}
	forwarding := map[string]string{}
	for _, family := range []struct{ name, prefix string }{{"IPv4", "0.0.0.0/0"}, {"IPv6", "::/0"}} {
		physicalText, routeErr := output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-NetRoute -PolicyStore ActiveStore -AddressFamily "+family.name+" -DestinationPrefix '"+family.prefix+"' | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty InterfaceIndex")
		if routeErr != nil && family.name == "IPv6" {
			continue
		}
		physicalIndex, parseErr := strconv.Atoi(strings.TrimSpace(physicalText))
		if routeErr != nil || parseErr != nil || physicalIndex < 1 {
			_, _ = output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Remove-NetIPAddress -InterfaceIndex "+strconv.Itoa(index)+" -IPAddress '"+addr6.String()+"' -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetIPAddress -InterfaceIndex "+strconv.Itoa(index)+" -IPAddress '"+addr4.String()+"' -Confirm:$false -ErrorAction SilentlyContinue")
			if routeErr == nil {
				routeErr = errors.New("invalid interface index")
			}
			return nil, fmt.Errorf("find physical %s default route: %w", family.name, routeErr)
		}
		indices := map[int]bool{index: true, physicalIndex: true}
		for interfaceIndex := range indices {
			value, stateErr := output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-NetIPInterface -InterfaceIndex "+strconv.Itoa(interfaceIndex)+" -AddressFamily "+family.name+" | Select-Object -ExpandProperty Forwarding")
			if stateErr != nil {
				_, _ = output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Remove-NetIPAddress -InterfaceIndex "+strconv.Itoa(index)+" -IPAddress '"+addr6.String()+"' -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetIPAddress -InterfaceIndex "+strconv.Itoa(index)+" -IPAddress '"+addr4.String()+"' -Confirm:$false -ErrorAction SilentlyContinue")
				return nil, fmt.Errorf("read %s forwarding state: %w", family.name, stateErr)
			}
			forwarding[family.name+":"+strconv.Itoa(interfaceIndex)] = strings.TrimSpace(value)
		}
	}
	cleanup := func() {
		cleanupCommand := "Remove-NetRoute -DestinationPrefix '10.239.0.0/16' -InterfaceIndex " + strconv.Itoa(index) + " -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetRoute -DestinationPrefix 'fd42:6d65:7368:1::/64' -InterfaceIndex " + strconv.Itoa(index) + " -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetIPAddress -InterfaceIndex " + strconv.Itoa(index) + " -IPAddress '" + addr6.String() + "' -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetIPAddress -InterfaceIndex " + strconv.Itoa(index) + " -IPAddress '" + addr4.String() + "' -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetNat -Name 'MeshwayExit-" + strconv.FormatInt(nodeID, 10) + "' -Confirm:$false -ErrorAction SilentlyContinue; "
		for key, state := range forwarding {
			parts := strings.Split(key, ":")
			cleanupCommand += "Set-NetIPInterface -InterfaceIndex " + parts[1] + " -AddressFamily " + parts[0] + " -Forwarding " + state + " -ErrorAction SilentlyContinue; "
		}
		_, _ = output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cleanupCommand)
	}
	command = "New-NetRoute -DestinationPrefix '10.239.0.0/16' -InterfaceIndex " + strconv.Itoa(index) + " -NextHop '0.0.0.0' -PolicyStore ActiveStore | Out-Null; " +
		"New-NetRoute -DestinationPrefix 'fd42:6d65:7368:1::/64' -InterfaceIndex " + strconv.Itoa(index) + " -NextHop '::' -PolicyStore ActiveStore | Out-Null; "
	for key := range forwarding {
		parts := strings.Split(key, ":")
		command += "Set-NetIPInterface -InterfaceIndex " + parts[1] + " -AddressFamily " + parts[0] + " -Forwarding Enabled; "
	}
	command +=
		"$existing = Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $_.InternalIPInterfaceAddressPrefix -eq '10.239.0.0/16' }; " +
			"if (-not $existing) { New-NetNat -Name 'MeshwayExit-" + strconv.FormatInt(nodeID, 10) + "' -InternalIPInterfaceAddressPrefix '10.239.0.0/16' | Out-Null }"
	if _, err := output("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command); err != nil {
		cleanup()
		return nil, fmt.Errorf("configure Windows forwarding/NAT: %w", err)
	}
	return cleanup, nil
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
				clear(configuredPeers)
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
	clear(configuredPeers)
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

func requireURL(server string) error {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return errors.New("exit agent requires an HTTPS Meshway server")
	}
	return nil
}

func output(name string, args ...string) (string, error) {
	data, err := exec.Command(name, args...).CombinedOutput()
	text := strings.TrimSpace(string(data))
	if err != nil {
		return text, fmt.Errorf("%s: %w: %s", name, err, text)
	}
	return text, nil
}
