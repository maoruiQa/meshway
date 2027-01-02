//go:build windows

package transport

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
)

type windowsRoute struct{ ip, prefix, gateway, index string }
type defaultRoute struct {
	NextHop        string
	InterfaceIndex int
}

func installRoutes(iface, address, address6, endpoint, controlServer string) (func(), error) {
	if strings.ContainsAny(iface, "'\r\n") {
		return nil, errors.New("invalid tunnel interface name")
	}
	addr4, err := netip.ParseAddr(address)
	if err != nil || !addr4.Is4() {
		return nil, errors.New("invalid tunnel IPv4 address")
	}
	addr6, err := netip.ParseAddr(address6)
	if err != nil || !addr6.Is6() {
		return nil, errors.New("invalid tunnel IPv6 address")
	}
	physical4, err := windowsDefaultRoute("IPv4", "0.0.0.0/0")
	if err != nil {
		return nil, fmt.Errorf("find physical IPv4 route: %w", err)
	}
	physical6, err := windowsDefaultRoute("IPv6", "::/0")
	if err != nil {
		physical6 = defaultRoute{NextHop: "::"}
	}
	adapterIndex, err := powershell("Get-NetAdapter -Name '" + iface + "' | Select-Object -ExpandProperty ifIndex")
	if err != nil {
		return nil, fmt.Errorf("find Meshway adapter: %w", err)
	}
	adapterIndex = strings.TrimSpace(adapterIndex)
	if _, err := strconv.Atoi(adapterIndex); err != nil {
		return nil, errors.New("invalid Meshway adapter index")
	}
	oldDNS, err := windowsDNS(adapterIndex)
	if err != nil {
		return nil, fmt.Errorf("read original DNS settings: %w", err)
	}
	if _, err := powershell("New-NetIPAddress -InterfaceIndex " + adapterIndex + " -IPAddress '" + address + "' -PrefixLength 32 -AddressFamily IPv4 -PolicyStore ActiveStore | Out-Null"); err != nil {
		return nil, err
	}
	if _, err := powershell("New-NetIPAddress -InterfaceIndex " + adapterIndex + " -IPAddress '" + address6 + "' -PrefixLength 128 -AddressFamily IPv6 -PolicyStore ActiveStore | Out-Null"); err != nil {
		_, _ = powershell("Remove-NetIPAddress -InterfaceIndex " + adapterIndex + " -IPAddress '" + address + "' -Confirm:$false -ErrorAction SilentlyContinue")
		return nil, err
	}
	cleanupRoutes := []windowsRoute{}
	dnsConfigured := false
	cleanup := func() {
		if dnsConfigured {
			if len(oldDNS) == 0 {
				_, _ = powershell("Reset-DnsClientServerAddress -InterfaceIndex " + adapterIndex)
			} else {
				_ = setWindowsDNS(adapterIndex, oldDNS)
			}
		}
		_ = runWindows("route.exe", "DELETE", "0.0.0.0", "MASK", "128.0.0.0", "0.0.0.0", "IF", adapterIndex)
		_ = runWindows("route.exe", "DELETE", "128.0.0.0", "MASK", "128.0.0.0", "0.0.0.0", "IF", adapterIndex)
		_ = runWindows("netsh", "interface", "ipv6", "delete", "route", "::/1", "interface="+adapterIndex, "store=active")
		_ = runWindows("netsh", "interface", "ipv6", "delete", "route", "8000::/1", "interface="+adapterIndex, "store=active")
		_, _ = powershell("Remove-NetIPAddress -InterfaceIndex " + adapterIndex + " -IPAddress '" + address6 + "' -Confirm:$false -ErrorAction SilentlyContinue")
		_, _ = powershell("Remove-NetIPAddress -InterfaceIndex " + adapterIndex + " -IPAddress '" + address + "' -Confirm:$false -ErrorAction SilentlyContinue")
		for _, route := range cleanupRoutes {
			if strings.Contains(route.ip, ":") {
				_ = runWindows("netsh", "interface", "ipv6", "delete", "route", route.prefix, "interface="+route.index, "store=active")
			} else {
				_ = runWindows("route.exe", "DELETE", route.ip, "MASK", "255.255.255.255", route.gateway, "IF", route.index)
			}
		}
	}
	ips, err := ResolveEndpoint(endpoint)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("resolve exit endpoint: %w", err)
	}
	controlURL, err := url.Parse(controlServer)
	if err != nil || controlURL.Hostname() == "" {
		cleanup()
		return nil, errors.New("invalid control server URL")
	}
	controlPort := controlURL.Port()
	if controlPort == "" {
		controlPort = "443"
	}
	controlIPs, err := ResolveEndpoint(net.JoinHostPort(controlURL.Hostname(), controlPort))
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("resolve control server: %w", err)
	}
	ips = append(ips, controlIPs...)
	seenIPs := map[string]bool{}
	for _, ip := range ips {
		if seenIPs[ip.String()] {
			continue
		}
		seenIPs[ip.String()] = true
		physical := physical4
		if ip.To4() == nil {
			physical = physical6
		}
		if physical.InterfaceIndex == 0 {
			continue
		}
		index := strconv.Itoa(physical.InterfaceIndex)
		prefix, gateway := ip.String()+"/32", physical.NextHop
		if ip.To4() != nil {
			if err := runWindows("route.exe", "ADD", ip.String(), "MASK", "255.255.255.255", physical.NextHop, "METRIC", "1", "IF", index); err != nil {
				cleanup()
				return nil, err
			}
		} else {
			prefix = ip.String() + "/128"
			if err := runWindows("netsh", "interface", "ipv6", "add", "route", prefix, "interface="+index, "nexthop="+physical.NextHop, "store=active"); err != nil {
				cleanup()
				return nil, err
			}
		}
		cleanupRoutes = append(cleanupRoutes, windowsRoute{ip: ip.String(), prefix: prefix, gateway: gateway, index: index})
	}
	if err := runWindows("route.exe", "ADD", "0.0.0.0", "MASK", "128.0.0.0", "0.0.0.0", "METRIC", "1", "IF", adapterIndex); err != nil {
		cleanup()
		return nil, err
	}
	if err := runWindows("route.exe", "ADD", "128.0.0.0", "MASK", "128.0.0.0", "0.0.0.0", "METRIC", "1", "IF", adapterIndex); err != nil {
		cleanup()
		return nil, err
	}
	for _, prefix := range []string{"::/1", "8000::/1"} {
		if err := runWindows("netsh", "interface", "ipv6", "add", "route", prefix, "interface="+adapterIndex, "nexthop=::", "store=active"); err != nil {
			cleanup()
			return nil, err
		}
	}
	if err := setWindowsDNS(adapterIndex, []string{"1.1.1.1", "2606:4700:4700::1111"}); err != nil {
		cleanup()
		return nil, fmt.Errorf("configure tunnel DNS: %w", err)
	}
	dnsConfigured = true
	return cleanup, nil
}

func windowsDefaultRoute(family, prefix string) (defaultRoute, error) {
	command := "Get-NetRoute -PolicyStore ActiveStore -AddressFamily " + family + " -DestinationPrefix '" + prefix + "' | Sort-Object RouteMetric | Select-Object -First 1 | ConvertTo-Json -Compress"
	output, err := powershell(command)
	if err != nil {
		return defaultRoute{}, err
	}
	var route defaultRoute
	if err := json.Unmarshal([]byte(output), &route); err != nil || route.InterfaceIndex < 1 || route.NextHop == "" {
		return defaultRoute{}, errors.New("default route not found or invalid")
	}
	return route, nil
}

func windowsDNS(index string) ([]string, error) {
	output, err := powershell("Get-DnsClientServerAddress -InterfaceIndex " + index + " | ForEach-Object { $_.ServerAddresses } | ConvertTo-Json -Compress")
	if err != nil || strings.TrimSpace(output) == "" || strings.TrimSpace(output) == "null" {
		return nil, err
	}
	var servers []string
	if err := json.Unmarshal([]byte(output), &servers); err == nil {
		return servers, nil
	}
	var single string
	if err := json.Unmarshal([]byte(output), &single); err != nil {
		return nil, err
	}
	return []string{single}, nil
}

func setWindowsDNS(index string, servers []string) error {
	encoded, err := json.Marshal(servers)
	if err != nil {
		return err
	}
	_, err = powershell("Set-DnsClientServerAddress -InterfaceIndex " + index + " -ServerAddresses @(" + strings.Trim(string(encoded), "[]") + ")")
	return err
}

func powershell(script string) (string, error) {
	return runOutput("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
}
func runWindows(name string, args ...string) error {
	if _, err := runOutput(name, args...); err != nil {
		return err
	}
	return nil
}
func runOutput(name string, args ...string) (string, error) {
	output, err := exec.Command(name, args...).CombinedOutput()
	text := strings.TrimSpace(string(output))
	if err != nil {
		return text, fmt.Errorf("%s: %w: %s", name, err, text)
	}
	return text, nil
}
