//go:build linux

package transport

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func installRoutes(iface, address, address6, endpoint, controlServer string) (func(), error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("starting a global Linux VPN requires root")
	}
	if strings.ContainsAny(iface, " \t\r\n") {
		return nil, errors.New("invalid tunnel interface name")
	}
	if err := run("ip", "address", "replace", address+"/32", "dev", iface); err != nil {
		return nil, err
	}
	if err := run("ip", "-6", "address", "replace", address6+"/128", "dev", iface); err != nil {
		return nil, err
	}
	if err := run("ip", "link", "set", "dev", iface, "mtu", strconv.Itoa(tunnelMTU)); err != nil {
		return nil, err
	}
	if err := run("ip", "link", "set", "dev", iface, "up"); err != nil {
		return nil, err
	}
	type hostRoute struct{ family, prefix, dev, gateway string }
	endpointRoutes := []hostRoute{}
	dnsConfigured := false
	cleanup := func() {
		if dnsConfigured {
			_ = run("resolvectl", "revert", iface)
		}
		for _, route := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			_ = run("ip", "route", "del", route, "dev", iface)
		}
		for _, route := range []string{"::/1", "8000::/1"} {
			_ = run("ip", "-6", "route", "del", route, "dev", iface)
		}
		_ = run("ip", "-6", "address", "del", address6+"/128", "dev", iface)
		for _, route := range endpointRoutes {
			args := []string{route.family, "route", "del", route.prefix}
			if route.gateway != "" {
				args = append(args, "via", route.gateway)
			}
			args = append(args, "dev", route.dev, "metric", "5")
			_ = run("ip", args...)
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
	controlIPs, err := net.LookupIP(controlURL.Hostname())
	if err != nil || len(controlIPs) == 0 {
		cleanup()
		return nil, errors.New("could not resolve control server")
	}
	ips = append(ips, controlIPs...)
	seenIPs := map[string]bool{}
	for _, ip := range ips {
		if seenIPs[ip.String()] {
			continue
		}
		seenIPs[ip.String()] = true
		family := "-4"
		if ip.To4() == nil {
			family = "-6"
		}
		output, err := commandOutput("ip", family, "route", "get", ip.String())
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("find the existing route to the exit: %w", err)
		}
		words := strings.Fields(output)
		dev, gateway := "", ""
		for index, word := range words {
			if word == "dev" && index+1 < len(words) {
				dev = words[index+1]
			}
			if word == "via" && index+1 < len(words) {
				gateway = words[index+1]
			}
		}
		if dev == "" || dev == iface {
			cleanup()
			return nil, errors.New("could not preserve the physical route to the VPN endpoint")
		}
		prefix := ip.String() + "/32"
		if family == "-6" {
			prefix = ip.String() + "/128"
		}
		args := []string{family, "route", "add", prefix}
		if gateway != "" {
			args = append(args, "via", gateway)
		}
		args = append(args, "dev", dev, "metric", "5")
		if err := run("ip", args...); err != nil {
			cleanup()
			return nil, err
		}
		endpointRoutes = append(endpointRoutes, hostRoute{family: family, prefix: prefix, dev: dev, gateway: gateway})
	}
	for _, route := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := run("ip", "route", "add", route, "dev", iface, "metric", "5"); err != nil {
			cleanup()
			return nil, err
		}
	}
	for _, route := range []string{"::/1", "8000::/1"} {
		if err := run("ip", "-6", "route", "add", route, "dev", iface, "metric", "5"); err != nil {
			cleanup()
			return nil, err
		}
	}
	if err := run("resolvectl", "dns", iface, "1.1.1.1", "2606:4700:4700::1111"); err != nil {
		cleanup()
		return nil, fmt.Errorf("configure tunnel DNS (systemd-resolved is required): %w", err)
	}
	dnsConfigured = true
	if err := run("resolvectl", "domain", iface, "~."); err != nil {
		cleanup()
		return nil, fmt.Errorf("route system DNS through Meshway: %w", err)
	}
	return cleanup, nil
}

func run(name string, args ...string) error {
	if _, err := commandOutput(name, args...); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func commandOutput(name string, args ...string) (string, error) {
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(output)), err
	}
	return strings.TrimSpace(string(output)), nil
}
