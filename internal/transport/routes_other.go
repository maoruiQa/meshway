//go:build !linux && !windows

package transport

import "errors"

func installRoutes(iface, address, address6, endpoint, controlServer string) (func(), error) {
	return nil, errors.New("global routing is currently supported on Windows and Linux only")
}
