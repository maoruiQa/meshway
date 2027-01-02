//go:build !linux && !windows

package exitagent

import (
	"context"
	"errors"
)

func Run(context.Context, string, string, int64, string, string, string) error {
	return errors.New("exit-node forwarding is currently supported on Linux only")
}
