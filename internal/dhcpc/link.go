// SPDX-License-Identifier: GPL-2.0-or-later

package dhcpc

import (
	"context"
	"strings"
)

// Runner executes a command and returns its stdout (the agent's runner).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// IPLink is a Link that runs ip(8) on Dev.
type IPLink struct {
	Run Runner
	Dev string // "br-lan"
	IP  string // the ip binary; "" = "ip"
}

func (l IPLink) bin() string {
	if l.IP != "" {
		return l.IP
	}
	return "ip"
}

// AddAddr runs `ip addr add <cidr> brd + dev <dev>`.
func (l IPLink) AddAddr(ctx context.Context, cidr string) error {
	_, err := l.Run.Run(ctx, l.bin(), "addr", "add", cidr, "brd", "+", "dev", l.Dev)
	return err
}

// DelAddr runs `ip addr del <cidr> dev <dev>`.
func (l IPLink) DelAddr(ctx context.Context, cidr string) error {
	_, err := l.Run.Run(ctx, l.bin(), "addr", "del", cidr, "dev", l.Dev)
	return err
}

// EnsureDefault adds `default via gw dev <dev>` when `ip -4 route show
// default` lists none (a default route someone else set is left alone).
func (l IPLink) EnsureDefault(ctx context.Context, gw string) error {
	out, err := l.Run.Run(ctx, l.bin(), "-4", "route", "show", "default")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "" {
		return nil
	}
	_, err = l.Run.Run(ctx, l.bin(), "route", "add", "default", "via", gw, "dev", l.Dev)
	return err
}
