// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package splittunnel

import (
	"slices"
	"strings"
	"testing"

	"tailscale.com/tsconst"
)

func TestIptablesRuleArgs(t *testing.T) {
	args := iptablesRuleArgs()

	// The rule must operate on the mangle table's OUTPUT chain, because that
	// is where a post-routing-decision reroute happens for locally generated
	// packets, letting the bypass mark take effect.
	if got := strings.Join(args, " "); !strings.Contains(got, "-t mangle OUTPUT") {
		t.Errorf("rule does not target mangle/OUTPUT: %q", got)
	}

	// It must match the excluded cgroup by path.
	if i := slices.Index(args, "--path"); i < 0 || i+1 >= len(args) || args[i+1] != cgroupName {
		t.Errorf("rule does not match cgroup %q by --path: %v", cgroupName, args)
	}

	// It must set the existing Tailscale bypass mark (and only those bits), so
	// that tailscaled's ip rules route the packet via the main table.
	wantMark := tsconst.LinuxBypassMark + "/" + tsconst.LinuxFwmarkMask
	if i := slices.Index(args, "--set-xmark"); i < 0 || i+1 >= len(args) || args[i+1] != wantMark {
		t.Errorf("rule does not set bypass mark %q: %v", wantMark, args)
	}
}
