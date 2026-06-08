// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package splittunnel implements application-based split tunneling: it lets
// selected processes bypass the Tailscale tunnel (including an exit node) and
// reach the network as if Tailscale were not running.
//
// On Linux this is done by placing the excluded processes in a dedicated
// cgroup v2 and installing a firewall rule that stamps Tailscale's existing
// "bypass" firewall mark (tsconst.LinuxBypassMark) on packets originating from
// that cgroup. tailscaled already installs ip rules that route bypass-marked
// packets via the main routing table rather than the Tailscale table, so the
// excluded traffic egresses over the physical interface.
//
// This mirrors the design of Mullvad's mullvadvpn-app split tunneling
// (cgroups + a packet mark + a setuid launcher), adapted to reuse the marking
// and routing machinery Tailscale already has.
package splittunnel

import "errors"

// ErrNotSupported is returned by New when split tunneling is not supported on
// the current platform or system configuration (for example, when the kernel
// does not provide a cgroup v2 hierarchy).
var ErrNotSupported = errors.New("split tunneling is not supported on this system")

// Manager controls OS-level split tunneling.
//
// A Manager is not safe for concurrent use by multiple goroutines; callers are
// expected to serialize access (the Linux router holds it under its lock).
type Manager interface {
	// Enable creates the OS resources (cgroup, firewall rules) needed to
	// exclude processes from the tunnel. It is idempotent.
	Enable() error

	// Disable tears down the firewall rules. Processes that were excluded are
	// returned to the default cgroup. It is idempotent.
	Disable() error

	// AddPID moves an existing process (and, on cgroup v2, the rest of its
	// thread group) into the excluded cgroup. Enable must have been called.
	AddPID(pid int) error

	// RemovePID moves a process back out of the excluded cgroup, into the root
	// cgroup, so that it is once again subject to the tunnel.
	RemovePID(pid int) error

	// ListPIDs reports the PIDs currently in the excluded cgroup.
	ListPIDs() ([]int, error)

	// CgroupPath returns the absolute path of the excluded cgroup directory,
	// for use by the tailscale-exclude launcher. It is valid only after Enable.
	CgroupPath() string

	// Close disables split tunneling and releases all resources.
	Close() error
}
