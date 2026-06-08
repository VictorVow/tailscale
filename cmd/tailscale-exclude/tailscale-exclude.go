// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

// Command tailscale-exclude launches a program with its traffic excluded from
// the Tailscale tunnel (split tunneling), the same way Mullvad's
// mullvad-exclude works.
//
// It must be installed setuid root. When invoked, it adds its own process to
// the "tailscale-exclude" cgroup v2 (which tailscaled marks so its packets
// bypass the tunnel), drops back to the invoking user's privileges, and then
// execs the requested program. Child processes inherit the cgroup membership,
// so the whole process tree is excluded.
//
// Split tunneling must be enabled in tailscaled (run it with the
// TS_SPLIT_TUNNEL=1 environment variable) for the cgroup and firewall rules to
// exist; otherwise this command fails loudly.
//
// Usage:
//
//	tailscale-exclude <program> [args...]
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"golang.org/x/sys/unix"
)

// cgroupProcsPath is the cgroup.procs file of the excluded cgroup created by
// tailscaled's split tunneling support. It must match the path used by
// tailscale.com/net/splittunnel.
const cgroupProcsPath = "/sys/fs/cgroup/tailscale-exclude/cgroup.procs"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <program> [args...]\n", os.Args[0])
		os.Exit(2)
	}

	// Record the invoking (real) credentials before we use our setuid-root
	// privileges, so we can drop back to them afterwards.
	ruid := unix.Getuid()
	rgid := unix.Getgid()

	// Join the excluded cgroup. This requires privilege, which we have because
	// the binary is setuid root.
	if err := os.WriteFile(cgroupProcsPath, []byte(strconv.Itoa(os.Getpid())), 0); err != nil {
		fmt.Fprintf(os.Stderr, "tailscale-exclude: could not join split-tunnel cgroup: %v\n", err)
		fmt.Fprintln(os.Stderr, "tailscale-exclude: is tailscaled running with TS_SPLIT_TUNNEL=1, and is this binary setuid root?")
		os.Exit(1)
	}

	// Drop privileges back to the invoking user before running the program.
	// gid must be dropped before uid: once the real uid is no longer 0 we can
	// no longer change the gid. Go applies these across all OS threads.
	if err := unix.Setgid(rgid); err != nil {
		fmt.Fprintf(os.Stderr, "tailscale-exclude: setgid(%d): %v\n", rgid, err)
		os.Exit(1)
	}
	if err := unix.Setuid(ruid); err != nil {
		fmt.Fprintf(os.Stderr, "tailscale-exclude: setuid(%d): %v\n", ruid, err)
		os.Exit(1)
	}
	// Defense in depth: make sure we are no longer effectively root.
	if unix.Geteuid() == 0 && ruid != 0 {
		fmt.Fprintln(os.Stderr, "tailscale-exclude: failed to drop root privileges; refusing to run")
		os.Exit(1)
	}

	bin, err := exec.LookPath(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "tailscale-exclude: %v\n", err)
		os.Exit(1)
	}

	if err := unix.Exec(bin, os.Args[1:], os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "tailscale-exclude: exec %s: %v\n", bin, err)
		os.Exit(1)
	}
}
