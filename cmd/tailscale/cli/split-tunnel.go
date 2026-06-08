// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peterbourgon/ff/v3/ffcli"
)

// These paths must match tailscale.com/net/splittunnel (Linux).
const (
	splitTunnelCgroupDir   = "/sys/fs/cgroup/tailscale-exclude"
	splitTunnelProcsFile   = splitTunnelCgroupDir + "/cgroup.procs"
	splitTunnelRootProcs   = "/sys/fs/cgroup/cgroup.procs"
	splitTunnelLauncherBin = "tailscale-exclude"
)

var splitTunnelCmd = &ffcli.Command{
	Name:       "split-tunnel",
	ShortUsage: "tailscale split-tunnel <subcommand> [args]",
	ShortHelp:  "Exclude applications from the Tailscale tunnel (Linux only)",
	LongHelp: strings.TrimSpace(`
Application-based split tunneling lets selected programs reach the network as if
Tailscale were not running, bypassing the tunnel and any exit node.

It must be enabled in tailscaled by setting the TS_SPLIT_TUNNEL=1 environment
variable. Excluded programs are launched with "tailscale split-tunnel run", or
directly with the setuid "tailscale-exclude" helper.
`),
	Subcommands: []*ffcli.Command{
		{
			Name:       "status",
			ShortUsage: "tailscale split-tunnel status",
			ShortHelp:  "Show whether split tunneling is active and which processes are excluded",
			Exec:       runSplitTunnelStatus,
		},
		{
			Name:       "run",
			ShortUsage: "tailscale split-tunnel run <program> [args...]",
			ShortHelp:  "Run a program with its traffic excluded from the tunnel",
			Exec:       runSplitTunnelRun,
		},
		{
			Name:       "add",
			ShortUsage: "tailscale split-tunnel add <pid>",
			ShortHelp:  "Exclude an already-running process (requires root)",
			Exec:       runSplitTunnelAdd,
		},
		{
			Name:       "remove",
			ShortUsage: "tailscale split-tunnel remove <pid>",
			ShortHelp:  "Stop excluding a process, returning it to the tunnel (requires root)",
			Exec:       runSplitTunnelRemove,
		},
		{
			Name:       "clear",
			ShortUsage: "tailscale split-tunnel clear",
			ShortHelp:  "Return all excluded processes to the tunnel (requires root)",
			Exec:       runSplitTunnelClear,
		},
	},
	FlagSet: (func() *flag.FlagSet {
		fs := newFlagSet("split-tunnel")
		return fs
	})(),
	Exec: func(context.Context, []string) error { return flag.ErrHelp },
}

// splitTunnelActive reports whether tailscaled has set up split tunneling
// (i.e. the excluded cgroup exists).
func splitTunnelActive() bool {
	fi, err := os.Stat(splitTunnelCgroupDir)
	return err == nil && fi.IsDir()
}

func splitTunnelListPIDs() ([]int, error) {
	f, err := os.Open(splitTunnelProcsFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var pids []int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if pid, err := strconv.Atoi(line); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids, sc.Err()
}

func runSplitTunnelStatus(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return errors.New("status takes no arguments")
	}
	if !splitTunnelActive() {
		fmt.Println("Split tunneling: inactive")
		fmt.Println("Enable it by running tailscaled with TS_SPLIT_TUNNEL=1.")
		return nil
	}
	fmt.Println("Split tunneling: active")
	pids, err := splitTunnelListPIDs()
	if err != nil {
		return fmt.Errorf("reading excluded processes: %w", err)
	}
	if len(pids) == 0 {
		fmt.Println("No processes are currently excluded.")
		return nil
	}
	fmt.Printf("Excluded processes (%d):\n", len(pids))
	for _, pid := range pids {
		fmt.Printf("  %d\t%s\n", pid, processName(pid))
	}
	return nil
}

// processName returns a best-effort human-readable name for pid.
func processName(pid int) string {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(string(b))
}

func runSplitTunnelRun(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: tailscale split-tunnel run <program> [args...]")
	}
	if !splitTunnelActive() {
		return errors.New("split tunneling is not active; run tailscaled with TS_SPLIT_TUNNEL=1")
	}
	launcher, err := exec.LookPath(splitTunnelLauncherBin)
	if err != nil {
		return fmt.Errorf("%q not found in PATH; install the setuid tailscale-exclude helper: %w", splitTunnelLauncherBin, err)
	}
	cmd := exec.Command(launcher, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func runSplitTunnelAdd(ctx context.Context, args []string) error {
	pid, err := parseSinglePIDArg(args)
	if err != nil {
		return err
	}
	if err := os.WriteFile(splitTunnelProcsFile, []byte(strconv.Itoa(pid)), 0); err != nil {
		return fmt.Errorf("excluding pid %d (try with sudo): %w", pid, err)
	}
	return nil
}

func runSplitTunnelRemove(ctx context.Context, args []string) error {
	pid, err := parseSinglePIDArg(args)
	if err != nil {
		return err
	}
	if err := os.WriteFile(splitTunnelRootProcs, []byte(strconv.Itoa(pid)), 0); err != nil {
		return fmt.Errorf("returning pid %d to the tunnel (try with sudo): %w", pid, err)
	}
	return nil
}

func runSplitTunnelClear(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return errors.New("clear takes no arguments")
	}
	pids, err := splitTunnelListPIDs()
	if err != nil {
		return err
	}
	var firstErr error
	for _, pid := range pids {
		if err := os.WriteFile(splitTunnelRootProcs, []byte(strconv.Itoa(pid)), 0); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("returning pid %d to the tunnel (try with sudo): %w", pid, err)
		}
	}
	return firstErr
}

func parseSinglePIDArg(args []string) (int, error) {
	if len(args) != 1 {
		return 0, errors.New("expected exactly one <pid> argument")
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("invalid pid %q", args[0])
	}
	return pid, nil
}
