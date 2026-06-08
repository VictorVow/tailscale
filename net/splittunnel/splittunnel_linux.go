// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package splittunnel

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"tailscale.com/tsconst"
	"tailscale.com/types/logger"
)

const (
	// cgroupV2Mount is the conventional mount point of the unified cgroup v2
	// hierarchy on modern Linux distributions.
	cgroupV2Mount = "/sys/fs/cgroup"

	// cgroupName is the name of the cgroup that excluded processes are placed
	// in. It is created directly under the cgroup v2 root, so its path relative
	// to the mount (as understood by iptables' cgroup match) is just this name.
	cgroupName = "tailscale-exclude"
)

// linuxManager is the Linux implementation of Manager. It is not safe for
// concurrent use; the caller serializes access.
type linuxManager struct {
	logf       logger.Logf
	cgroupPath string // absolute path, e.g. /sys/fs/cgroup/tailscale-exclude
	procsFile  string // cgroupPath + /cgroup.procs

	enabled bool
}

// New returns a split tunneling Manager for the current system, or
// ErrNotSupported if the system does not provide a usable cgroup v2 hierarchy.
func New(logf logger.Logf) (Manager, error) {
	// cgroup v2 is identified by the presence of cgroup.controllers at the
	// root of the unified hierarchy. cgroup v1 does not have this file.
	if _, err := os.Stat(filepath.Join(cgroupV2Mount, "cgroup.controllers")); err != nil {
		return nil, fmt.Errorf("%w: no cgroup v2 hierarchy at %s: %v", ErrNotSupported, cgroupV2Mount, err)
	}
	cgroupPath := filepath.Join(cgroupV2Mount, cgroupName)
	return &linuxManager{
		logf:       logger.WithPrefix(logf, "splittunnel: "),
		cgroupPath: cgroupPath,
		procsFile:  filepath.Join(cgroupPath, "cgroup.procs"),
	}, nil
}

func (m *linuxManager) CgroupPath() string { return m.cgroupPath }

// Enable creates the excluded cgroup and installs the firewall rules. It is
// idempotent.
func (m *linuxManager) Enable() error {
	if m.enabled {
		return nil
	}
	// 0755 so that the setuid tailscale-exclude launcher (running as the
	// invoking user only after it has written cgroup.procs as root) and the
	// CLI can read the membership; writes to cgroup.procs still require the
	// privileges the kernel enforces on the cgroup hierarchy.
	if err := os.Mkdir(m.cgroupPath, 0755); err != nil && !os.IsExist(err) {
		return fmt.Errorf("creating cgroup %s: %w", m.cgroupPath, err)
	}
	if err := m.addFirewallRules(); err != nil {
		// Best-effort cleanup so we don't leave half-installed state.
		m.delFirewallRules()
		return err
	}
	m.enabled = true
	m.logf("enabled; exclude apps by launching them with 'tailscale-exclude <cmd>'")
	return nil
}

// Disable removes the firewall rules and evicts any excluded processes back to
// the root cgroup. It is idempotent.
func (m *linuxManager) Disable() error {
	if !m.enabled {
		// Still attempt rule cleanup in case of a prior unclean shutdown.
		m.delFirewallRules()
		return nil
	}
	m.evictAll()
	m.delFirewallRules()
	// Remove the (now empty) cgroup. Ignore errors: it may be non-empty if a
	// process could not be evicted, in which case we keep it around.
	if err := os.Remove(m.cgroupPath); err != nil && !os.IsNotExist(err) {
		m.logf("could not remove cgroup %s (it may still contain processes): %v", m.cgroupPath, err)
	}
	m.enabled = false
	return nil
}

func (m *linuxManager) Close() error { return m.Disable() }

// AddPID moves pid into the excluded cgroup. With cgroup v2 writing a PID to
// cgroup.procs migrates the whole thread group.
func (m *linuxManager) AddPID(pid int) error {
	if !m.enabled {
		return fmt.Errorf("split tunneling is not enabled")
	}
	if err := os.WriteFile(m.procsFile, []byte(strconv.Itoa(pid)), 0); err != nil {
		return fmt.Errorf("adding pid %d to excluded cgroup: %w", pid, err)
	}
	return nil
}

// RemovePID moves pid back to the root cgroup, subjecting it to the tunnel
// again.
func (m *linuxManager) RemovePID(pid int) error {
	rootProcs := filepath.Join(cgroupV2Mount, "cgroup.procs")
	if err := os.WriteFile(rootProcs, []byte(strconv.Itoa(pid)), 0); err != nil {
		return fmt.Errorf("removing pid %d from excluded cgroup: %w", pid, err)
	}
	return nil
}

// ListPIDs reports the PIDs currently in the excluded cgroup.
func (m *linuxManager) ListPIDs() ([]int, error) {
	f, err := os.Open(m.procsFile)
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
		pid, err := strconv.Atoi(line)
		if err != nil {
			continue
		}
		pids = append(pids, pid)
	}
	return pids, sc.Err()
}

// evictAll moves every process in the excluded cgroup back to the root cgroup
// so that the cgroup can be removed and traffic is no longer excluded.
func (m *linuxManager) evictAll() {
	pids, err := m.ListPIDs()
	if err != nil {
		m.logf("listing excluded pids during teardown: %v", err)
		return
	}
	for _, pid := range pids {
		if err := m.RemovePID(pid); err != nil {
			m.logf("evicting pid %d during teardown: %v", pid, err)
		}
	}
}

// iptablesRuleArgs returns the arguments (excluding the iptables binary and the
// add/check/delete verb) for the mangle/OUTPUT rule that marks packets from the
// excluded cgroup with Tailscale's bypass mark.
//
// After the mangle OUTPUT hook the kernel re-evaluates the routing decision, so
// the bypass mark causes excluded packets to be routed via the main table by
// the ip rules tailscaled already installs.
func iptablesRuleArgs() []string {
	return []string{
		"-t", "mangle",
		"OUTPUT",
		"-m", "cgroup", "--path", cgroupName,
		"-j", "MARK",
		"--set-xmark", tsconst.LinuxBypassMark + "/" + tsconst.LinuxFwmarkMask,
	}
}

// firewallBins returns the iptables-family binaries to program. IPv6 is
// best-effort: if ip6tables is unavailable the v6 rule is skipped.
func firewallBins() []string {
	return []string{"iptables", "ip6tables"}
}

func (m *linuxManager) addFirewallRules() error {
	for _, bin := range firewallBins() {
		path, err := exec.LookPath(bin)
		if err != nil {
			if bin == "ip6tables" {
				m.logf("ip6tables not found; IPv6 traffic will not be excluded")
				continue
			}
			return fmt.Errorf("%w: %s not found", ErrNotSupported, bin)
		}
		// Idempotent: only append if the rule is not already present.
		if exists, _ := iptablesHasRule(path); exists {
			continue
		}
		args := append([]string{"-A"}, iptablesRuleArgs()...)
		if out, err := exec.Command(path, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("installing %s rule: %v: %s", bin, err, bytes.TrimSpace(out))
		}
	}
	return nil
}

func (m *linuxManager) delFirewallRules() {
	for _, bin := range firewallBins() {
		path, err := exec.LookPath(bin)
		if err != nil {
			continue
		}
		// Delete until the rule is gone, in case duplicates accumulated.
		for {
			exists, err := iptablesHasRule(path)
			if err != nil || !exists {
				break
			}
			args := append([]string{"-D"}, iptablesRuleArgs()...)
			if out, err := exec.Command(path, args...).CombinedOutput(); err != nil {
				m.logf("deleting %s rule: %v: %s", bin, err, bytes.TrimSpace(out))
				break
			}
		}
	}
}

// iptablesHasRule reports whether the split-tunnel mangle rule is installed for
// the given iptables-family binary.
func iptablesHasRule(bin string) (bool, error) {
	args := append([]string{"-C"}, iptablesRuleArgs()...)
	err := exec.Command(bin, args...).Run()
	if err == nil {
		return true, nil
	}
	// iptables -C exits non-zero (1) when the rule is absent. Treat any exit
	// error as "absent"; only surface failures to even run the binary.
	if _, ok := err.(*exec.ExitError); ok {
		return false, nil
	}
	return false, err
}
