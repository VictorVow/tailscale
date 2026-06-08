// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

// Command tailscale-splittunnel is a minimal desktop GUI for Tailscale's Linux
// application split tunneling, modeled on Mullvad VPN's split-tunneling screen.
//
// It is launch-first: it lists the installed desktop applications and lets you
// launch one so that its traffic bypasses the Tailscale tunnel (and any exit
// node). Launching is done through the setuid-root "tailscale-exclude" helper,
// which places the new process in the split-tunnel cgroup created by tailscaled
// (run tailscaled with TS_SPLIT_TUNNEL=1). The window also shows the processes
// that are currently excluded and lets you stop excluding them.
//
// The GUI is a small HTML/CSS/JS page rendered in a native webview window; all
// privileged work happens in tailscaled and the setuid helper, so the GUI runs
// as the normal user.
//
// Build prerequisites: CGO, pkg-config, and libwebkit2gtk-4.1-dev (or -4.0-dev).
package main

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	webview "github.com/webview/webview_go"
	"tailscale.com/feature/splittunnel/appscan"
)

// These paths must match tailscale.com/net/splittunnel (Linux) and
// cmd/tailscale/cli/split-tunnel.go.
const (
	cgroupDir  = "/sys/fs/cgroup/tailscale-exclude"
	procsFile  = cgroupDir + "/cgroup.procs"
	launcher   = "tailscale-exclude"
	procMount  = "/proc"
	windowName = "Tailscale Split Tunneling"
)

//go:embed ui.html
var uiHTML string

// status is reported to the UI to decide what to render.
type status struct {
	Active      bool   `json:"active"`      // tailscaled has set up the split-tunnel cgroup
	HasLauncher bool   `json:"hasLauncher"` // the setuid tailscale-exclude helper is on PATH
	HasPicker   bool   `json:"hasPicker"`   // a file-chooser (zenity/kdialog) is available
	Message     string `json:"message"`     // human-readable explanation when not usable
}

func main() {
	w := webview.New(false)
	defer w.Destroy()
	w.SetTitle(windowName)
	w.SetSize(440, 600, webview.HintNone)

	bind(w, "stStatus", getStatus)
	bind(w, "stApps", func() ([]appscan.DesktopApp, error) { return appscan.InstalledApps(), nil })
	bind(w, "stExcluded", func() ([]appscan.ExcludedProc, error) { return appscan.ExcludedProcs(procsFile, procMount) })
	bind(w, "stLaunch", launchExcluded)
	bind(w, "stBrowseAndLaunch", browseAndLaunch)
	bind(w, "stStopExcluding", stopExcluding)

	w.SetHtml(uiHTML)
	w.Run()
}

// bind registers fn and aborts startup if the signature is rejected by webview;
// a bind failure is a programming error, not a runtime condition.
func bind(w webview.WebView, name string, fn any) {
	if err := w.Bind(name, fn); err != nil {
		fmt.Fprintf(os.Stderr, "tailscale-splittunnel: bind %s: %v\n", name, err)
		os.Exit(1)
	}
}

func getStatus() (status, error) {
	s := status{
		HasLauncher: lookPathOK(launcher),
		HasPicker:   filePicker() != nil,
	}
	if fi, err := os.Stat(cgroupDir); err == nil && fi.IsDir() {
		s.Active = true
	}
	switch {
	case !s.Active:
		s.Message = "Split tunneling is not active. Start tailscaled with TS_SPLIT_TUNNEL=1 " +
			"(requires a Linux kernel with cgroup v2)."
	case !s.HasLauncher:
		s.Message = "The setuid 'tailscale-exclude' helper was not found on your PATH. " +
			"Install it (setuid root) to launch apps outside the tunnel."
	}
	return s, nil
}

// launchExcluded launches the program described by a (field-code-stripped)
// Exec line outside the tunnel, via the setuid helper. It returns once the
// child has started; the child keeps running independently of the GUI.
func launchExcluded(execLine string) (string, error) {
	argv, err := appscan.ParseExec(execLine)
	if err != nil {
		return "", fmt.Errorf("could not parse command %q: %w", execLine, err)
	}
	if len(argv) == 0 {
		return "", fmt.Errorf("empty command")
	}
	if !lookPathOK(launcher) {
		return "", fmt.Errorf("%q not found on PATH; install the setuid tailscale-exclude helper", launcher)
	}
	cmd := exec.Command(launcher, argv...)
	// Detach: run in its own session so closing the GUI does not signal it,
	// and discard its stdio.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("launching %s: %w", argv[0], err)
	}
	// Reap nothing: release so we don't keep a zombie handle.
	_ = cmd.Process.Release()
	return fmt.Sprintf("Launched %s outside the tunnel.", argv[0]), nil
}

// browseAndLaunch opens a native file chooser to pick an executable and
// launches it excluded. Returns an empty string (no error) if the user cancels.
func browseAndLaunch() (string, error) {
	picker := filePicker()
	if picker == nil {
		return "", fmt.Errorf("no file chooser found; install zenity or kdialog")
	}
	out, err := exec.Command(picker[0], picker[1:]...).Output()
	if err != nil {
		// Non-zero exit means the user cancelled; treat as a no-op.
		return "", nil
	}
	path := strings.TrimSpace(string(out))
	if path == "" {
		return "", nil
	}
	return launchExcluded(shellQuote(path))
}

// stopExcluding moves an excluded process back into the tunnel. This requires
// privilege (the root cgroup is root-owned), so unless we are already root we
// go through pkexec, which prompts the user for authorization.
func stopExcluding(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("invalid pid %d", pid)
	}
	ts, err := exec.LookPath("tailscale")
	if err != nil {
		return "", fmt.Errorf("tailscale CLI not found on PATH: %w", err)
	}
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.Command(ts, "split-tunnel", "remove", strconv.Itoa(pid))
	} else {
		pkexec, err := exec.LookPath("pkexec")
		if err != nil {
			return "", fmt.Errorf("stopping requires root; pkexec not found. Run: sudo tailscale split-tunnel remove %d", pid)
		}
		cmd = exec.Command(pkexec, ts, "split-tunnel", "remove", strconv.Itoa(pid))
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("stop excluding pid %d: %v: %s", pid, err, strings.TrimSpace(string(out)))
	}
	return fmt.Sprintf("Returned pid %d to the tunnel.", pid), nil
}

// filePicker returns the argv of an available native file chooser that prints
// the chosen path to stdout, or nil if none is installed.
func filePicker() []string {
	if lookPathOK("zenity") {
		return []string{"zenity", "--file-selection", "--title=Choose a program to run outside the tunnel"}
	}
	if lookPathOK("kdialog") {
		return []string{"kdialog", "--getopenfilename", os.Getenv("HOME")}
	}
	return nil
}

func lookPathOK(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

// shellQuote single-quotes a path so ParseExec (POSIX word splitting) treats it
// as one argument even if it contains spaces.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
