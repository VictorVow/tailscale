// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package appscan discovers installed desktop applications (from freedesktop
// .desktop files) and the processes currently excluded from the Tailscale
// tunnel. It is used by the tailscale-splittunnel GUI to present a Mullvad-style
// launch-first split tunneling interface.
//
// It deliberately has no GUI/cgo dependencies so the logic stays unit-testable
// on any platform.
package appscan

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	shellquote "github.com/kballard/go-shellquote"
)

// DesktopApp is a launchable desktop application parsed from a .desktop file.
type DesktopApp struct {
	Name string `json:"name"` // human-readable name (Desktop Entry "Name")
	Exec string `json:"exec"` // command line with field codes stripped
	Icon string `json:"icon"` // icon name or path ("Icon"), best-effort, may be empty
}

// ExcludedProc is a process currently in the split-tunnel cgroup.
type ExcludedProc struct {
	Pid  int    `json:"pid"`
	Name string `json:"name"` // /proc/<pid>/comm, best-effort
}

// applicationDirs returns the directories to scan for .desktop files, following
// the XDG Base Directory spec: $XDG_DATA_HOME and each of $XDG_DATA_DIRS, with
// the conventional defaults, each suffixed with "applications".
func applicationDirs() []string {
	var roots []string

	dataHome := os.Getenv("XDG_DATA_HOME")
	if dataHome == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dataHome = filepath.Join(home, ".local", "share")
		}
	}
	if dataHome != "" {
		roots = append(roots, dataHome)
	}

	dataDirs := os.Getenv("XDG_DATA_DIRS")
	if dataDirs == "" {
		dataDirs = "/usr/local/share:/usr/share"
	}
	for _, d := range strings.Split(dataDirs, ":") {
		if d != "" {
			roots = append(roots, d)
		}
	}

	dirs := make([]string, 0, len(roots))
	seen := make(map[string]bool)
	for _, r := range roots {
		d := filepath.Join(r, "applications")
		if seen[d] {
			continue
		}
		seen[d] = true
		dirs = append(dirs, d)
	}
	return dirs
}

// InstalledApps returns the launchable desktop applications found on the
// system, sorted case-insensitively by name and deduplicated by name (earlier
// directories in XDG search order win, matching desktop-file precedence).
func InstalledApps() []DesktopApp {
	byName := make(map[string]DesktopApp)
	var order []string

	for _, dir := range applicationDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".desktop") {
				continue
			}
			app, ok := parseDesktopFile(filepath.Join(dir, e.Name()))
			if !ok {
				continue
			}
			key := strings.ToLower(app.Name)
			if _, dup := byName[key]; dup {
				continue // earlier (higher-precedence) dir already provided it
			}
			byName[key] = app
			order = append(order, key)
		}
	}

	apps := make([]DesktopApp, 0, len(order))
	for _, k := range order {
		apps = append(apps, byName[k])
	}
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps
}

// parseDesktopFile parses a single .desktop file, returning the app and whether
// it is a launchable, displayable Application entry.
func parseDesktopFile(path string) (DesktopApp, bool) {
	f, err := os.Open(path)
	if err != nil {
		return DesktopApp{}, false
	}
	defer f.Close()
	return ParseDesktopEntry(f)
}

// desktopReader is the minimal interface ParseDesktopEntry needs; *os.File and
// *strings.Reader both satisfy it.
type desktopReader interface{ Read(p []byte) (int, error) }

// ParseDesktopEntry parses the [Desktop Entry] group of a .desktop file from r.
// It reports ok=false for entries that are not displayable applications
// (Type != Application, NoDisplay/Hidden true, or no usable Exec/Name).
//
// Exported for testing.
func ParseDesktopEntry(r desktopReader) (DesktopApp, bool) {
	var (
		inEntry  bool
		name     string
		execLine string
		icon     string
		typ      string
		noShow   bool
	)

	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			// We only care about the main group; stop once we leave it (the
			// first group in a .desktop file is [Desktop Entry], and per-action
			// groups follow).
			if inEntry {
				break
			}
			inEntry = line == "[Desktop Entry]"
			continue
		}
		if !inEntry {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "Name":
			if name == "" { // first (unlocalized) Name wins
				name = val
			}
		case "Exec":
			execLine = val
		case "Icon":
			icon = val
		case "Type":
			typ = val
		case "NoDisplay", "Hidden":
			if strings.EqualFold(val, "true") {
				noShow = true
			}
		}
	}

	if noShow || name == "" || execLine == "" {
		return DesktopApp{}, false
	}
	if typ != "" && typ != "Application" {
		return DesktopApp{}, false
	}
	return DesktopApp{
		Name: name,
		Exec: stripFieldCodes(execLine),
		Icon: icon,
	}, true
}

// stripFieldCodes removes freedesktop Exec field codes (%f %F %u %U %i %c %k
// and a literal "%%" escape) from an Exec line, returning a runnable command.
func stripFieldCodes(exec string) string {
	var b strings.Builder
	for i := 0; i < len(exec); i++ {
		if exec[i] != '%' || i+1 >= len(exec) {
			b.WriteByte(exec[i])
			continue
		}
		switch exec[i+1] {
		case '%':
			b.WriteByte('%') // literal percent
		case 'f', 'F', 'u', 'U', 'i', 'c', 'k', 'd', 'D', 'n', 'N', 'v', 'm':
			// drop the field code
		default:
			b.WriteByte(exec[i])
			b.WriteByte(exec[i+1])
		}
		i++ // consumed the char after '%'
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// ParseExec splits a (field-code-stripped) Exec line into an argv slice using
// POSIX shell word-splitting rules.
func ParseExec(exec string) ([]string, error) {
	return shellquote.Split(stripFieldCodes(exec))
}

// ExcludedProcs reads the split-tunnel cgroup's process list and returns the
// excluded processes with best-effort names. procsFile is the cgroup.procs path
// (e.g. /sys/fs/cgroup/tailscale-exclude/cgroup.procs); commDir is the proc
// mount (normally "/proc"). Both are parameters so the logic is testable.
func ExcludedProcs(procsFile, commDir string) ([]ExcludedProc, error) {
	pids, err := readPIDs(procsFile)
	if err != nil {
		return nil, err
	}
	procs := make([]ExcludedProc, 0, len(pids))
	for _, pid := range pids {
		procs = append(procs, ExcludedProc{Pid: pid, Name: procComm(commDir, pid)})
	}
	return procs, nil
}

// readPIDs parses a cgroup.procs-style file (one decimal PID per line). A
// missing file yields no PIDs and no error, since an absent cgroup just means
// nothing is excluded.
func readPIDs(procsFile string) ([]int, error) {
	f, err := os.Open(procsFile)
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

// procComm returns the process name from <commDir>/<pid>/comm, or "?" if
// unavailable.
func procComm(commDir string, pid int) string {
	b, err := os.ReadFile(filepath.Join(commDir, strconv.Itoa(pid), "comm"))
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(string(b))
}
