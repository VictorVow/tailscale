// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package appscan

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestStripFieldCodes(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"firefox %u", "firefox"},
		{"gimp-2.10 %U", "gimp-2.10"},
		{"/usr/bin/foo %F --flag %i", "/usr/bin/foo --flag"},
		{"env X=1 prog %f", "env X=1 prog"},
		{"prog100 %% literal", "prog100 % literal"},
		{"vlc --started-from-file %U", "vlc --started-from-file"},
		{"noargs", "noargs"},
	}
	for _, tt := range tests {
		if got := stripFieldCodes(tt.in); got != tt.want {
			t.Errorf("stripFieldCodes(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseExec(t *testing.T) {
	argv, err := ParseExec(`"/opt/My App/bin/run" --profile=default %U`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/opt/My App/bin/run", "--profile=default"}
	if !reflect.DeepEqual(argv, want) {
		t.Errorf("ParseExec = %v, want %v", argv, want)
	}
}

func TestParseDesktopEntry(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantOK  bool
		want    DesktopApp
	}{
		{
			name: "normal",
			content: `[Desktop Entry]
Type=Application
Name=Firefox
Exec=firefox %u
Icon=firefox
`,
			wantOK: true,
			want:   DesktopApp{Name: "Firefox", Exec: "firefox", Icon: "firefox"},
		},
		{
			name: "nodisplay filtered",
			content: `[Desktop Entry]
Type=Application
Name=Hidden Helper
Exec=helper
NoDisplay=true
`,
			wantOK: false,
		},
		{
			name: "hidden filtered",
			content: `[Desktop Entry]
Type=Application
Name=Gone
Exec=gone
Hidden=true
`,
			wantOK: false,
		},
		{
			name: "non-application filtered",
			content: `[Desktop Entry]
Type=Link
Name=Some Link
URL=https://example.com
Exec=whatever
`,
			wantOK: false,
		},
		{
			name: "missing exec filtered",
			content: `[Desktop Entry]
Type=Application
Name=No Exec
`,
			wantOK: false,
		},
		{
			name: "stops at action group, first Name wins",
			content: `[Desktop Entry]
Type=Application
Name=Browser
Exec=browser %U
Icon=web

[Desktop Action NewWindow]
Name=New Window
Exec=browser --new-window
`,
			wantOK: true,
			want:   DesktopApp{Name: "Browser", Exec: "browser", Icon: "web"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseDesktopEntry(strings.NewReader(tt.content))
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v (got %+v)", ok, tt.wantOK, got)
			}
			if ok && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestInstalledAppsScanAndDedup(t *testing.T) {
	// Two XDG data dirs; the first should win for a duplicate name.
	high := t.TempDir()
	low := t.TempDir()
	writeDesktop(t, high, "browser.desktop", "[Desktop Entry]\nType=Application\nName=Browser\nExec=/high/browser %u\n")
	writeDesktop(t, low, "browser.desktop", "[Desktop Entry]\nType=Application\nName=Browser\nExec=/low/browser %u\n")
	writeDesktop(t, low, "editor.desktop", "[Desktop Entry]\nType=Application\nName=Editor\nExec=editor\n")
	writeDesktop(t, low, "hidden.desktop", "[Desktop Entry]\nType=Application\nName=Hidden\nExec=h\nNoDisplay=true\n")

	t.Setenv("XDG_DATA_HOME", high)
	t.Setenv("XDG_DATA_DIRS", low)

	apps := InstalledApps()
	if len(apps) != 2 {
		t.Fatalf("got %d apps, want 2: %+v", len(apps), apps)
	}
	// Sorted case-insensitively: Browser, Editor.
	if apps[0].Name != "Browser" || apps[1].Name != "Editor" {
		t.Fatalf("unexpected/unsorted apps: %+v", apps)
	}
	// High-precedence dir wins the duplicate.
	if apps[0].Exec != "/high/browser" {
		t.Errorf("dedup precedence wrong: got Exec %q, want /high/browser", apps[0].Exec)
	}
}

func TestExcludedProcs(t *testing.T) {
	dir := t.TempDir()
	procsFile := filepath.Join(dir, "cgroup.procs")
	if err := os.WriteFile(procsFile, []byte("100\n200\n\n"), 0644); err != nil {
		t.Fatal(err)
	}
	commDir := t.TempDir()
	mkComm(t, commDir, 100, "firefox")
	// pid 200 has no comm file -> name "?"

	procs, err := ExcludedProcs(procsFile, commDir)
	if err != nil {
		t.Fatal(err)
	}
	want := []ExcludedProc{{Pid: 100, Name: "firefox"}, {Pid: 200, Name: "?"}}
	if !reflect.DeepEqual(procs, want) {
		t.Errorf("ExcludedProcs = %+v, want %+v", procs, want)
	}

	// Missing procs file => empty, no error.
	procs, err = ExcludedProcs(filepath.Join(dir, "does-not-exist"), commDir)
	if err != nil || len(procs) != 0 {
		t.Errorf("missing file: got procs=%+v err=%v, want empty/nil", procs, err)
	}
}

func writeDesktop(t *testing.T, dir, name, content string) {
	t.Helper()
	appsDir := filepath.Join(dir, "applications")
	if err := os.MkdirAll(appsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appsDir, name), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func mkComm(t *testing.T, commDir string, pid int, name string) {
	t.Helper()
	d := filepath.Join(commDir, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "comm"), []byte(name+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
}
