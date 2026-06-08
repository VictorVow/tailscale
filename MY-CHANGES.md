# My Changes

This document tracks local changes made to this Tailscale fork that are not
(yet) part of upstream.

## 1. Add Linux application split tunneling

Application-based split tunneling for Linux: lets selected programs reach the
network as if Tailscale were not running, bypassing the tunnel and any exit
node. This ports the design of Mullvad's `mullvadvpn-app` split tunneling
(cgroup + packet mark + setuid launcher) to Tailscale, reusing the marking and
routing machinery Tailscale already has.

### How it works

Tailscale already defines a **bypass firewall mark** `0x80000`
(`tsconst.LinuxBypassMark`) that `tailscaled` sets on its own sockets via
`SO_MARK`, and the Linux router installs ip rules
(`ip rule add fwmark 0x80000/0xff0000 table main/default`) so that any packet
carrying that mark is routed via the main routing table instead of the
Tailscale table — i.e. it egresses the physical interface and bypasses the
tunnel/exit node.

This feature gets an excluded application's packets to carry that existing mark:

1. A dedicated **cgroup v2** (`/sys/fs/cgroup/tailscale-exclude`) is created by
   `tailscaled`.
2. A firewall rule in `mangle/OUTPUT` matches packets from that cgroup
   (`-m cgroup --path tailscale-exclude`) and sets the bypass mark
   (`-j MARK --set-xmark 0x80000/0xff0000`). After the `mangle/OUTPUT` hook the
   kernel re-evaluates the routing decision, so the mark takes effect and the
   packet is routed out the physical interface.
3. A setuid-root launcher, `tailscale-exclude`, adds its own process to the
   cgroup, drops back to the invoking user's privileges, and execs the target
   program. Child processes inherit the cgroup, so the whole process tree is
   excluded.

### Enabling

The feature is opt-in via an environment knob on the daemon:

```sh
# Run tailscaled with split tunneling enabled. On router Up() this creates the
# cgroup and installs the firewall rule; on Close() it tears them down.
sudo TS_SPLIT_TUNNEL=1 tailscaled
```

If the system has no cgroup v2 hierarchy, the daemon logs that split tunneling
is unavailable and continues normally.

### Usage

```sh
# Launch a program with its traffic excluded from the tunnel:
tailscale split-tunnel run curl https://ifconfig.me
# (equivalently, the setuid helper directly:)
tailscale-exclude curl https://ifconfig.me

# Inspect / manage exclusions:
tailscale split-tunnel status          # active? which PIDs are excluded
sudo tailscale split-tunnel add <pid>   # exclude an already-running process
sudo tailscale split-tunnel remove <pid># return a process to the tunnel
sudo tailscale split-tunnel clear       # return all processes to the tunnel
```

The `tailscale-exclude` binary must be installed **setuid root** so that an
unprivileged user can join the privileged cgroup; it drops privileges before
exec'ing the target program.

### Files

New:

- `net/splittunnel/splittunnel.go` — cross-platform `Manager` interface and
  shared types/docs.
- `net/splittunnel/splittunnel_linux.go` — Linux implementation: cgroup v2
  create/destroy, PID add/remove/list, and idempotent install/removal of the
  `iptables`/`ip6tables` `mangle/OUTPUT` mark rule.
- `net/splittunnel/splittunnel_stub.go` — non-Linux stub returning
  `ErrNotSupported`.
- `net/splittunnel/splittunnel_linux_test.go` — unit test asserting the
  firewall rule targets `mangle/OUTPUT`, matches the cgroup by path, and sets
  the bypass mark.
- `cmd/tailscale-exclude/tailscale-exclude.go` — setuid-root launcher (Linux);
  `cmd/tailscale-exclude/tailscale-exclude_other.go` — non-Linux stub.
- `cmd/tailscale/cli/split-tunnel.go` — `tailscale split-tunnel`
  (`status`/`run`/`add`/`remove`/`clear`) CLI, operating on the local cgroup
  filesystem.

Modified:

- `wgengine/router/osrouter/router_linux.go` — added a `splitTunnel`
  `splittunnel.Manager` field, constructed when `TS_SPLIT_TUNNEL=1`; wired
  `Enable()` into `Up()` and `Close()` into the router's `Close()`.
- `cmd/tailscale/cli/cli.go` — registered `splitTunnelCmd`.
- `cmd/tailscaled/depaware.txt` — regenerated for the new linux-only dependency
  on `tailscale.com/net/splittunnel`.

### Design notes and boundaries

- **Enablement is via the `TS_SPLIT_TUNNEL` envknob**, not a `tailscale up`
  preference. Threading a real pref through `ipn`/`ipnlocal`/LocalAPI/the GUI is
  a larger, separate change; the envknob keeps this self-contained.
- **The firewall rule uses the `iptables`/`ip6tables` CLI** (`-m cgroup --path`)
  rather than `linuxfw.NetfilterRunner`'s nftables netlink builder. The
  `mangle/OUTPUT` mark rule is independent of Tailscale's filter chains, and the
  CLI path (which also works under iptables-nft) is more robust than
  hand-building cgroup-v2 nftables expressions. On a pure-nftables host without
  the `iptables` shim the IPv4 rule will not install (logged; the tunnel still
  works).
- **GUI is out of scope** — Tailscale's desktop GUIs live in separate repos.

### Verification

- `go build` passes for `net/splittunnel`, `cmd/tailscale-exclude`,
  `cmd/tailscale`, `cmd/tailscaled`, and `wgengine/router/osrouter`.
- Cross-compiles for `darwin` and `windows` (stubs).
- `go vet` and `gofmt` are clean; the package unit test passes; the CLI help and
  `status` output render correctly.
- Not yet validated: a live, root, on-host end-to-end test confirming excluded
  traffic bypasses an active exit node.

## 2. Add minimal desktop GUI for Linux split tunneling

A small desktop GUI for the split tunneling feature from section 1, modeled on
Mullvad VPN's Linux split-tunneling screen. It is **launch-first**: it lists
installed applications and lets you launch one so its traffic bypasses the
Tailscale tunnel (and any exit node), and it shows the processes currently
excluded with a control to return them to the tunnel.

### How it works

The GUI is a single HTML/CSS/JS page rendered in a native window via
[`github.com/webview/webview_go`][webview] (webkit2gtk). It runs as the normal
user and drives the existing backend directly — no new daemon/LocalAPI plumbing:

- **List apps** — parses freedesktop `.desktop` files under the XDG data dirs.
- **Launch excluded** — runs `tailscale-exclude <app>` (the setuid-root helper
  from section 1), which places the new process in the
  `/sys/fs/cgroup/tailscale-exclude` cgroup that `tailscaled` marks.
- **Excluded now** — reads `/sys/fs/cgroup/tailscale-exclude/cgroup.procs` and
  maps PIDs to names via `/proc/<pid>/comm`.
- **Stop excluding** — runs `pkexec tailscale split-tunnel remove <pid>`
  (polkit prompt), since returning a process to the tunnel needs root.
- **Find another app…** — a `zenity`/`kdialog` file chooser to launch an
  arbitrary binary excluded.

When split tunneling is not active (the cgroup is absent because `tailscaled`
was not started with `TS_SPLIT_TUNNEL=1`) or the `tailscale-exclude` helper is
not installed, the window shows an explanatory panel instead of the app list,
mirroring Mullvad's "unsupported" message.

### Files

New:

- `feature/splittunnel/appscan/appscan.go` — pure-Go, cgo-free, unit-testable
  discovery: `.desktop` parsing (`InstalledApps`, `ParseDesktopEntry`,
  field-code stripping), `Exec`→argv via `go-shellquote` (`ParseExec`), and the
  excluded-process reader (`ExcludedProcs`).
- `feature/splittunnel/appscan/appscan_test.go` — table tests for the above.
- `cmd/tailscale-splittunnel/tailscale-splittunnel.go` — the webview app
  (Linux); binds `stStatus`/`stApps`/`stExcluded`/`stLaunch`/
  `stBrowseAndLaunch`/`stStopExcluding` to the JS UI.
- `cmd/tailscale-splittunnel/tailscale-splittunnel_other.go` — non-Linux stub.
- `cmd/tailscale-splittunnel/ui.html` — embedded Mullvad-style UI (search,
  app list, "Find another app…", "Excluded now" list, inactive panel).
- `cmd/tailscale-splittunnel/README.md` — prerequisites and usage.

Modified:

- `go.mod` / `go.sum` — added `github.com/webview/webview_go`. This affects only
  the new optional GUI binary; the `tailscale`/`tailscaled` binaries and their
  `depaware.txt` are unchanged (they don't import it).

### Build prerequisites

The GUI uses cgo + webkit2gtk: a C toolchain with `CGO_ENABLED=1`,
`pkg-config`, and `libwebkit2gtk-4.1-dev` (or `-4.0-dev`). The `appscan`
package has no such requirement and builds/tests anywhere. Optional runtime
helpers: `zenity`/`kdialog` (file chooser) and `pkexec` (stop excluding); the
GUI degrades gracefully without them.

### Verification

- `go build`/`go test`/`go vet` pass for `feature/splittunnel/appscan` on the
  plain dev host (no webkit needed).
- The Linux GUI was compiled as a real cgo binary and `go vet`-checked inside a
  Nix devshell providing `pkg-config` + `webkitgtk_4_1` (with a small
  `webkit2gtk-4.0`→`4.1` pkg-config shim, since webview_go requests the 4.0
  name). It also ran headlessly under `xvfb`: GTK, WebKit and the JS engine
  initialize and all six webview bindings register without error.
- The non-Linux stub cross-compiles for `darwin` and `windows`.
- Not yet validated: full interactive end-to-end on a real Linux desktop with
  `tailscaled` running `TS_SPLIT_TUNNEL=1` and the setuid `tailscale-exclude`
  helper installed (launch an app, confirm it appears in "Excluded now" and its
  traffic bypasses an exit node, then "Stop" it).

[webview]: https://github.com/webview/webview_go
