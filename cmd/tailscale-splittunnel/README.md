# tailscale-splittunnel

A minimal desktop GUI for Tailscale's Linux application split tunneling, modeled
on Mullvad VPN's split-tunneling screen. It is **launch-first**: pick an
installed application (or browse for any program) and it is launched so that its
traffic bypasses the Tailscale tunnel and any exit node. The window also lists
the processes that are currently excluded and lets you stop excluding them.

It is a small HTML/CSS/JS page rendered in a native [webview] window. All
privileged work happens in `tailscaled` and the setuid `tailscale-exclude`
helper, so the GUI itself runs as your normal user.

## How it fits together

```
tailscale-splittunnel (GUI, your user)
  ├─ lists installed apps from .desktop files
  ├─ launch  → runs `tailscale-exclude <app>`  (setuid root helper)
  │             → puts the process in the /sys/fs/cgroup/tailscale-exclude cgroup
  │             → tailscaled's firewall mark routes it around the tunnel
  ├─ excluded now → reads /sys/fs/cgroup/tailscale-exclude/cgroup.procs
  └─ stop     → `pkexec tailscale split-tunnel remove <pid>` (polkit prompt)
```

Split tunneling must be enabled in the daemon first:

```sh
sudo TS_SPLIT_TUNNEL=1 tailscaled      # creates the cgroup + firewall mark rule
```

and the `tailscale-exclude` helper must be installed **setuid root** and on your
`PATH`. If either is missing, the GUI shows an explanatory panel instead of the
app list.

## Build prerequisites

The GUI uses cgo and webkit2gtk:

- a C toolchain with `CGO_ENABLED=1`
- `pkg-config`
- `libwebkit2gtk-4.1-dev` (or `libwebkit2gtk-4.0-dev`)

Optional runtime helpers (the GUI degrades gracefully without them):

- `zenity` or `kdialog` — used by the "Find another app…" file chooser
- `pkexec` — used to authorize "Stop" (returning a process to the tunnel)

## Build & run

```sh
CGO_ENABLED=1 go build ./cmd/tailscale-splittunnel/
./tailscale-splittunnel
```

[webview]: https://github.com/webview/webview_go
