# tunnels

VPN tunnels for Linux from one CLI and status bar widget, several at the same time:

- **OneConnect**: Clavister firewalls, including Microsoft Entra ID (OIDC) login, with a fallback to the standard AnyConnect login.
- **WireGuard**: NetworkManager profiles, connected without `sudo` or a terminal.

For example, a OneConnect session to work and a WireGuard tunnel to your own network can be up together.

## Requirements

- [`openconnect`](https://www.infradead.org/openconnect/) for OneConnect tunnels. The tool does not install it.
- NetworkManager (`nmcli`) for WireGuard tunnels.
- `pipx`, to install the tool (see below).

On Arch Linux / Omarchy:

```bash
sudo pacman -S openconnect python-pipx
```

On Debian / Ubuntu:

```bash
sudo apt install openconnect pipx
```

## Installation

```bash
pipx install git+https://github.com/fenomeno1991/tunnels.git
```

### Upgrading from clavister-vpn

The tool used to be called `clavister-vpn`. Remove the old package first, since both provide the `clavister-vpn` command, then install as above and run `tunnels setup-bar` to swap the bar widget:

```bash
pipx uninstall clavister-oidc-vpn
pipx install git+https://github.com/fenomeno1991/tunnels.git
tunnels setup-bar
```

Your remembered gateways carry over, and `clavister-vpn` still works as another name for `tunnels`.

## Usage

```bash
tunnels status                 # all tunnels and their state
tunnels up vdc                 # connect a WireGuard tunnel
sudo -E tunnels up vpn.example.com   # connect a OneConnect gateway
tunnels down vdc               # disconnect one tunnel
sudo tunnels down              # disconnect everything
```

`up` (or `connect`) takes either a WireGuard profile name or a OneConnect gateway address. Without a name, it reconnects the last tunnel you used. Connecting one tunnel leaves the others up. Only reconnecting to the same gateway replaces its session.

### Several tunnels at once

Every tunnel gets its own network interface. OneConnect uses `tun0`, `tun1` and so on, and WireGuard uses its profile's interface. That works as long as their routes don't collide:

- At most one tunnel should take the default route (full tunnel). The others should be split tunnels that only route their own subnets. If two tunnels both take the default route, the one that connected last wins.
- Two tunnels shouldn't route the same subnet.

Check with `ip route` while connected.

Only one OneConnect browser login can run at a time, because the login callback listens on port 80. Once a login completes you can start the next one.

## WireGuard tunnels

Any WireGuard profile in NetworkManager shows up automatically. To add a WireGuard `.conf` file, click **+** in the WireGuard section of the dropdown and pick one or more files. Or use the command line:

```bash
tunnels import                             # pick files in the file chooser
tunnels import ~/wg/office.conf            # becomes the tunnel "office"
tunnels import ~/wg/wg0.conf --name home   # or pick a name
```

The import turns autoconnect off, so the tunnel only comes up when you ask for it. Each tunnel gets its own interface name, even when two config files have the same name (two `wg0.conf`), so they can be up at the same time. To delete a profile, use `nmcli connection delete <name>`.

## OneConnect tunnels

Connecting needs root: the tool listens on local port 80 for the Entra ID login callback and starts the `openconnect` tunnel. Run it with `sudo -E`, where `-E` keeps your session environment so the browser can open for the login.

Because sudo uses a restricted search path (secure_path), either use the full path:

```bash
sudo -E ~/.local/bin/tunnels up oneconnect.org.com
```

or create a symlink once:

```bash
sudo ln -sf ~/.local/bin/tunnels /usr/local/bin/tunnels
```

If the gateway doesn't offer OIDC login (for example plain username/password or certificate authentication), the tool falls back to OpenConnect's standard AnyConnect login, which asks for your credentials in the terminal instead of opening a browser.

Gateways you connect to are remembered, most recent first. Remove one with `tunnels forget <address>`.

## Status bar widget

### Install

Run this as your normal user, without `sudo`:

```bash
tunnels setup-bar
```

On [Omarchy](https://omarchy.org/) this installs a bar widget to `~/.config/omarchy/plugins/io.github.fenomeno1991.tunnels/`. If the old Clavister VPN widget is on the bar, the new one takes its place. Otherwise it goes first on the right side. You can move it like any other widget, for example with `omarchy bar move io.github.fenomeno1991.tunnels --section right`.

Without the Omarchy shell, `setup-bar` adds a module to your Waybar config instead (a backup is saved next to it) and restarts Waybar. Clicking it opens a launcher menu with a connect or disconnect entry for every tunnel.

### Using it

The icon shows whether any tunnel is connected, and pulses while one is being set up. Clicking it opens a dropdown in the style of the Wi-Fi menu, with a WireGuard section and a OneConnect section. In the dropdown you can:

- click a tunnel to connect it, or to disconnect it if it's up. Each tunnel has its own state, so several can be up at once.
- use the main switch, which disconnects everything, or reconnects the last used tunnel when nothing is up
- click ✕ on a connected tunnel to disconnect just that one
- hover a OneConnect gateway and click ✕ to forget it
- click **+** next to WireGuard to import `.conf` files
- type a new gateway address and press Enter to connect to it

Keyboard: `j`/`k` or arrow keys move between tunnels, Enter connects or disconnects, `a` jumps to the address field, Esc closes.

WireGuard tunnels connect directly from the dropdown. OneConnect connects and disconnects open a terminal window, so `sudo` can ask for your password and you can follow the browser login (or type your VPN credentials, on gateways without OIDC). Keep that window open while you're connected. Closing it ends that OneConnect session.

### Keybindings

The widget can also be controlled from the command line, which makes it easy to bind to keys:

```bash
omarchy-shell io.github.fenomeno1991.tunnels up                  # connect the last used tunnel
omarchy-shell io.github.fenomeno1991.tunnels up vdc              # connect a specific tunnel
omarchy-shell io.github.fenomeno1991.tunnels down vdc            # disconnect one tunnel
omarchy-shell io.github.fenomeno1991.tunnels down                # disconnect everything
omarchy-shell io.github.fenomeno1991.tunnels importConfig        # import a WireGuard config
omarchy-shell io.github.fenomeno1991.tunnels toggle              # open/close the dropdown
```

### Updating

Reinstall, then run `setup-bar` again. If the widget changed, it restarts the Omarchy shell so the new version loads (the shell's own hot reload keeps running the old one):

```bash
pipx install --force git+https://github.com/fenomeno1991/tunnels.git
tunnels setup-bar
```

If `--force` fails with "A virtual environment already exists" (pipx with the uv backend), uninstall first:

```bash
pipx uninstall tunnels && pipx install git+https://github.com/fenomeno1991/tunnels.git
```

### Removing

```bash
omarchy plugin remove io.github.fenomeno1991.tunnels
```
