#!/usr/bin/env python3
"""tunnels: OneConnect (Clavister, with Entra ID OIDC) and WireGuard VPNs from one
CLI and bar widget, several at the same time.

OneConnect tunnels run as openconnect processes (one per gateway, so each gets
its own tun device); WireGuard tunnels are NetworkManager profiles driven
through nmcli, which needs neither root nor a terminal.
"""
import argparse
import base64
import filecmp
import hashlib
import http.server
import json
import os
import pwd
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
import requests

ONECONNECT = "oneconnect"
WIREGUARD = "wireguard"

def user_home():
    # Under sudo, keep config in the invoking user's home so the bar can read it
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            return pwd.getpwnam(sudo_user).pw_dir
        except KeyError:
            pass
    return os.path.expanduser("~")

CONFIG_DIR = os.path.join(user_home(), ".config", "tunnels")
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
# Before the rename the tool was clavister-vpn; its remembered gateways carry over
OLD_CONFIG_FILE = os.path.join(user_home(), ".config", "clavister-vpn", "config.json")
# Sent to the gateway: Clavister's server expects its own client's user agent
USER_AGENT = "Clavister OneConnect VPN"
REDIRECT_URI = "http://127.0.0.1/oneconnect/oauth/"
OMARCHY_SHELL_CONFIG = os.path.expanduser("~/.config/omarchy/shell.json")
OMARCHY_PLUGIN_ID = "io.github.fenomeno1991.tunnels"
OLD_OMARCHY_PLUGIN_ID = "io.github.fenomeno1991.clavister-vpn"
OMARCHY_PLUGIN_SRC = os.path.join(os.path.dirname(__file__), "omarchy")
EXE_NAMES = ("tunnels", "clavister-vpn")
MAX_SERVERS = 10
SERVER_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$")

auth_code = None

class OAuthCallbackHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global auth_code
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        if "code" in params:
            auth_code = params["code"][0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<h2>Entra ID Auth Successful! Return to your terminal.</h2>")
        else:
            self.send_response(400)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            err = params.get("error_description", ["Unknown error"])[0]
            self.wfile.write(f"<h2>Auth failed: {err}</h2>".encode("utf-8"))

    def log_message(self, format, *args):
        pass

def check_dependencies():
    missing = []
    if not shutil.which("openconnect"):
        missing.append("openconnect")
    if not shutil.which("xdg-open"):
        missing.append("xdg-open")
    if missing:
        print(f"[-] Error: Missing required system dependencies: {', '.join(missing)}")
        print("    Please install them via your package manager (e.g., sudo pacman -S openconnect)")
        sys.exit(1)

def notify(message):
    # Launched from the bar nobody sees stdout, so errors also go to a notification
    if shutil.which("notify-send") and os.geteuid() != 0:
        subprocess.Popen(["notify-send", "Tunnels", message],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

# ---------- Config ----------

def load_config():
    for path in (CONFIG_FILE, OLD_CONFIG_FILE):
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    return json.load(f)
            except Exception:
                pass
    return {}

def save_config(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    cfg = load_config()
    cfg.update(data)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f, indent=2)
    # Written as root under sudo: hand it back so the user (and the bar) can update it
    if os.geteuid() == 0 and os.environ.get("SUDO_UID"):
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", os.environ["SUDO_UID"]))
        for path in (CONFIG_DIR, CONFIG_FILE):
            os.chown(path, uid, gid)

def known_servers(cfg):
    servers = list(cfg.get("servers", []))
    last = cfg.get("last_server")
    if last and last not in servers:
        servers.insert(0, last)
    return servers

def last_tunnel(cfg):
    last = cfg.get("last")
    if isinstance(last, dict) and last.get("type") and last.get("name"):
        return last
    if cfg.get("last_server"):
        return {"type": ONECONNECT, "name": cfg["last_server"]}
    return None

def validate_server(server):
    server = server.strip()
    if server.startswith("https://"):
        server = server[len("https://"):]
    server = server.rstrip("/")
    if not SERVER_RE.match(server):
        print(f"[-] Error: '{server}' is not a valid gateway address.")
        sys.exit(1)
    return server

def remember_server(server):
    # Most recently used first, so the last one is always on top
    servers = [s for s in known_servers(load_config()) if s != server]
    save_config({"last_server": server, "servers": [server] + servers[:MAX_SERVERS - 1],
                 "last": {"type": ONECONNECT, "name": server}})

def get_server(args_server):
    if args_server:
        server = validate_server(args_server)
        remember_server(server)
        return server
    cfg = load_config()
    if cfg.get("last_server"):
        return cfg["last_server"]
    # Default prompt if nothing found
    server = input("Enter Clavister VPN Gateway (e.g. oneconnect.org.com): ").strip()
    if not server:
        print("[-] Error: Gateway address is required.")
        sys.exit(1)
    server = validate_server(server)
    remember_server(server)
    return server

# ---------- Processes ----------

def proc_cmdlines():
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                raw = f.read()
        except OSError:
            continue
        if raw:
            yield int(entry), [a.decode(errors="replace") for a in raw.rstrip(b"\0").split(b"\0")]

def oneconnect_sessions():
    # {gateway: [pid, ...]}; run_openconnect passes the gateway as https://<server>
    sessions = {}
    for pid, argv in proc_cmdlines():
        if os.path.basename(argv[0]) != "openconnect":
            continue
        for arg in argv[1:]:
            if arg.startswith("https://"):
                sessions.setdefault(arg[len("https://"):].rstrip("/"), []).append(pid)
                break
    return sessions

def connect_processes(cfg, profiles):
    # [(pid, gateway)] for running `tunnels connect|up <gateway>` commands (and
    # the clavister-vpn ones from before the rename): the sudo prompt and the
    # browser login, before openconnect starts
    found = []
    me = os.getpid()
    for pid, argv in proc_cmdlines():
        if pid == me:
            continue
        for i, arg in enumerate(argv[:-1]):
            if os.path.basename(arg) in EXE_NAMES and argv[i + 1] in ("connect", "up"):
                if "--terminal" in argv:
                    break
                names = [a for a in argv[i + 2:] if not a.startswith("-")]
                last = last_tunnel(cfg)
                name = names[0] if names else (last["name"] if last else None)
                if name and name not in profiles:
                    found.append((pid, os.path.basename(argv[0]), name))
                break
    return found

def kill_pids(pids):
    pids = sorted(set(pids))
    if not pids:
        return
    if os.geteuid() == 0:
        for pid in pids:
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
    else:
        subprocess.run(["sudo", "kill"] + [str(p) for p in pids],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

# ---------- WireGuard (NetworkManager) ----------

def nmcli_fields(line):
    # nmcli -t separates with ':' and escapes literal ':' and '\' with a backslash
    fields, cur, escaped = [], "", False
    for ch in line:
        if escaped:
            cur += ch
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append(cur)
            cur = ""
        else:
            cur += ch
    fields.append(cur)
    return fields

def nmcli_rows(*args):
    if not shutil.which("nmcli"):
        return []
    result = subprocess.run(["nmcli", "-t"] + list(args), capture_output=True, text=True)
    if result.returncode != 0:
        return []
    return [nmcli_fields(line) for line in result.stdout.splitlines() if line]

def wireguard_profiles():
    return [row[0] for row in nmcli_rows("-f", "NAME,TYPE", "connection", "show")
            if len(row) >= 2 and row[1] == WIREGUARD]

def wireguard_active():
    states = {"activated": "connected", "activating": "connecting"}
    active = {}
    for row in nmcli_rows("-f", "NAME,TYPE,STATE", "connection", "show", "--active"):
        if len(row) >= 3 and row[1] == WIREGUARD and row[2] in states:
            active[row[0]] = states[row[2]]
    return active

def wireguard_switch(action, name):
    print(f"[*] {'Connecting' if action == 'up' else 'Disconnecting'} WireGuard tunnel {name}...")
    result = subprocess.run(["nmcli", "connection", action, "id", name], capture_output=True, text=True)
    if result.returncode != 0:
        err = (result.stderr or result.stdout).strip()
        print(f"[-] {err}")
        notify(f"WireGuard {name}: {err}")
        return False
    if action == "up":
        save_config({"last": {"type": WIREGUARD, "name": name}})
    print(f"[+] WireGuard tunnel {name} {'connected' if action == 'up' else 'disconnected'}.")
    return True

# ---------- OneConnect ----------

def open_browser(url):
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            uid = subprocess.check_output(["id", "-u", sudo_user]).decode().strip()
            env = os.environ.copy()
            env["XDG_RUNTIME_DIR"] = f"/run/user/{uid}"
            subprocess.Popen(["sudo", "-u", sudo_user, "-E", "xdg-open", url], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except Exception:
            pass
    subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def extract_cookie(session, resp):
    for k, v in session.cookies.get_dict().items():
        if k.lower() in ("webvpn", "svpncookie"):
            return f"{k}={v}"
    if "webvpn" in resp.headers.get("Set-Cookie", ""):
        return resp.headers["Set-Cookie"].split(";")[0]
    if "<?xml" in resp.text or "<config-auth" in resp.text:
        try:
            root = ET.fromstring(resp.text)
            for tag in ("session-token", "cookie", "webvpn"):
                el = root.find(f".//{tag}")
                if el is not None and el.text:
                    return el.text.strip()
        except Exception:
            pass
    return None

def cmd_connect(server_arg):
    check_dependencies()
    server = get_server(server_arg)
    vpn_url = f"https://{server}"

    if os.geteuid() != 0:
        print("[-] Error: Connecting requires root privileges. Please run with sudo -E.")
        sys.exit(1)

    # Other tunnels stay up; only a session to this same gateway is replaced
    existing = oneconnect_sessions().get(server)
    if existing:
        print(f"[*] Closing the current session to {server}...")
        kill_pids(existing)

    session = requests.Session()
    session.headers.update({
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "X-Transcend-Version": "1",
        "X-Aggregate-Auth": "1",
        "X-Support-HTTP-Auth": "true",
        "Content-Type": "application/xml; charset=utf-8",
    })

    init_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<config-auth client="vpn" type="init" aggregate-auth-version="2">'
        '<version who="vpn">v9.21</version>'
        '<device-id>linux-64</device-id>'
        f'<group-access>{vpn_url}/</group-access>'
        '</config-auth>'
    )
    print(f"[*] Requesting authentication method from {server}...")
    try:
        r = session.post(f"{vpn_url}/", data=init_xml)
    except requests.RequestException as e:
        print(f"[-] Could not reach gateway {server}: {e}")
        sys.exit(1)

    oidc = parse_oidc_config(r.text)
    if oidc is None:
        # No OIDC offered (e.g. username/password or certificate auth):
        # openconnect handles the standard AnyConnect login prompts itself.
        print("[*] Gateway does not offer OIDC login. Falling back to standard login via OpenConnect...")
        run_openconnect(vpn_url)
        return
    discovery_url, client_id, nonce = oidc

    try:
        server_listener = http.server.HTTPServer(("127.0.0.1", 80), OAuthCallbackHandler)
    except OSError as e:
        print(f"[-] Error: Could not listen on port 80 for the login callback: {e}")
        print("    Another OneConnect login may be in progress; finish that one first.")
        sys.exit(1)

    print(f"[+] Got OIDC configuration and session nonce.")
    oidc_cfg = requests.get(discovery_url).json()
    authorize_endpoint = oidc_cfg["authorization_endpoint"]
    token_endpoint = oidc_cfg["token_endpoint"]

    code_verifier = secrets.token_urlsafe(64)
    hashed = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(hashed).decode("ascii").rstrip("=")

    auth_params = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "response_mode": "query",
        "scope": "openid profile email",
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    auth_url = f"{authorize_endpoint}?" + urllib.parse.urlencode(auth_params)
    print(f"\n[*] Opening browser for Microsoft Entra ID authentication...")
    open_browser(auth_url)

    global auth_code
    print("[*] Waiting for authentication callback on http://127.0.0.1/oneconnect/oauth/ ...")
    while auth_code is None:
        server_listener.handle_request()
    server_listener.server_close()

    print("[*] Exchanging authorization code for Entra ID Token...")
    token_resp = requests.post(token_endpoint, data={
        "client_id": client_id,
        "grant_type": "authorization_code",
        "code": auth_code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": code_verifier,
    })
    if not token_resp.ok:
        print(f"[-] Token exchange failed: {token_resp.text}")
        sys.exit(1)

    id_token = token_resp.json().get("id_token")
    print("[+] Acquired signed ID Token with matching Clavister nonce!")

    payload = f'<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-reply"><version who="vpn">v9.21</version><device-id>linux-64</device-id><auth><id-token>{id_token}</id-token><token>{id_token}</token><oidc-token>{id_token}</oidc-token><password>{id_token}</password></auth></config-auth>'
    session.headers["Authorization"] = f"Bearer {id_token}"

    cookie = None
    for endpoint in ["/auth", "/"]:
        resp = session.post(f"{vpn_url}{endpoint}", data=payload)
        cookie = extract_cookie(session, resp)
        if cookie:
            break

    if not cookie:
        print("[-] Authentication failed: Could not retrieve session cookie from gateway.")
        sys.exit(1)

    raw_token = cookie.split("=", 1)[1] if cookie.startswith("webvpn=") else cookie
    formatted_cookie = f"webvpn={raw_token}"
    print(f"[+] VPN session established. Launching OpenConnect tunnel...")
    run_openconnect(vpn_url, formatted_cookie)

def parse_oidc_config(text):
    # (discovery_url, client_id, nonce) when the gateway offers OIDC, else None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    values = []
    for tag in ("discovery-endpoint", "client-id", "nonce"):
        el = root.find(f".//{tag}")
        if el is None or not (el.text or "").strip():
            return None
        values.append(el.text.strip())
    return tuple(values)

def run_openconnect(vpn_url, cookie=None):
    # vpn_url stays a plain argument: oneconnect_sessions() reads it back from the command line.
    # openconnect picks the next free tun device, so several gateways can be up at once.
    argv = ["openconnect", "--protocol=anyconnect", f"--useragent={USER_AGENT}"]
    if cookie:
        proc = subprocess.Popen(argv + ["--cookie-on-stdin", vpn_url], stdin=subprocess.PIPE)
        proc.communicate(input=f"{cookie}\n".encode())
    else:
        # Interactive: openconnect prompts for username/password/MFA in this terminal
        subprocess.run(argv + [vpn_url])

def oneconnect_down(server=None):
    # Ends the tunnel, and a login still waiting for the browser, for one gateway or all
    sessions = oneconnect_sessions()
    servers = [server] if server else list(sessions)
    pids = [pid for s in servers for pid in sessions.get(s, [])]
    pids += [pid for pid, exe, name in connect_processes(load_config(), set())
             if exe != "sudo" and (server is None or name == server)]
    if not pids:
        if server:
            print(f"[*] {server} is not connected.")
        return
    print(f"[*] Ending OneConnect session{'' if server else 's'}{' to ' + server if server else ''}...")
    kill_pids(pids)
    print("[+] Disconnected.")

# ---------- Tunnel commands ----------

def resolve(name, profiles=None):
    # A WireGuard profile name wins; anything else is a OneConnect gateway
    if profiles is None:
        profiles = wireguard_profiles()
    if name in profiles:
        return WIREGUARD, name
    return ONECONNECT, validate_server(name)

def collect():
    cfg = load_config()
    profiles = wireguard_profiles()
    wg_active = wireguard_active()
    sessions = oneconnect_sessions()
    connecting = {name for _, _, name in connect_processes(cfg, set(profiles))}
    servers = known_servers(cfg)
    servers += [s for s in sessions if s not in servers]

    tunnels = [{"type": WIREGUARD, "name": n, "state": wg_active.get(n, "disconnected")} for n in profiles]
    for s in servers:
        state = "connected" if s in sessions else ("connecting" if s in connecting else "disconnected")
        tunnels.append({"type": ONECONNECT, "name": s, "state": state})
    return cfg, tunnels

def cmd_up(name, terminal=False):
    if not name:
        last = last_tunnel(load_config())
        if last:
            name = last["name"]
    if not name:
        if terminal:
            connect_in_terminal(None)
        else:
            cmd_connect(None)
        return
    kind, name = resolve(name)
    if kind == WIREGUARD:
        if not wireguard_switch("up", name):
            sys.exit(1)
    elif terminal:
        connect_in_terminal(name)
    else:
        cmd_connect(name)

def cmd_down(name=None, terminal=False):
    if name:
        kind, name = resolve(name)
        if kind == WIREGUARD:
            if not wireguard_switch("down", name):
                sys.exit(1)
        elif terminal and os.geteuid() != 0:
            run_in_terminal(f"sudo {shlex.quote(own_exe())} down {shlex.quote(name)}; sleep 2")
        else:
            oneconnect_down(name)
        return

    # Everything: WireGuard needs no root, OneConnect does
    for wg in wireguard_active():
        wireguard_switch("down", wg)
    if not oneconnect_sessions() and not connect_processes(load_config(), set()):
        return
    if terminal and os.geteuid() != 0:
        run_in_terminal(f"sudo {shlex.quote(own_exe())} down; sleep 2")
    else:
        oneconnect_down()

def cmd_status(waybar=False, as_json=False):
    cfg, tunnels = collect()
    up = [t for t in tunnels if t["state"] == "connected"]
    busy = [t for t in tunnels if t["state"] == "connecting"]
    state = "connected" if up else ("connecting" if busy else "disconnected")
    if as_json:
        print(json.dumps({
            "state": state,
            "connected": len(up),
            "tunnels": tunnels,
            "last": last_tunnel(cfg),
        }))
    elif waybar:
        if up:
            names = ", ".join(t["name"] for t in up)
            count = f" {len(up)}" if len(up) > 1 else ""
            # "active" highlights the module in the Omarchy shell bar
            out = {"text": f" 󰌋{count} VPN", "tooltip": f"Tunnels: {names}", "class": ["connected", "active"]}
        else:
            out = {"text": " 󰌆 ", "tooltip": "Tunnels: Disconnected", "class": "disconnected"}
        print(json.dumps(out))
    else:
        if not tunnels:
            print("[-] No tunnels yet. Connect to a gateway or import a WireGuard config.")
        for t in tunnels:
            mark = {"connected": "[+]", "connecting": "[*]"}.get(t["state"], "[ ]")
            print(f"{mark} {t['name']:<32} {t['type']:<10} {t['state']}")

IFNAME_RE = re.compile(r"[^A-Za-z0-9_-]")

def wireguard_interfaces():
    names = set()
    for profile in wireguard_profiles():
        out = subprocess.run(["nmcli", "-g", "connection.interface-name", "connection", "show", "id", profile],
                             capture_output=True, text=True).stdout.strip()
        if out:
            names.add(out)
    return names

def pick_wireguard_files():
    # The desktop file chooser (Omarchy's portal helper, else zenity); [] when nothing was picked
    title = "Import WireGuard config"
    if shutil.which("omarchy-file-select"):
        argv = ["omarchy-file-select", "--title", title, "--multiple", "--extensions", "conf"]
    elif shutil.which("zenity"):
        argv = ["zenity", "--file-selection", "--multiple", "--separator=\n", f"--title={title}",
                "--file-filter=WireGuard config | *.conf", "--file-filter=All files | *"]
    else:
        message = "No file chooser found. Run: tunnels import <file.conf>"
        print(f"[-] {message}")
        notify(message)
        sys.exit(1)
    out = subprocess.run(argv, capture_output=True, text=True).stdout
    return [line for line in out.splitlines() if line.strip()]

def import_wireguard(path, name=None):
    # Returns the new tunnel's name; raises ValueError with a message on failure
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise ValueError(f"{path} does not exist")
    name = name or os.path.splitext(os.path.basename(path))[0]
    if name in wireguard_profiles():
        raise ValueError(f"a tunnel named {name} already exists (pick another with --name)")

    # nmcli names the interface after the file, and two profiles sharing an
    # interface (say two wg0.conf) can't be up at once. Import from a copy
    # named after a free interface name instead.
    taken = wireguard_interfaces() | set(os.listdir("/sys/class/net"))
    base = IFNAME_RE.sub("", name)[:13] or "wg"
    ifname, n = base, 1
    while ifname in taken:
        n += 1
        ifname = f"{base[:15 - len(str(n))]}{n}"

    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, f"{ifname}.conf")
        shutil.copyfile(path, copy)
        result = subprocess.run(["nmcli", "connection", "import", "type", WIREGUARD, "file", copy],
                                capture_output=True, text=True)
    if result.returncode != 0:
        raise ValueError((result.stderr or result.stdout).strip() or "nmcli import failed")

    # Imports come up connected and autoconnect; a VPN should only run when asked for
    subprocess.run(["nmcli", "connection", "down", "id", ifname], capture_output=True)
    modify = ["nmcli", "connection", "modify", "id", ifname, "connection.autoconnect", "no"]
    if name != ifname:
        modify += ["connection.id", name]
    subprocess.run(modify, capture_output=True)
    return name

def cmd_import(path=None, name=None):
    if not shutil.which("nmcli"):
        message = "WireGuard tunnels need NetworkManager (nmcli)."
        print(f"[-] Error: {message}")
        notify(message)
        sys.exit(1)
    paths = [path] if path else pick_wireguard_files()
    if not paths:
        return
    failed = False
    for p in paths:
        try:
            imported = import_wireguard(p, name if len(paths) == 1 else None)
        except ValueError as e:
            failed = True
            print(f"[-] Import of {os.path.basename(p)} failed: {e}")
            notify(f"Import of {os.path.basename(p)} failed: {e}")
            continue
        print(f"[+] Imported WireGuard tunnel {imported}. Connect with: tunnels up {shlex.quote(imported)}")
        notify(f"Imported WireGuard tunnel {imported}")
    if failed:
        sys.exit(1)

def run_in_terminal(command):
    for term in ("xdg-terminal-exec", "foot", "alacritty", "kitty", "ghostty"):
        if shutil.which(term):
            break
    else:
        notify("No terminal emulator found.")
        return
    flag = "-e" if term in ("alacritty", "ghostty") else None
    argv = [term] + ([flag] if flag else []) + ["bash", "-c", command]
    subprocess.Popen(argv, start_new_session=True)

def own_exe():
    # sudo's secure_path won't include ~/.local/bin, so pass an absolute path
    return shutil.which("tunnels") or os.path.abspath(sys.argv[0])

def connect_in_terminal(server=None):
    # Launched from the bar there is no tty for sudo to prompt on, so run in a terminal
    cmd = f"sudo -E {shlex.quote(own_exe())} connect"
    if server:
        cmd += " " + shlex.quote(validate_server(server))
    run_in_terminal(cmd)

def cmd_forget(server):
    if server in wireguard_profiles():
        print(f"[-] {server} is a WireGuard profile in NetworkManager. Delete it with: nmcli connection delete {shlex.quote(server)}")
        sys.exit(1)
    cfg = load_config()
    servers = [s for s in known_servers(cfg) if s != server]
    data = {"servers": servers}
    if cfg.get("last_server") == server:
        data["last_server"] = servers[0] if servers else None
    last = last_tunnel(cfg)
    if last and last["type"] == ONECONNECT and last["name"] == server:
        data["last"] = {"type": ONECONNECT, "name": servers[0]} if servers else None
    save_config(data)
    print(f"[+] Forgot {server}.")

def cmd_menu():
    _, tunnels = collect()
    actions = {}
    for t in tunnels:
        verb = "Disconnect" if t["state"] != "disconnected" else "Connect"
        actions[f"{verb} {t['name']}"] = (verb, t["name"])
    if any(t["state"] != "disconnected" for t in tunnels):
        actions["Disconnect all"] = ("Disconnect", None)

    # Check for available dmenu-compatible launchers
    if shutil.which("walker"):
        cmd = ["walker", "--dmenu"]
    elif shutil.which("rofi"):
        cmd = ["rofi", "-dmenu", "-p", "Tunnels"]
    elif shutil.which("wofi"):
        cmd = ["wofi", "--dmenu", "--prompt", "Tunnels"]
    elif shutil.which("fuzzel"):
        cmd = ["fuzzel", "--dmenu"]
    else:
        print("[-] No supported launcher found (walker, rofi, wofi, fuzzel).")
        return

    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    choice, _ = proc.communicate(input="\n".join(actions))
    choice = choice.strip()
    if choice in actions:
        verb, name = actions[choice]
        if verb == "Connect":
            cmd_up(name, terminal=True)
        else:
            cmd_down(name, terminal=True)
    elif choice:
        # Typed something new: treat it as a gateway address
        cmd_up(choice, terminal=True)

# ---------- Bar setup ----------

def cmd_setup_waybar():
    config_path = os.path.expanduser("~/.config/waybar/config.jsonc")
    if not os.path.exists(config_path):
        config_path = os.path.expanduser("~/.config/waybar/config")
        if not os.path.exists(config_path):
            print("[-] Could not find Waybar configuration file.")
            return

    with open(config_path, "r") as f:
        content = f.read()

    if '"custom/tunnels"' in content:
        print("[*] Waybar config already contains the tunnels module. Skipping.")
        return

    # Create a backup
    backup_path = config_path + ".backup"
    shutil.copy(config_path, backup_path)
    print(f"[*] Created backup of Waybar config at {backup_path}")

    if '"custom/clavister-vpn"' in content:
        # Rename the module older versions added, keeping its place in the bar
        content = content.replace('"custom/clavister-vpn"', '"custom/tunnels"')
        content = content.replace('"clavister-vpn status --waybar"', '"tunnels status --waybar"')
        content = content.replace('"clavister-vpn menu"', '"tunnels menu"')
    else:
        # Inject into modules-right
        content = re.sub(
            r'("modules-right"\s*:\s*\[)',
            r'\1\n        "custom/tunnels",',
            content,
            count=1
        )

        # Append module definition before the final closing brace
        module_def = """    ,
    "custom/tunnels": {
        "exec": "tunnels status --waybar",
        "return-type": "json",
        "interval": 3,
        "format": "{}",
        "on-click": "tunnels menu"
    }
    """
        last_brace = content.rfind('}')
        if last_brace == -1:
            print("[-] Failed to parse config file structure.")
            return
        content = content[:last_brace] + module_def + content[last_brace:]

    with open(config_path, "w") as f:
        f.write(content)
    print("[+] Successfully added the Waybar module.")

    print("[*] Restarting Waybar to apply changes...")
    subprocess.run(["killall", "waybar"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.Popen(["waybar"], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def omarchy_layout():
    with open(OMARCHY_SHELL_CONFIG, "r") as f:
        cfg = json.load(f)
    return cfg, cfg.get("bar", {}).get("layout", {})

def find_in_layout(layout, plugin_id):
    for section, modules in layout.items():
        for i, m in enumerate(modules):
            if m.get("id") == plugin_id:
                return section, i
    return None

def cmd_setup_omarchy():
    plugins_dir = os.path.expanduser("~/.config/omarchy/plugins")
    plugin_dir = os.path.join(plugins_dir, OMARCHY_PLUGIN_ID)
    names = [n for n in os.listdir(OMARCHY_PLUGIN_SRC) if n != "__pycache__"]
    existed = os.path.isdir(plugin_dir)
    changed = existed and filecmp.cmpfiles(OMARCHY_PLUGIN_SRC, plugin_dir, names, shallow=False)[0] != names
    shutil.copytree(OMARCHY_PLUGIN_SRC, plugin_dir, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__"))
    print(f"[+] Installed Omarchy bar plugin to {plugin_dir}")

    cfg, layout = omarchy_layout()
    placed = find_in_layout(layout, OMARCHY_PLUGIN_ID)

    # The widget from before the rename: take its place on the bar, then remove it
    placement = find_in_layout(layout, OLD_OMARCHY_PLUGIN_ID) or ("right", 0)
    if os.path.isdir(os.path.join(plugins_dir, OLD_OMARCHY_PLUGIN_ID)):
        subprocess.run(["omarchy", "plugin", "remove", OLD_OMARCHY_PLUGIN_ID, "--yes"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("[*] Removed the old Clavister VPN widget.")
        cfg, layout = omarchy_layout()

    # Drop the command module the first versions of setup-bar added
    old = [s for s in layout.values() if any(m.get("id") == "clavister-vpn" for m in s)]
    if old:
        backup_path = OMARCHY_SHELL_CONFIG + ".backup"
        shutil.copy(OMARCHY_SHELL_CONFIG, backup_path)
        print(f"[*] Created backup of Omarchy shell config at {backup_path}")
        for section in old:
            section[:] = [m for m in section if m.get("id") != "clavister-vpn"]
        with open(OMARCHY_SHELL_CONFIG, "w") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print("[*] Removed the old VPN command module from the bar.")

    if changed:
        # The shell's hot reload reuses its cached compiled QML, so an update needs a restart
        print("[*] Restarting the Omarchy shell to load the updated widget...")
        subprocess.run(["omarchy", "restart", "shell"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    if placed:
        print("[*] Tunnels widget is already on the bar.")
        return

    subprocess.run(["omarchy-shell", "shell", "rescanPlugins"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    section, index = placement
    result = subprocess.run(["omarchy", "plugin", "enable", OMARCHY_PLUGIN_ID,
                             "--section", section, "--index", str(index)])
    if result.returncode == 0:
        print("[+] Added the Tunnels widget to the Omarchy bar.")
    else:
        print(f"[-] Could not enable the plugin. Try: omarchy plugin enable {OMARCHY_PLUGIN_ID}")

def cmd_setup_bar():
    if os.path.exists(OMARCHY_SHELL_CONFIG):
        cmd_setup_omarchy()
    else:
        cmd_setup_waybar()

def main():
    parser = argparse.ArgumentParser(prog="tunnels", description="OneConnect and WireGuard VPN tunnels for Linux, several at a time")
    subparsers = parser.add_subparsers(dest="command")

    for cmd, help_text in (("up", "Connect a tunnel: a WireGuard profile or a OneConnect gateway"),
                           ("connect", "Same as up")):
        p = subparsers.add_parser(cmd, help=help_text)
        p.add_argument("name", nargs="?", help="WireGuard profile or gateway hostname (default: last used)")
        p.add_argument("--terminal", action="store_true", help="Open a terminal when sudo or a login is needed (for bar/menu use)")

    for cmd, help_text in (("down", "Disconnect one tunnel, or all of them"),
                           ("disconnect", "Same as down")):
        p = subparsers.add_parser(cmd, help=help_text)
        p.add_argument("name", nargs="?", help="WireGuard profile or gateway hostname (default: all)")
        p.add_argument("--terminal", action="store_true", help="Open a terminal when sudo is needed (for bar/menu use)")

    import_parser = subparsers.add_parser("import", help="Import a WireGuard .conf into NetworkManager")
    import_parser.add_argument("file", nargs="?", help="WireGuard config file (default: pick in a file chooser)")
    import_parser.add_argument("--name", help="Name for the tunnel (default: the file name)")

    forget_parser = subparsers.add_parser("forget", help="Remove a remembered OneConnect gateway")
    forget_parser.add_argument("server", help="VPN Gateway hostname")

    status_parser = subparsers.add_parser("status", help="Show tunnels and their state")
    status_parser.add_argument("--waybar", action="store_true", help="Output Waybar JSON format")
    status_parser.add_argument("--json", action="store_true", help="Output state and all tunnels as JSON")

    subparsers.add_parser("menu", help="Launch GUI action menu (walker/rofi/wofi/fuzzel)")

    subparsers.add_parser("setup-bar", help="Add the tunnels widget to the Omarchy bar (or Waybar)")
    subparsers.add_parser("setup-waybar", help="Automatically inject Waybar configuration")

    args = parser.parse_args()

    if args.command in ("up", "connect"):
        cmd_up(args.name, args.terminal)
    elif args.command in ("down", "disconnect"):
        cmd_down(args.name, args.terminal)
    elif args.command == "import":
        cmd_import(args.file, args.name)
    elif args.command == "forget":
        cmd_forget(args.server)
    elif args.command == "status":
        cmd_status(args.waybar, args.json)
    elif args.command == "menu":
        cmd_menu()
    elif args.command == "setup-bar":
        cmd_setup_bar()
    elif args.command == "setup-waybar":
        cmd_setup_waybar()
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
