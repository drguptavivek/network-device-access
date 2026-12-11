# Credential Gateway

A small, self-hosted credential vault and authenticated access gateway for local AI agents
(Claude Code, Codex, scripts) working on infrastructure.

The administrator stores device credentials once, encrypted. After each start, the administrator unlocks the
store with a passphrase and issues a short-lived token to an agent session. The agent can then list
registered devices, run read-only commands, query device APIs and get back the raw responses.
**The agent never sees a password, key or API token.**

The gateway does not discover, model, correlate or report on anything. That is the agent's job.

```
 agent (Claude Code / Codex)                 Credential Gateway (127.0.0.1:8000)          devices
 ───────────────────────────  Bearer token   ─────────────────────────────────────  creds  ─────────────
 GET  /api/devices            ───────────▶   token check → device registry
 POST /api/devices/X/execute  ───────────▶   decrypt creds → SSH (Netmiko/Paramiko) ─────▶ switches, Linux, ESXi
                                                           → WinRM (pypsrp)        ─────▶ Windows, Hyper-V
 POST /api/devices/X/request  ───────────▶                → HTTPS client          ─────▶ vCenter, iLO, Proxmox,
                                                                                          Aruba CX, NetBox, PSM…
 POST /api/devices/X/vsphere/query ──────▶                → pyVmomi (read-only)   ─────▶ vCenter, ESXi
 WS   /api/devices/X/terminal ◀──────────▶                → live SSH terminal     ─────▶ (cgw term)
                              ◀───────────   output / status / body (credentials scrubbed) + audit log

 administrator's browser: admin console, Live sessions, terminal (watch → Take over → Hand back)
```

## Supported devices and how they are reached

| Device type            | SSH (`/execute`)          | WinRM (`/execute`) | HTTPS API (`/request`)                  | vSphere SDK |
|------------------------|---------------------------|--------------------|-----------------------------------------|-------------|
| HPE Aruba AOS-CX       | Netmiko `aruba_aoscx`     |                    | HPE **pyaoscx** session                 |             |
| Cisco IOS / IOS-XE     | Netmiko `cisco_ios` (+ optional Cisco **Genie** parsing) |  |                       |             |
| Other switch/router/FW | Netmiko (any platform)    |                    | token or Basic auth                     |             |
| AMD Pensando PSM       |                           |                    | `/v1/login` cookie session              |             |
| VMware vCenter         | Paramiko (appliance)      |                    | REST `/api/session`                     | **pyVmomi**, **govc** |
| VMware ESXi            | Paramiko                  |                    |                                         | **pyVmomi**, **govc** |
| Proxmox VE             | Paramiko; **pvesh** console |                  | **proxmoxer** (API token or ticket)     |             |
| Microsoft Hyper-V      | OpenSSH, if enabled       | **pypsrp**         |                                         |             |
| Windows Server         | OpenSSH, if enabled       | **pypsrp**         |                                         |             |
| Linux                  | Paramiko                  |                    |                                         |             |
| HPE iLO                | Paramiko                  |                    | HPE **python-ilorest-library** (Redfish)|             |
| Dell iDRAC / other BMC | Paramiko                  |                    | Redfish (same library)                  |             |
| Dell EMC Unity         | Paramiko (uemcli)         |                    | Basic + `X-EMC-REST-CLIENT`             |             |
| NetBox                 |                           |                    | API token                               |             |
| Generic SSH / HTTPS    | Paramiko                  |                    | Bearer token or Basic auth              |             |

VMware devices can also enable **govc**, VMware's vSphere CLI, run by the gateway (see [govc](#govc)), and
Proxmox devices **pvesh**, Proxmox's API shell: over the API with an API token (nothing to install on the
nodes), or on the node over SSH (see [pvesh](#pvesh-proxmox)).

One device record can enable several access methods (e.g. vCenter with HTTPS API + vSphere SDK + SSH);
they share one set of credentials. Register a second record if a method needs different credentials.

## Install (Ubuntu 24.04)

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/drguptavivek/network-device-access.git credential-gateway
cd credential-gateway
uv sync
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Optional: `uv sync --extra cisco` installs Cisco's pyATS/Genie parsers (about 400 MB), so agents can ask
for Cisco `show` output as structured JSON (`"parse": true`).

Open <http://127.0.0.1:8000>. On first start you create the master passphrase. After that, every start
shows the unlock screen.

The database goes to `~/.local/share/credential-gateway/gateway.db` unless `GATEWAY_DATA_DIR` is set.
See [.env.example](.env.example) for all settings. To run it as a service, see
[deploy/credential-gateway.service](deploy/credential-gateway.service).

### The `cgw` command-line client

[cli/cgw](cli/cgw) is a single-file client for agents (and for you at a shell). It needs only `uv`, which
fetches its two dependencies (`httpx`, `websockets`) on first run. Put it on the agent's `PATH`:

```bash
sudo ln -s "$PWD/cli/cgw" /usr/local/bin/cgw
cgw devices
cgw exec core-sw-01 'show vlan'
cgw term srv-01                      # interactive terminal; Ctrl-] detaches
cgw term srv-01 --send 'df -h'       # scripted: type a line, print the output
cgw link srv-01                      # a link for the user to watch / take over in the browser
```

It reads `GATEWAY_URL` and `GATEWAY_TOKEN` like the REST API. `cgw --help` lists every command.

To reach the admin UI from your workstation, use an SSH tunnel and keep the gateway on localhost:
`ssh -L 8000:127.0.0.1:8000 you@gateway-server`, then browse to <http://127.0.0.1:8000>.

## Daily use

1. Start the service. It is **locked**: agents get `503 Gateway is locked`.
2. Unlock at <http://127.0.0.1:8000> with the passphrase.
3. **Agent tokens → Generate**: give it a name, a lifetime and optionally a subset of devices.
   The token is shown once:
   ```bash
   export GATEWAY_URL=http://127.0.0.1:8000
   export GATEWAY_TOKEN=cgw_...
   ```
4. Give those two variables to the agent session together with [AGENTS.md](AGENTS.md).
5. **Live sessions** shows every SSH session agents hold open. **Join** one to watch it live or answer a
   prompt, for example when an agent stops at a password or MFA prompt. Use *Answer with a secret*: the
   agent never sees what you type, and it is masked in transcripts and the audit log. **Open in terminal**
   gives you the same session in a real terminal (see [Terminals](#terminals)). Agents can also send you a
   link straight to it.
6. **Lock** when you are done. This wipes the key from memory, logs out of device sessions and invalidates
   every token. A restart has the same effect.

## Terminals

Every interactive SSH session (a network CLI, or a shell on a server) can be used as a real terminal,
with full-screen programs, Ctrl-C and resizing. Both sides use the same session:

* **You, in the browser**: from **Live sessions → Open in terminal**, from a link an agent gives you, or
  **Terminal** on the device list (your own session to the device). The terminal opens **read-only**:
  you watch the session live, including the agent's commands as it runs them. **Take over** gives you
  the keyboard. While you have control the agent's commands are refused with `human_in_control`, and if
  the agent's own terminal is attached it is detached. **Hand back** returns the session to the agent.
* **The agent, with `cgw term`**: interactive in a TTY, or scripted with `--send`. Output reaching the
  agent has stored credentials masked, even when a value is split across two network reads. Each line
  the agent types is written to the audit log.
* **Links**: `cgw link DEVICE` (or `POST /api/devices/{id}/handoff`) opens the agent's session if needed
  and returns `http://127.0.0.1:8000/admin/sessions/<id>/terminal`. The agent shows it to you. If you
  aren't signed in, the link goes through the unlock page and then on to the terminal.

Everything the device shows is recorded in the session transcript. Your keystrokes in the browser are not
recorded (so a password you type stays out of it unless the device echoes it).

The terminal page loads [xterm.js](https://xtermjs.org/) from the gateway itself (vendored under
`app/static/xterm/`, MIT licence). Because xterm.js creates styles at runtime, that one page's CSP allows
inline styles; scripts stay `'self'` only.

## govc

With the **govc (VMware CLI)** access method ticked on a vCenter or ESXi device, agents can run
[govc](https://github.com/vmware/govmomi/tree/main/govc) commands (`cgw govc vc01 vm.info -json web01`, or
`/execute` with `"protocol": "govc"`). Each agent gets a **govc console**: a terminal session with the
prompt `govc vc01> `, which works like an SSH session (Live sessions, the browser terminal with Take over,
`cgw term vc01 --govc`, hand-off links, transcripts).

The gateway runs govc itself. The URL and credentials are only in govc's own environment, and what the
agent types becomes an argument list, never a shell command. govc logs in once per console and keeps
its session in a private directory that is deleted when the console closes.

* **Read-only by default.** Only commands that read run: `about`, `ls`, `find`, `tree`, `events`, `tasks`,
  `logs` and any `*.info`, `*.ls`, `*.collect`, `*.sample`, `*.tail`, `*.ip`.
* **govc / pvesh: allow changes** (a checkbox in the device's settings) lets agents run everything else too: power,
  snapshots, clone, `host.esxcli`, tags, … The vCenter account's role is then the real limit, so give it
  only the privileges you want the agent to have.
* **Never available**, even with changes allowed: commands that reveal credentials or tokens (`env`,
  `session.*`, `vm.console`), commands and flags that read or write files on the gateway (`datastore.upload`
  /`download`, `import.*`, `export.ovf`, `library.import`/`export`, `guest.upload`/`download`,
  `logs.download`, …), and flags that change the connection or log traffic (`-u`, `-k`, `-cert`, `-key`,
  `-debug`, `-trace`, `-persist-session`, …).

Every command, allowed or refused, is in the audit log with the agent's name (or `admin` when you typed it).

Install govc on the gateway host: download it from the
[govmomi releases](https://github.com/vmware/govmomi/releases), or build it with Go
(`git clone --depth 1 https://github.com/vmware/govmomi && cd govmomi/govc && go build`). The gateway uses
`govc` on its `PATH`, or `GATEWAY_GOVC_PATH`.

## pvesh (Proxmox)

With **pvesh** ticked on a Proxmox device, agents get a **pvesh console**
(`pvesh pve1> `) that works like the govc console: Live sessions, the browser terminal, `cgw term pve1 --pvesh`,
hand-off links and transcripts. One-off commands: `cgw pvesh pve1 get /cluster/resources --output-format json`,
or `/execute` with `"protocol": "pvesh"`.

The console runs one of two ways:

* **With an API token (recommended).** If the device has an **API token**, the gateway makes the API calls
  itself, over HTTPS to the device's base URL (default `https://HOST:8006`): `get`/`ls` → GET, `set` → PUT,
  `create` → POST, `delete` → DELETE, with `--name value` options as parameters. Nothing is installed or
  configured on the nodes, and no SSH login is needed. Output is JSON; `usage` (which reads pvesh's own
  schema) is not available.
* **Over SSH (no token).** pvesh only runs on a Proxmox node, normally as root, so the gateway logs in with
  the device's SSH settings (port, credentials, pinned host key) and runs `/usr/bin/pvesh ARGS` there. Every
  argument is shell-quoted, so what the agent types can never become a shell command. Each command gets its
  own terminal on the node, so Ctrl-C and timeouts really stop it.

* **Read-only by default**: `get`, `ls`, `usage`, `help`. With **allow changes**, also `set`, `create` and
  `delete` (start/stop VMs, snapshots, config, …).
* **Never available**: `/access/ticket`, `/access/password`, creating API tokens, two-factor settings, the
  console proxies (`termproxy`, `vncproxy`, `spiceproxy`, `vncwebsocket`, `mtunnel`) and `/nodes/{node}/execute`.

**An API token** (Datacenter → Permissions → API Tokens, in the Proxmox web UI). Use a dedicated user
(e.g. `gateway@pve`) with the token's **Privilege Separation** ticked, and give the *token* the role it
needs on `/`: **PVEAuditor** for read-only agents, or more (e.g. **PVEVMUser**, **PVEVMAdmin**) where they
may change things. Store the whole token in the device's **API token** field as
`USER@REALM!TOKENID=SECRET`, e.g. `gateway@pve!agents=0f3c9b2a-…`. Proxmox then enforces the role on every
call, as well as the gateway's own read-only/allow-changes policy. A timed-out `set`/`create`/`delete` may
still be carried out by Proxmox: the request has already been sent.

**Account on the node (SSH).** As `root`, the gateway runs pvesh directly. For any other user it runs
`sudo -n /usr/bin/pvesh …`, which lets the node enforce its own limit as well. For a read-only agent
account (install `sudo` first; Proxmox doesn't ship it):

```
# /etc/sudoers.d/gateway-pvesh  (edit with: visudo -f /etc/sudoers.d/gateway-pvesh)
gateway ALL=(root) NOPASSWD: /usr/bin/pvesh get *, /usr/bin/pvesh ls *, /usr/bin/pvesh usage *, /usr/bin/pvesh help *
```

Then even a device with *allow changes* ticked can't change anything on that node: sudo refuses
`set`/`create`/`delete`. Add those verbs to the rule only where you want agents to make changes. The
account also has an SSH login, so for agents that only need pvesh, leave the device's **SSH** method
unticked.

## Registering devices

* **Device ID**: a short stable name that agents use, such as `core-sw-01` or `vc01`.
* **Access**: tick the methods to enable. If none is ticked, the type's default is used.
* **SSH**: network devices need a Netmiko platform, which is pre-filled for Aruba CX and Cisco IOS. The host
  key is **pinned automatically on the first successful connection** and checked on every later one. If a
  device is rebuilt, clear the *Pinned host key* field so the new key is accepted.
* **Enable mode** (Cisco and similar) is off by default. Turn it on per device only if the read-only account
  needs it, for example for `show running-config`.
* **WinRM**: port 5985 means HTTP with NTLM message encryption; 5986 means HTTPS. Use `DOMAIN\user` for
  domain accounts. WinRM must be enabled on the host (`Enable-PSRemoting`).
* **Base URL**: defaults to `https://<host>`. Typical overrides:
  * Proxmox: `https://pve01:8006`
  * Aruba CX REST version: `https://sw01/rest/v10.09` (default is v10.09, the newest pyaoscx supports)
* **Pinned TLS certificates**: filled in automatically on first connection; see
  [TLS certificates](#tls-certificates).
* **Credentials**: username plus password, SSH private key (with optional passphrase), API token or enable
  password, as each device needs. Proxmox API tokens use the form `user@realm!tokenid=secret`. Blank fields
  keep the stored value; use *clear* to remove one.
* **Test** connects with every enabled method and reports the result, plus the fingerprint of each pinned
  TLS certificate.

Use **read-only accounts** on the devices. That is the main safeguard. The gateway adds a second layer:

* HTTPS requests are limited to `GET`/`HEAD`.
* The vSphere endpoint can only read properties.
* Commands must be a single line.
* Netmiko never enters configuration mode.

## TLS certificates

Management interfaces (Proxmox, iLO, iDRAC, vCenter, ESXi, AOS-CX, …) mostly have self-signed certificates,
which no CA can vouch for. The gateway therefore **pins** them, as SSH does with host keys:

* The first connection to a device's HTTPS endpoint (`host:port`) records the SHA-256 fingerprint of its
  certificate (audit entry `tls.certificate.pinned`).
* Every later connection must present the same certificate. If it doesn't, the connection is closed
  during the TLS handshake, before any password, token or request is sent, and the agent gets
  `error_type: "certificate_mismatch"`.

This covers every HTTPS path the gateway uses: `/request` (httpx, HPE's Redfish library, proxmoxer
including its password login, pyaoscx), vSphere queries (pyVmomi), WinRM on port 5986, the pvesh API
console and govc (which checks the pin itself via `GOVC_TLS_KNOWN_HOSTS`). Nothing has to be installed or
changed on the devices.

**Check a new pin.** Pinning trusts whatever answers first, so after registering a device, press **Test**:
the result lists each pinned certificate's fingerprint. Compare it with the one the device shows (e.g.
Proxmox: *System → Certificates*; iLO: *Security → SSL Certificate*; or
`openssl s_client -connect HOST:PORT </dev/null | openssl x509 -noout -fingerprint -sha256`). You can also
paste the fingerprint into the device's **Pinned TLS certificates** field before the first connection.

**A certificate was replaced** (renewed, device rebuilt): open the device's settings, delete its line from
**Pinned TLS certificates** (or clear the field) and save; the next connection pins the new certificate.

`GATEWAY_VERIFY_TLS=true` switches pinning off and requires certificates that the system's CAs trust and
that match the device's name, for sites where every management interface has a CA-issued certificate.

## Security model

| Concern | What the gateway does |
|---|---|
| Credentials at rest | XChaCha20-Poly1305 per device, bound to the device ID; key derived with Argon2id from the passphrase (never stored) |
| Restart / theft of the DB file | Always starts locked; a stolen DB needs the passphrase. Numeric PINs are refused because they can be brute-forced offline. |
| Agent access | Random bearer tokens, stored only as SHA-256 hashes in memory, with expiry, revocation and optional device restriction. Tokens cannot reach admin pages. |
| Credential leakage | No API returns secrets. Stored secret values and session tokens are masked as `********` in any output. Audit entries redact `password …`-style text. |
| Unlock brute force | Exponential back-off after 5 failed attempts |
| Admin UI | Session cookie (HttpOnly, SameSite=Strict) plus CSRF token, strict CSP, Host-header allow-list, cross-origin POSTs refused |
| Human in the loop | The administrator can watch an agent's live session, answer prompts with hidden input, or take over the terminal; the agent waits until it is handed back |
| Terminal WebSockets | The browser socket needs the admin session cookie and a same-origin `Origin` header (browsers apply neither SameSite nor CSRF checks to WebSockets). The agent socket needs the bearer token and refuses any request that carries an `Origin` header, so web pages can't use it. |
| Hand-off links | A link carries only a session handle; opening it still needs the admin passphrase. After unlock the gateway redirects only to its own `/admin/` paths. |
| Session transcripts | Every SSH session is recorded as the terminal showed it (credentials masked), visible to its agent via `/session` and saved on close; the audit log links each one |
| govc | Credentials only in govc's environment; arguments without a shell; read-only unless the device allows changes; commands and flags that reveal credentials or touch the gateway's files are always refused |
| Destination control | Agents name a registered device, never a host. HTTPS paths cannot leave the registered base URL; redirects are not followed. |
| SSH host keys | Pinned on first use; a changed key is refused with `host_key_mismatch` |
| TLS to devices | Certificates pinned on first use (see [TLS certificates](#tls-certificates)); a changed certificate is refused with `certificate_mismatch` before anything is sent. With `GATEWAY_VERIFY_TLS=true`, certificates are verified against the system CAs instead. |

The gateway serves plain HTTP on `127.0.0.1` only. Do not bind it to another interface.

Run the gateway as its own system user, as the systemd unit does. Otherwise an agent running as the same user
could read the process memory or tamper with the database.

## Tested against

Besides the unit tests (with mocked devices), the gateway has been run end to end against:

* a real OpenSSH server (Linux): exec and persistent shell sessions, the browser terminal and `cgw term`;
* VMware **vcsim** as vCenter and as ESXi (vSphere API), including TLS pinning: vSphere queries, govc and
  HTTPS requests pin vcsim's certificate and are all refused once vcsim presents another one;
* **FakeNOS** Cisco IOS and Arista EOS (SSH CLI, `enable`, Genie parsing);
* OpenStack **sushy-tools** as a Redfish BMC;
* pvesh over real SSH with `sudo -n` and a read-only sudoers rule, using a stand-in `pvesh` that reports what it
  was asked, and pvesh over the API with a token, against a stand-in HTTPS API on port 8006 with a
  self-signed certificate (no Proxmox emulator exists; the API paths and policy follow the Proxmox API
  reference).

[lab/](lab/README.md) has scripts that start these emulators and register them, so you can try the
gateway (or a home lab setup) without real hardware, and a test of awkward commands: quotes, `$`, `:`,
`!`, backslashes, unicode, prompt-like output, 400-character lines, unclosed quotes and programs waiting
for input. Proxmox, Hyper-V/Windows, Aruba AOS-CX, Dell Unity and NetBox have no emulator there; they are
covered by unit tests against the vendor libraries' interfaces only (pvesh: as above). The certificate
pinning tests (`tests/test_tls.py`) run real local HTTPS servers whose certificate can be swapped, and
check, among others, that proxmoxer's and pyaoscx's own logins never send the password to the impostor.

## Development

```bash
uv sync --extra cisco && uv run pytest   # 64 tests; devices and vendor libraries are mocked
```

Code map: `app/server.py` (routes), `app/vault.py` (unlock, tokens), `app/crypto.py`, `app/db.py`,
`app/devices.py` (device types, validation), `app/ssh.py`, `app/windows.py`, `app/http_api.py`,
`app/vsphere.py`, `app/parsing.py` (Cisco Genie).

### Library choices

Vendor libraries are used where they exist and help: Broadcom **pyVmomi**, HPE **python-ilorest-library**,
HPE Aruba **pyaoscx**, **proxmoxer**, **pypsrp**, **Netmiko**, Cisco **Genie**. Plain HTTPS (httpx) is used where
an official library adds nothing for raw read queries or doesn't run on current Python:

* vCenter REST, NetBox (pynetbox is object-oriented)
* Pensando PSM (`pensando-dss`, last released 2023)
* Dell Unity (`storops` fails on Python 3.12+)

Note: `pyaoscx` (last released April 2024) supports AOS-CX REST schemas up to v10.09, which current firmware
still accepts.

### Possible later additions (not built)

* Read-only POST queries for APIs that need them (e.g. PSM search/metrics), via a per-device allow-list
* vCenter event queries (EventManager)
* IPMI for BMCs without Redfish
* Kerberos/CredSSP for WinRM
