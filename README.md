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
                              ◀───────────   output / status / body (credentials scrubbed) + audit log
```

## Supported devices and how they are reached

| Device type            | SSH (`/execute`)          | WinRM (`/execute`) | HTTPS API (`/request`)                  | vSphere SDK |
|------------------------|---------------------------|--------------------|-----------------------------------------|-------------|
| HPE Aruba AOS-CX       | Netmiko `aruba_aoscx`     |                    | HPE **pyaoscx** session                 |             |
| Cisco IOS / IOS-XE     | Netmiko `cisco_ios` (+ optional Cisco **Genie** parsing) |  |                       |             |
| Other switch/router/FW | Netmiko (any platform)    |                    | token or Basic auth                     |             |
| AMD Pensando PSM       |                           |                    | `/v1/login` cookie session              |             |
| VMware vCenter         | Paramiko (appliance)      |                    | REST `/api/session`                     | **pyVmomi** |
| VMware ESXi            | Paramiko                  |                    |                                         | **pyVmomi** |
| Proxmox VE             | Paramiko                  |                    | **proxmoxer** (API token or ticket)     |             |
| Microsoft Hyper-V      | OpenSSH, if enabled       | **pypsrp**         |                                         |             |
| Windows Server         | OpenSSH, if enabled       | **pypsrp**         |                                         |             |
| Linux                  | Paramiko                  |                    |                                         |             |
| HPE iLO                | Paramiko                  |                    | HPE **python-ilorest-library** (Redfish)|             |
| Dell iDRAC / other BMC | Paramiko                  |                    | Redfish (same library)                  |             |
| Dell EMC Unity         | Paramiko (uemcli)         |                    | Basic + `X-EMC-REST-CLIENT`             |             |
| NetBox                 |                           |                    | API token                               |             |
| Generic SSH / HTTPS    | Paramiko                  |                    | Bearer token or Basic auth              |             |

One device record can enable several access methods (e.g. vCenter with HTTPS API + vSphere SDK + SSH);
they share one set of credentials. Register a second record if a method needs different credentials.

## Install (Ubuntu 24.04)

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone REPOSITORY_URL credential-gateway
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
5. **Live sessions** shows every SSH session agents hold open. **Join** one to watch it live or type into
   it, for example when an agent stops at a password or MFA prompt. Use *Answer with a secret*: the
   agent never sees what you type, and it is masked in transcripts and the audit log.
6. **Lock** when you are done. This wipes the key from memory, logs out of device sessions and invalidates
   every token. A restart has the same effect.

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
* **Credentials**: username plus password, SSH private key (with optional passphrase), API token or enable
  password, as each device needs. Proxmox API tokens use the form `user@realm!tokenid=secret`. Blank fields
  keep the stored value; use *clear* to remove one.
* **Test** connects with every enabled method and reports the result.

Use **read-only accounts** on the devices. That is the main safeguard. The gateway adds a second layer:

* HTTPS requests are limited to `GET`/`HEAD`.
* The vSphere endpoint can only read properties.
* Commands must be a single line.
* Netmiko never enters configuration mode.

## Security model

| Concern | What the gateway does |
|---|---|
| Credentials at rest | XChaCha20-Poly1305 per device, bound to the device ID; key derived with Argon2id from the passphrase (never stored) |
| Restart / theft of the DB file | Always starts locked; a stolen DB needs the passphrase. Numeric PINs are refused because they can be brute-forced offline. |
| Agent access | Random bearer tokens, stored only as SHA-256 hashes in memory, with expiry, revocation and optional device restriction. Tokens cannot reach admin pages. |
| Credential leakage | No API returns secrets. Stored secret values and session tokens are masked as `********` in any output. Audit entries redact `password …`-style text. |
| Unlock brute force | Exponential back-off after 5 failed attempts |
| Admin UI | Session cookie (HttpOnly, SameSite=Strict) plus CSRF token, strict CSP, Host-header allow-list, cross-origin POSTs refused |
| Human in the loop | The administrator can join an agent's live session and answer prompts with hidden input |
| Session transcripts | Every SSH session is recorded as the terminal showed it (credentials masked), visible to its agent via `/session` and saved on close; the audit log links each one |
| Destination control | Agents name a registered device, never a host. HTTPS paths cannot leave the registered base URL; redirects are not followed. |
| SSH host keys | Pinned on first use; a changed key is refused with `host_key_mismatch` |
| TLS to devices | Not verified by default (self-signed management certs). Set `GATEWAY_VERIFY_TLS=true` to require valid certificates. |

The gateway serves plain HTTP on `127.0.0.1` only. Do not bind it to another interface.

Run the gateway as its own system user, as the systemd unit does. Otherwise an agent running as the same user
could read the process memory or tamper with the database.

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
