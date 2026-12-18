# Handoff: code review and hardening (December 2026)

Branch `claude/wonderful-goldberg-x8dbcs`. What changed is in [CHANGELOG.md](CHANGELOG.md); this note
covers how it was found, how it was checked and what is still open.

## How the review was done

Two independent reviewers read the code:

- **Auth, secrets and web layer:** vault, crypto, database, admin UI, agent API, TLS pinning, templates.
- **Device execution layer:** SSH sessions, govc, pvesh, vSphere, WinRM, the `cgw` CLI, the lab.

Each finding was traced in the code, and many were reproduced. The fixes are in four commits on this
branch: one for memory, one for the first round of security fixes, one for setup and file permissions,
and one for these documents.

## How the fixes were verified

- **Tests:** `uv run pytest -q` gives 167 passed and 1 skipped. The skipped test needs Cisco Genie
  (`uv sync --extra cisco`). The regressions are in `tests/test_review_fixes.py`.
- **Real Netmiko:** the new `expect` loop was run with the real Netmiko against a small paramiko SSH
  server that acts like a switch (`enable` asks `Password:`). Results:
  - `enable` stopped at `Password:`, with the echoed command stripped.
  - `.*y|sw01#` returned in 0.05 s on 200 KB of output. The old code took minutes.
  - Two simultaneous first calls shared one session.
  - Not covered: Ctrl-C recovery after an `expect` timeout, because the fake switch ignores Ctrl-C.
- **File permissions:** checked with `umask 022` on a pre-existing 755 directory holding a 644 database.
  While the database was open, the directory, database, `-wal` and `-shm` were all 0700/0600.
- **Not run against real hardware.** Before relying on these changes, run `lab/start.sh` and
  `lab/register.py` against the lab, or try a spare switch. In particular, check `expect` on a real Cisco
  or Aruba (`enable` with `expect: "Password:"`).

## Behaviour changes to know about

- Agents using unusual `expect` patterns may now get HTTP 422 (see AGENTS.md for the allowed subset).
- pvesh with "allow changes" can no longer manage Proxmox users, ACLs or realms, and the guest-agent
  file and exec calls are refused even read-only.
- Saved transcripts are capped at 256 KiB by default (was 1 MiB). Set `GATEWAY_TRANSCRIPT_BYTES=1048576`
  to restore the old cap.
- Admin form posts carrying `Sec-Fetch-Site: same-site` (a page on another port of the same host) are
  refused.

## Still open (from the review)

**Higher priority**

1. **Admin cookie theft from other local ports.** Cookies are not separated by port, so a program
   listening on another 127.0.0.1 port (one the agent starts, say) can receive `cg_admin` when the admin
   opens its page.
   - The new `Sec-Fetch-Site` check stops that page from *posting*, but not from reading the cookie and
     replaying it with a non-browser client.
   - Options: ask for the passphrase again before creating a token or changing a device's host, base
     URL or pins; drop stored secrets when a device's destination changes (today `merge_secrets` keeps
     them); or serve the admin UI on a unix socket or a separate origin.
2. **HTTPS redirects and proxies in requests-based clients.** proxmoxer and pyaoscx follow redirects,
   contradicting "cannot follow redirects". If `HTTPS_PROXY` is set, they also skip certificate pinning.
   - Fix: `session.trust_env = False`, `max_redirects = 0`, and override `proxy_manager_for` in
     `app/tls.py`.
3. **Unlock attempts stall the server.** Argon2 runs inside the event loop and under `vault._lock`, so
   repeated bad unlock attempts freeze every request and keep the admin locked out (`app/vault.py`,
   `app/server.py`).

**Lower priority**

- pvesh over SSH can drop output that arrives between `recv_ready()` and `exit_status_ready()`
  (`app/pvesh.py`).
- `tidy()` deletes real output lines of 64 characters or fewer that end in `$ # > %`, such as `100%`
  (`app/ssh.py`, `_PROMPT_ONLY`).
- A timed-out exec-mode command keeps running on the device (no pty), and the agent is not told.
- A vCenter that hangs while connecting holds the global lock that every other vSphere query waits on
  (`app/vsphere.py`).
- The govc refusal list misses `host.cert.import` and `metric.sample -plot`. Running govc sandboxed would
  be safer than a list.
- Encoded traversal variants (`..%2f`, `;`) pass the `/request` path filter. `location` and `etag`
  response headers are not scrubbed.
- Smaller items:
  - `cgw -p foo` without `=` crashes.
  - `pvesh help get` is refused.
  - The audit log rewrites `show key chain` as `show key ********`.
- Tokens are scoped by device id only, so a deleted and re-created device id is still allowed by old
  tokens.

## Other notes

- The lint baseline has about 70 ruff findings, almost all FastAPI's normal `Depends` pattern (B008)
  and `try/except/pass`. Pyright reports mostly possibly-`None` values and libraries it can't find, not
  bugs.
- On Python 3.14 all tests pass, but the gateway used about 10 MB more memory at idle than on 3.13 and
  was not faster. Staying on 3.13 is fine.
