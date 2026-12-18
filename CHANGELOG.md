# Changelog

## Unreleased (branch `claude/wonderful-goldberg-x8dbcs`)

### Security

- **Secrets in error output.** In SSH exec mode, stderr is now masked like stdout, so `cmd 1>&2` no longer
  reveals a stored password. Longer secrets are masked first: with `abcd` and `abcd1234` stored, the output
  no longer shows `********1234`.
- **`expect` could freeze the gateway.** An agent-supplied pattern such as `(a+)+$` could hold Python's
  GIL for minutes, stopping every request.
  - The gateway now runs its own wait loop and matches only the last 512 characters of output.
  - Patterns with repeated groups, back-references, look-arounds, atomic groups, repeat counts above 100
    or more than two unbounded repeats are refused with HTTP 422.
- **Attached terminals outlived their permission.** An attached `cgw term` now disconnects within about
  2 s when:
  - its token expires or is revoked;
  - its device is changed, disabled, deleted or removed from the token. This includes turning off "allow
    changes" for govc/pvesh.
  - Editing or deleting a device also closes its open sessions first, so their transcripts are saved with
    credentials still masked.
- **pvesh.**
  - Nothing under `/access` can be changed (users, API tokens, ACLs, realms, two-factor), even with
    "allow changes".
  - Always refused: the guest agent's file and exec calls, the QEMU `monitor` and `sendkey`, backup
    `file-restore`, and `/cluster/acme/plugins` (DNS provider credentials).
- **Token scope failed open.** Creating a token for a device that no longer exists is refused with
  HTTP 400. It used to quietly become an all-devices token. An empty device list in the vault now means
  "no devices", not "all".
- **First-run setup from another web page.** `/setup` has no CSRF token, and a POST with `Origin: null`
  (a sandboxed iframe or `data:` page) was accepted.
  - POSTs with `Origin: null`, a foreign `Origin`, or `Sec-Fetch-Site: cross-site` or `same-site` are now
    refused with 403. `same-site` includes pages on other ports of 127.0.0.1.
  - `Referrer-Policy` is now `same-origin`. Under `no-referrer`, browsers sent `Origin: null` even on the
    gateway's own form posts. Other sites still receive no `Referer`.
- **Data files readable by other users.** If the data directory already existed (for example created
  with mode 755), `gateway.db-wal` and `gateway.db-shm` were left world-readable. They hold transcripts,
  audit entries and the encrypted vault. The directory is now set to 0700, and the database is created
  at 0600 before SQLite opens it. Files left over from earlier versions are tightened at startup.

### Fixed

- Two simultaneous first `/execute` calls to the same device could close each other's session. The
  same could happen when a `reset`, an edited device or an error closed a session that another request
  was using. Only one caller now opens a session, and a session is closed only after its current user
  has finished with it.
- A failed `enable` or shell setup after login left the SSH login open, using up the device's VTY
  lines. It now disconnects. The admin "Test" button also disconnects when prompt detection fails.
- Take over: if the browser tab closed while waiting for the agent's command to finish, the session lock
  was never released and the agent's next command hung forever. It is now released.

### Changed

- Memory:
  - netmiko and pypsrp are imported on first use. Idle memory went from about 90 MB to about 76 MB.
  - New settings `GATEWAY_MAX_SESSIONS` (default 20) and `GATEWAY_TRANSCRIPT_BYTES` (default 256 KiB,
    was a fixed 1 MiB). The transcript saved when a session closes is capped at the same size.
  - systemd unit: `MALLOC_ARENA_MAX=2`, `MemoryHigh=200M`, `MemoryMax=256M`. If the gateway exceeds the
    hard limit, it is restarted locked.
- AGENTS.md documents the `expect` limits and the new pvesh refusals. It also states that SSH and WinRM
  commands are not filtered, so the device account's permissions are the real limit.
