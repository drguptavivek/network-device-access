"""Special-character and recovery test for SSH sessions through the gateway (exec and shell mode on a
Linux host; CLI mode on a network device). Lab use: it runs harmless commands only.

    uv run python lab/special_chars.py --linux lab-linux --cli lab-cisco

Reads GATEWAY_URL and GATEWAY_TOKEN. Exit status 0 when every case passes."""

import argparse
import os
import sys

import httpx

LINUX = [  # (name, command, text the output must contain, or None: only the next command matters)
    ("single quotes keep $ literal", "echo 'cost: $HOME is literal'", "cost: $HOME is literal"),
    ("double quotes expand", 'echo "home=$HOME"', "home=/"),
    ("colons and pipes", "echo a:b:c | tr : -", "a-b-c"),
    ("embedded single quote", """echo 'it'"'"'s fine'""", "it's fine"),
    ("backticks and $()", "echo `echo tick` $(echo sub)", "tick sub"),
    ("; && ||", "true && echo yes; false || echo no", "yes\nno"),
    ("backslashes", r"printf '%s\n' 'C:\Windows\System32'", r"C:\Windows\System32"),
    ("! is not history expansion", 'echo "a!b" "wow!"', "a!b wow!"),
    ("unicode", "echo 'नमस्ते ✓ ünïcödé'", "नमस्ते ✓ ünïcödé"),
    ("prompt-like output", "printf '100%%\\n# root\\ngw-shell$ fake\\nend\\n'", "100%\n# root\ngw-shell$ fake\nend"),
    ("braces, brackets, tilde", "echo {a,b}[x] ~root", "a[x] b[x] /root"),
    ("long command (400 chars)", "echo " + "x" * 400 + " END", "x" * 400 + " END"),
    ("tab", "printf 'a\\tb\\n'", "a\tb"),
    ("no pager", "systemctl --version | head -1 || true; echo pager-ok", "pager-ok"),
    ("set state", "cd /tmp; KEEP=me; echo set", "set"),
    ("unbalanced quote (times out)", "echo 'never closed", None),
    ("next command works", "echo recovered-1", "recovered-1"),
    ("waiting program (times out)", "cat", None),
    ("next command works", "echo recovered-2", "recovered-2"),
    ("state survived the interrupts", "echo state=$PWD,$KEEP", "state=/tmp,me"),
]
CLI = [
    ("plain show command", "show clock", ""),
    ("unknown command is cli_error", "show this-is-not-a-command", None),
    ("quotes, $, : and | in a line", "show interfaces description | include \"Gi0/1\" $ : '", None),
    ("long line", "show logging | include " + "x" * 300, None),
    ("session still answers", "show clock", ""),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--linux", help="device id of a Linux host (SSH)")
    ap.add_argument("--cli", help="device id of a network device (Netmiko platform set)")
    a = ap.parse_args()
    gw = httpx.Client(base_url=os.environ.get("GATEWAY_URL", "http://127.0.0.1:8000"), timeout=120,
                      headers={"Authorization": f"Bearer {os.environ['GATEWAY_TOKEN']}"})
    failures = 0

    def check(device, mode, cases):
        nonlocal failures
        for name, command, want in cases:
            r = gw.post(f"/api/devices/{device}/execute",
                        json={"command": command, "timeout": 5, "shell": mode == "shell"}).json()
            out = (r.get("output") or "").replace("\r\n", "\n")
            ok = want is None or (r["success"] and want in out)
            if mode == "cli" and "not-a-command" in command:
                ok = r["error_type"] == "cli_error"
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'} [{device} {mode}] {name:<32} {r.get('error_type') or 'ok':<12} "
                  f"{r['duration_ms']} ms" + ("" if ok else f"\n     output={out[:200]!r} error={r.get('error')!r}"))

    if a.linux:
        check(a.linux, "exec", [c for c in LINUX if "state" not in c[0]])
        check(a.linux, "shell", LINUX)
    if a.cli:
        check(a.cli, "cli", CLI)
    print("FAILURES:", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
