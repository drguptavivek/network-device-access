"""Command consoles: pseudo-terminals in which each line runs one command of a single tool (govc,
pvesh), checked against that tool's policy, with credentials held by the gateway.

A console writes everything a terminal would show (echo, output, prompts) straight into the session
transcript, which every terminal view follows, and provides the small channel interface (`remote_conn`)
the terminal relay and the admin console's input use. So consoles live in the same session pool as SSH
sessions and get Live sessions, the browser terminal (watch / Take over), `cgw term`, hand-off links,
transcripts and idle/lock clean-up for free.
"""

from __future__ import annotations

import shlex
import threading
import time
from dataclasses import dataclass
from typing import Callable, Protocol


class Refused(ValueError):
    pass


@dataclass
class RunResult:
    exit_code: int | None  # None: interrupted or timed out
    output: str
    truncated: bool = False
    timed_out: bool = False
    interrupted: bool = False
    error: str | None = None  # set (for the audit log) when the tool could not be run at all


class Runner(Protocol):
    def run(self, args: list[str], timeout: float, on_output: Callable[[bytes], None] | None = None) -> RunResult: ...
    def cancel(self) -> None: ...
    def close(self) -> None: ...


def parse(line: str, tool: str) -> list[str]:
    """A command line as typed (`govc vm.info "my vm"`, or without the tool name) -> argument list."""
    try:
        args = shlex.split(line)
    except ValueError as exc:
        raise Refused(f"cannot parse the line: {exc}") from exc
    if args and args[0] == tool:
        args = args[1:]
    return args


def parse_safe(line: str, tool: str) -> list[str]:
    try:
        return parse(line, tool)
    except Refused:
        return [line[:200]]


class Console:
    RETURN = "\r"

    def __init__(self, device: dict, tool: str, runner: Runner, transcript, *, check: Callable[[list[str], bool], object],
                 help_text: str, target: str, allow_changes: bool, max_timeout: int,
                 audit: Callable[[list[str], RunResult | None, str | None], None]):
        self.device_id, self.tool, self.runner, self.transcript = device["id"], tool, runner, transcript
        self.check, self.help_text = check, help_text
        self.allow_changes, self.max_timeout, self.audit = allow_changes, max_timeout, audit
        self.base_prompt = f"{tool} {self.device_id}>"
        self.remote_conn = self  # the "channel" the terminal relay talks to
        self.closed = False
        self._line, self._esc, self._last = "", "", ""
        self._busy = threading.Lock()
        changes = "Changes are allowed on this device." if allow_changes else "This device is read-only."
        self._write(f"{tool} console for {self.device_id} ({target}). {changes} Type `help`.\r\n")
        self._prompt()

    # --- output -----------------------------------------------------------------------------
    def _write(self, text: str | bytes) -> None:
        data = text.encode() if isinstance(text, str) else text
        self.transcript.write(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))

    def _prompt(self) -> None:
        self._write(f"{self.base_prompt} ")

    # --- running a line ---------------------------------------------------------------------
    def run_line(self, line: str, timeout: float) -> tuple[list[str], RunResult | None, str | None]:
        """Run one command line; output goes to the transcript as it arrives. Returns
        (args, result, refusal). Callers hold the session; this also guards against overlap."""
        if not self._busy.acquire(timeout=5):
            return [], None, "the console is still running a command"
        try:
            if line.strip() in ("help", "?"):
                changes = ("Changes are allowed on this device." if self.allow_changes
                           else "This device is read-only: commands that change something are refused.")
                self._write(self.help_text.format(changes=changes))
                return ["help"], RunResult(0, ""), None
            try:
                args = parse(line, self.tool)
                if not args:
                    return [], None, None
                self.check(args, self.allow_changes)
            except Refused as exc:
                self._write(f"refused: {exc}\r\n")
                self.audit(parse_safe(line, self.tool), None, str(exc))
                return parse_safe(line, self.tool), None, str(exc)
            try:
                result = self.runner.run(args, timeout, on_output=self._write)
            except Exception as exc:  # e.g. connection or login failure: shown, logged, then classified
                self._write(f"error: {type(exc).__name__}: {exc}\r\n")
                self.audit(args, RunResult(None, "", error=type(exc).__name__), None)
                raise
            if result.output and not result.output.endswith("\n"):
                self._write("\r\n")
            if result.timed_out:
                self._write(f"[stopped: no result within {int(timeout)}s]\r\n")
            elif result.interrupted:
                self._write("^C\r\n")
            elif result.exit_code:
                self._write(f"[exit {result.exit_code}]\r\n")
            self.audit(args, result, None)
            return args, result, None
        finally:
            self._busy.release()

    def execute(self, line: str, timeout: float):
        """For /execute: as if the line were typed at the prompt."""
        self._write(f"{line}\r\n")
        try:
            return self.run_line(line, timeout)
        finally:
            self._prompt()

    # --- the channel interface (terminal relay, admin input) ------------------------------
    def recv_ready(self) -> bool:
        return False  # output is written to the transcript directly

    def recv(self, _n: int) -> bytes:
        return b""

    def exit_status_ready(self) -> bool:
        return self.closed

    def resize_pty(self, width: int, height: int) -> None:
        pass

    def write_channel(self, text: str) -> None:
        self.sendall(text.encode())

    def read_channel_timing(self, last_read: float = 1.5, read_timeout: float = 15) -> str:
        deadline = time.monotonic() + read_timeout
        while self._busy.locked() and time.monotonic() < deadline:
            time.sleep(0.1)
        return self.base_prompt + " "

    def sendall(self, data: bytes) -> None:
        """Keystrokes from a terminal: a minimal line editor."""
        for ch in data.decode(errors="ignore"):
            if self._esc:  # skip escape sequences (arrow keys etc.)
                self._esc += ch
                if len(self._esc) > 1 and (ch.isalpha() or ch == "~") or len(self._esc) > 8:
                    self._esc = ""
                continue
            if ch == "\x1b":
                self._esc = ch
                continue
            if self._busy.locked():  # a command is running: only Ctrl-C does anything
                if ch == "\x03":
                    self.runner.cancel()
                continue
            if ch in "\r\n":
                if ch == "\n" and self._last == "\r":
                    self._last = ch
                    continue
                self._write("\r\n")
                line, self._line = self._line, ""
                if line.strip():
                    threading.Thread(target=self._run_typed, args=(line,), daemon=True).start()
                else:
                    self._prompt()
            elif ch in "\x7f\b":
                if self._line:
                    self._line = self._line[:-1]
                    self._write("\b \b")
            elif ch == "\x03":
                self._line = ""
                self._write("^C\r\n")
                self._prompt()
            elif ch == "\x15":  # Ctrl-U
                self._write("\b \b" * len(self._line))
                self._line = ""
            elif ch == "\t":
                self._line += " "
                self._write(" ")
            elif ch.isprintable():
                self._line += ch
                self._write(ch)
            self._last = ch

    def _run_typed(self, line: str) -> None:
        try:
            self.run_line(line, self.max_timeout)
        except Exception:  # noqa: BLE001 - already shown in the terminal and logged
            pass
        finally:
            self._prompt()

    def close(self) -> None:
        self.closed = True
        self.runner.close()


class ConsoleSessions:
    """One tool's consoles in the shared session pool, keyed (owner, device, tool) like SSH sessions.
    Subclasses provide `make_runner`, `check`, `HELP` and `target`."""

    tool = "console"
    HELP = ""
    CERT_MISMATCH: str | None = None  # the tool's own message when a pinned certificate doesn't match

    def __init__(self, pool, *, max_bytes: int, max_timeout: int, audit: Callable[..., None]):
        self.pool, self.max_bytes, self.max_timeout, self.audit = pool, max_bytes, max_timeout, audit

    def make_runner(self, device: dict, secrets: dict) -> Runner:
        raise NotImplementedError

    def check(self, args: list[str], allow_changes: bool) -> object:
        raise NotImplementedError

    def target(self, device: dict, secrets: dict) -> str:
        return device["host"]

    def _connect(self, device: dict, secrets: dict, owner: str, actor: str):
        key = (owner, device["id"], self.tool)

        def audit(args, result, refusal):
            current = dict(self.pool.all()).get(key)
            who = "admin" if owner == "admin" or (current and current.human_control) else actor
            self.audit(who, device["id"], self.tool, args, result, refusal, secrets)

        def connect(transcript):
            return Console(device, self.tool, self.make_runner(device, secrets), transcript, check=self.check,
                           help_text=self.HELP, target=self.target(device, secrets),
                           allow_changes=bool(device.get("allow_changes")), max_timeout=self.max_timeout,
                           audit=audit)
        return key, connect

    def session(self, device: dict, secrets: dict, owner: str, actor: str):
        """Open (or reuse) the console, e.g. for a terminal. Raises HumanInControl if an administrator holds it."""
        from .ssh import HumanInControl

        key, connect = self._connect(device, secrets, owner, actor)
        current = dict(self.pool.all()).get(key)
        if current is not None and current.human_control:
            raise HumanInControl()
        if current is not None and (current.agent_attached or current.lock.locked()):
            return current
        session, _ = self.pool.acquire(key, device, connect, lambda c: not c.closed, self.tool)
        self.pool.release(session)
        return session

    def execute(self, device: dict, secrets: dict, command: str, timeout: int, *, owner: str, actor: str):
        from .devices import scrub_output
        from .ssh import ExecResult, HumanInControl, _classify, _human_in_control

        tool = self.tool
        key, connect = self._connect(device, secrets, owner, actor)
        current = dict(self.pool.all()).get(key)
        if current is not None and current.human_control:
            return _human_in_control(tool)
        if current is not None and current.agent_attached:
            return ExecResult(False, "", f"Your terminal (cgw term) is attached to this {tool} console; detach it "
                              "first, or use the terminal", "terminal_attached", mode=tool)
        try:
            session, reused = self.pool.acquire(key, device, connect, lambda c: not c.closed, tool)
        except HumanInControl:
            return _human_in_control(tool)
        except FileNotFoundError as exc:
            return ExecResult(False, "", str(exc), "unavailable", mode=tool)
        except Exception as exc:  # noqa: BLE001 - e.g. SSH login failure
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), _classify(exc),
                              mode=tool)
        try:
            _args, result, refusal = session.conn.execute(command, min(timeout, self.max_timeout))
        except Exception as exc:  # noqa: BLE001 - e.g. the token was rejected, the node is unreachable
            return ExecResult(False, "", scrub_output(f"{type(exc).__name__}: {exc}", secrets), _classify(exc),
                              mode=tool)
        finally:
            self.pool.release(session)
        if refusal:
            res = ExecResult(False, "", f"Refused: {refusal}", "refused")
        elif result is None:
            res = ExecResult(True, "")
        else:
            output = scrub_output(result.output, secrets)
            if result.timed_out:
                res = ExecResult(False, output, f"No result within {timeout}s, so {tool} was stopped "
                                 "(the console is kept).", "timeout", truncated=result.truncated)
            elif result.exit_code and self.CERT_MISMATCH and self.CERT_MISMATCH in output:
                res = ExecResult(False, output, f"{tool}: the device's TLS certificate is not the pinned one; an "
                                 "administrator can clear the pinned certificate in the device's settings",
                                 "certificate_mismatch", exit_code=result.exit_code, truncated=result.truncated)
            elif result.exit_code:
                res = ExecResult(False, output, f"{tool} exited with status {result.exit_code}", "nonzero_exit",
                                 exit_code=result.exit_code, truncated=result.truncated)
            else:
                res = ExecResult(True, output, exit_code=0, truncated=result.truncated)
        res.mode, res.session_reused = tool, reused
        return res
