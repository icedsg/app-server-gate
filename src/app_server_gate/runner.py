"""Runs one fixed argument list on a host. No shell on the gate's side, ever."""
from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass

from .policy import Host


@dataclass(frozen=True)
class StepResult:
    code: int            # the program's exit code; -1 = it could not be started, -2 = it ran out of time
    output: str          # stdout and stderr together


class Runner:
    """Local hosts get the argument list as it is. An ssh host gets one quoted line, because ssh joins its
    arguments into a line for the far shell: every argument is quoted, so a value can never become shell syntax."""

    def run(self, host: Host, cwd: str, argv: tuple[str, ...], timeout_s: float) -> StepResult:
        if host.local:
            command, where = list(argv), cwd
        else:
            line = f"cd {shlex.quote(cwd)} && exec {shlex.join(argv)}"
            command, where = [*host.ssh, "--", line], None
        try:
            p = subprocess.run(command, cwd=where, timeout=timeout_s, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        except subprocess.TimeoutExpired as e:
            out = e.stdout if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace")
            return StepResult(-2, out + f"\n[stopped after {timeout_s:g} s]")
        except OSError as e:
            return StepResult(-1, f"could not start {command[0]!r}: {e}")
        return StepResult(p.returncode, p.stdout or "")
