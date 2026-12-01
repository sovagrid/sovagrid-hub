# SPDX-License-Identifier: MIT
"""Injectable subprocess boundary used for fixed administrative commands."""
from subprocess import CompletedProcess
from typing import Protocol


class BinaryCommandRunner(Protocol):
    def __call__(self, args: list[str], *, stdin: int, stdout: int,
                 stderr: int, timeout: float, check: bool) -> CompletedProcess[bytes]: ...
