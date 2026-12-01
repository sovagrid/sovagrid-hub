# SPDX-License-Identifier: MIT
"""Injectable subprocess boundary used for fixed administrative commands."""
from subprocess import CompletedProcess
from typing import Literal, Protocol


class BinaryCommandRunner(Protocol):
    def __call__(self, args: list[str], *, stdin: int, stdout: int,
                 stderr: int, timeout: float, check: bool) -> CompletedProcess[bytes]: ...


class TextCommandRunner(Protocol):
    def __call__(self, args: list[str], *, capture_output: Literal[True],
                 text: Literal[True], timeout: float, check: bool) -> CompletedProcess[str]: ...
