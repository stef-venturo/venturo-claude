"""Lightweight zero-dependency CLI loading spinner and stage progress indicator."""

from __future__ import annotations

import sys
import threading
import time
from contextlib import contextmanager
from typing import Iterator, Optional, TextIO

_SPINNER_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")


class StepProgress:
    """Render live animated loading states for long-running scanner stages."""

    def __init__(self, enabled: bool = True, stream: Optional[TextIO] = None) -> None:
        self.enabled = enabled
        self.stream = stream or sys.stdout
        self.is_tty = bool(getattr(self.stream, "isatty", lambda: False)())

    @contextmanager
    def step(self, label: str) -> Iterator["_StepHandle"]:
        handle = _StepHandle(label)
        if not self.enabled:
            yield handle
            return

        start = time.monotonic()
        stop_event = threading.Event()
        worker: Optional[threading.Thread] = None

        if self.is_tty:
            def _spin() -> None:
                idx = 0
                while not stop_event.is_set():
                    frame = _SPINNER_FRAMES[idx % len(_SPINNER_FRAMES)]
                    elapsed = time.monotonic() - start
                    msg = f"\r\033[K  {frame} {handle.current_label} ({elapsed:.1f}s)"
                    try:
                        self.stream.write(msg)
                        self.stream.flush()
                    except OSError:
                        break
                    idx += 1
                    stop_event.wait(0.1)

            worker = threading.Thread(target=_spin, daemon=True)
            worker.start()
        else:
            try:
                self.stream.write(f"  [..] {label}\n")
                self.stream.flush()
            except OSError:
                pass

        exc_occurred = False
        try:
            yield handle
        except BaseException:
            exc_occurred = True
            raise
        finally:
            stop_event.set()
            if worker is not None:
                worker.join(timeout=0.5)
            elapsed = time.monotonic() - start
            icon = "✗" if exc_occurred else ("–" if handle.skipped else "✓")
            suffix = f" — {handle.note}" if handle.note else ""
            line = f"  {icon} {handle.current_label}{suffix} ({elapsed:.1f}s)\n"
            try:
                if self.is_tty:
                    self.stream.write("\r\033[K" + line)
                else:
                    self.stream.write(line)
                self.stream.flush()
            except OSError:
                pass


class _StepHandle:
    def __init__(self, label: str) -> None:
        self.current_label = label
        self.note: str = ""
        self.skipped: bool = False

    def skip(self, reason: str = "") -> None:
        self.skipped = True
        self.note = reason

    def done(self, note: str = "") -> None:
        self.note = note
