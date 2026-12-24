"""Shows the progress of a long feed sync on a stream.

A feed reports lines of plain text: a phase (`update` false) or a counter
(`update` true). The text holds counts only, never a CVE ID, a URL or any
feed content, so nothing here needs to hide anything.
"""

from collections.abc import Callable
from typing import TextIO

# Called with the text and whether it is a counter that replaces the last one.
Progress = Callable[[str, bool], None]


class ProgressWriter:
    """Writes progress lines to a stream, as a terminal or a pipe needs them.

    On a terminal a counter rewrites one line, and the next phase starts on a
    new line. On anything else (a pipe, a file) only the phase lines are
    written, one short line each, so a log stays small.
    """

    def __init__(self, stream: TextIO, *, terminal: bool) -> None:
        """Creates a writer.

        Args:
            stream: Where the lines go (standard error).
            terminal: The stream is a terminal, so counters may rewrite.
        """
        self._stream = stream
        self._terminal = terminal
        self._open_width = 0

    def __call__(self, text: str, update: bool) -> None:
        """Shows one line.

        Args:
            text: The line, without a newline.
            update: A counter that replaces the previous counter.
        """
        if update:
            if not self._terminal:
                return
            padding = " " * max(self._open_width - len(text), 0)
            self._stream.write("\r" + text + padding)
            self._open_width = len(text)
        else:
            self.finish()
            self._stream.write(text + "\n")
        self._stream.flush()

    def finish(self) -> None:
        """Ends an open counter line, so the next message starts a new line.

        Call it before writing anything else to the stream, such as a warning
        or an error, so the message does not run on after the counter.
        """
        if self._open_width:
            self._stream.write("\n")
            self._stream.flush()
            self._open_width = 0
