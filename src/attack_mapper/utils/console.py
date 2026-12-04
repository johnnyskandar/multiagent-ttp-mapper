"""Console setup for the command-line entry points."""

import sys


def use_utf8_console() -> None:
    """Write stdout and stderr as UTF-8 and replace anything unencodable.

    The Windows console defaults to a legacy code page (cp1252), so printing model output that
    contains characters such as U+2011 (non-breaking hyphen) raised UnicodeEncodeError. Called at
    startup of every CLI; streams that cannot be reconfigured (pytest capture) are left alone.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
