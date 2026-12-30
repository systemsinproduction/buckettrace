"""Auto-loaded by Python in every process started under a buckettrace guard (fail-closed).

Any Python must be able to read this file, also Python 2.7: an old one stops here with a message.
If it could not read the file, it would print an error and run the program without a guard.
"""

import os
import sys


def _fail(message):
    sys.stderr.write("buckettrace FATAL: %s\n" % message)
    sys.stderr.flush()
    os._exit(2)


def _guard_has_ended():
    """A guard() block that set these variables may be over; a `buckettrace run` never is."""
    config = os.environ.get("BUCKETTRACE_CONFIG", "").strip()
    return os.environ.get("BUCKETTRACE_SCOPE") == "guard" and config and not os.path.exists(config)


if sys.version_info >= (3, 11):
    import _buckettrace_start

    _buckettrace_start.start(_fail)
elif os.environ.get("BUCKETTRACE_CONFIG") and not _guard_has_ended():
    _fail(
        "Python %d.%d cannot load the write guard; use Python 3.11 or newer for this command"
        % sys.version_info[:2]
    )
