"""buckettrace — strace for S3, GCS, and Cloudflare R2.

PYTEST_DONT_REWRITE: the hooks load this package before pytest starts, and pytest would warn about that.
"""

from typing import Any

from buckettrace.hooks import GuardSession, __version__, guard, install_hooks
from buckettrace.models import (
    AntiPattern,
    BucketBudgetExceededError,
    BucketTraceError,
    BucketWriteBlockedError,
    CostBreakdown,
    StorageEvent,
    TraceReport,
    ZeroWriteReceipt,
)
from buckettrace.policy import BudgetConfig, PolicyConfig, load_policy_toml



def load_ipython_extension(ipython: Any) -> None:
    """IPython extension entry point loaded via `%load_ext buckettrace`."""
    from buckettrace import jupyter  # Loaded on demand: every guarded child process imports this package

    jupyter.load_ipython_extension(ipython)


def unload_ipython_extension(ipython: Any) -> None:
    from buckettrace import jupyter

    jupyter.unload_ipython_extension(ipython)


__all__ = [
    "__version__",
    "AntiPattern",
    "BudgetConfig",
    "BucketBudgetExceededError",
    "BucketTraceError",
    "BucketWriteBlockedError",
    "CostBreakdown",
    "GuardSession",
    "PolicyConfig",
    "StorageEvent",
    "TraceReport",
    "ZeroWriteReceipt",
    "guard",
    "install_hooks",
    "load_ipython_extension",
    "load_policy_toml",
    "unload_ipython_extension",
]
