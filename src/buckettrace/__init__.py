"""buckettrace — strace for S3, GCS, and Cloudflare R2."""

from buckettrace.hooks import GuardSession, __version__, guard
from buckettrace.jupyter import load_ipython_extension, unload_ipython_extension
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
    "load_ipython_extension",
    "load_policy_toml",
    "unload_ipython_extension",
]
