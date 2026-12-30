"""Lexical SQL analyzer enforcing single-statement read-only queries and LIMIT caps."""
from .core import (
    DEFAULT_BLOCKED_FUNCTIONS,
    SqlInspectionReport,
    SqlPolicy,
    SqlPolicyError,
    SqlToken,
    enforce_readonly_sql,
    tokenize_sql,
)

__version__ = "0.1.0"
__all__ = [
    "DEFAULT_BLOCKED_FUNCTIONS",
    "SqlInspectionReport",
    "SqlPolicy",
    "SqlPolicyError",
    "SqlToken",
    "enforce_readonly_sql",
    "tokenize_sql",
]
