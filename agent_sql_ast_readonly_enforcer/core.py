"""Core SQL lexer, read-only AST/token policy validator, and LIMIT rewriter."""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set


MUTATION_KEYWORDS: Set[str] = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "COPY",
    "GRANT",
    "REVOKE",
    "REPLACE",
    "MERGE",
    "UPSERT",
    "CALL",
    "EXEC",
    "EXECUTE",
    "PRAGMA",
    "ATTACH",
    "DETACH",
    "VACUUM",
}

DEFAULT_BLOCKED_FUNCTIONS: Set[str] = {
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_stat_file",
    "lo_import",
    "lo_export",
    "dblink",
    "dblink_exec",
    "xp_cmdshell",
    "load_file",
    "sleep",
    "pg_sleep",
    "benchmark",
    "inet_client_addr",
}


class SqlPolicyError(ValueError):
    """Raised when SQL input or policy configuration is invalid."""


@dataclass(frozen=True)
class SqlToken:
    """Single lexical token emitted by tokenize_sql."""

    kind: str  # WORD, NUMBER, STRING, IDENT, SYMBOL, SEMICOLON
    value: str
    pos: int


@dataclass(frozen=True)
class SqlPolicy:
    """Read-only execution and cardinality limits for agent-generated SQL."""

    max_limit: int = 500
    default_limit: int = 100
    allow_cte: bool = True
    allowed_tables: Optional[Sequence[str]] = None
    blocked_tables: Sequence[str] = field(default_factory=tuple)
    blocked_functions: Sequence[str] = field(default_factory=lambda: sorted(DEFAULT_BLOCKED_FUNCTIONS))

    def validate(self) -> None:
        if self.max_limit <= 0 or self.default_limit <= 0:
            raise SqlPolicyError("max_limit and default_limit must be > 0")
        if self.default_limit > self.max_limit:
            raise SqlPolicyError("default_limit cannot exceed max_limit")


@dataclass(frozen=True)
class SqlInspectionReport:
    """Inspection verdict and normalized/LIMIT-capped SQL output."""

    allowed: bool
    statement_type: str
    tables: List[str]
    limit_applied: Optional[int]
    rewritten_sql: Optional[str]
    violations: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "statement_type": self.statement_type,
            "tables": list(self.tables),
            "limit_applied": self.limit_applied,
            "rewritten_sql": self.rewritten_sql,
            "violations": list(self.violations),
        }


def tokenize_sql(sql: str) -> List[SqlToken]:
    """Tokenize SQL while skipping comments and preserving quoted strings/identifiers."""
    if not isinstance(sql, str):
        raise SqlPolicyError("sql must be a string")

    tokens: List[SqlToken] = []
    n = len(sql)
    i = 0

    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue

        # Line comment -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i + 2)
            i = n if end == -1 else end + 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise SqlPolicyError("Unterminated SQL block comment")
            i = end + 2
            continue

        # Single-quoted string literal
        if ch == "'":
            start = i
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise SqlPolicyError("Unterminated SQL string literal")
            tokens.append(SqlToken("STRING", sql[start:i], start))
            continue

        # Double-quoted or backtick identifier
        if ch in ('"', "`"):
            quote = ch
            start = i
            i += 1
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise SqlPolicyError("Unterminated SQL quoted identifier")
            tokens.append(SqlToken("IDENT", sql[start + 1 : i - 1], start))
            continue

        if ch == ";":
            tokens.append(SqlToken("SEMICOLON", ";", i))
            i += 1
            continue

        if ch.isdigit():
            start = i
            while i < n and (sql[i].isdigit() or sql[i] == "."):
                i += 1
            tokens.append(SqlToken("NUMBER", sql[start:i], start))
            continue

        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (sql[i].isalnum() or sql[i] in ("_", "$")):
                i += 1
            tokens.append(SqlToken("WORD", sql[start:i], start))
            continue

        tokens.append(SqlToken("SYMBOL", ch, i))
        i += 1

    return tokens


def _extract_tables(tokens: List[SqlToken]) -> List[str]:
    tables: List[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.kind == "WORD" and tok.value.upper() in {"FROM", "JOIN"}:
            if i + 1 < len(tokens):
                nxt = tokens[i + 1]
                if nxt.kind in {"WORD", "IDENT"} and nxt.value.upper() not in {"(", "SELECT", "LATERAL"}:
                    name = nxt.value
                    if i + 3 < len(tokens) and tokens[i + 2].value == "." and tokens[i + 3].kind in {"WORD", "IDENT"}:
                        name = f"{name}.{tokens[i + 3].value}"
                    if name.lower() not in {t.lower() for t in tables}:
                        tables.append(name)
        i += 1
    return tables


def _find_top_level_limit(tokens: List[SqlToken]) -> Optional[int]:
    depth = 0
    for idx, tok in enumerate(tokens):
        if tok.kind == "SYMBOL" and tok.value == "(":
            depth += 1
        elif tok.kind == "SYMBOL" and tok.value == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and tok.kind == "WORD" and tok.value.upper() == "LIMIT":
            return idx
    return None


def enforce_readonly_sql(sql: str, policy: Optional[SqlPolicy] = None) -> SqlInspectionReport:
    """Validate SQL is a single-statement SELECT/WITH read-only query and enforce LIMIT caps."""
    active_policy = policy or SqlPolicy()
    active_policy.validate()

    tokens = tokenize_sql(sql)
    if not tokens:
        raise SqlPolicyError("SQL query is empty")

    violations: List[str] = []

    # Strip at most one trailing semicolon; reject any embedded semicolons
    semi_positions = [idx for idx, t in enumerate(tokens) if t.kind == "SEMICOLON"]
    if semi_positions:
        if len(semi_positions) > 1 or semi_positions[0] != len(tokens) - 1:
            violations.append("Multi-statement SQL queries with embedded semicolons are forbidden")
        core_tokens = [t for t in tokens if t.kind != "SEMICOLON"]
    else:
        core_tokens = list(tokens)

    if not core_tokens:
        raise SqlPolicyError("SQL query contains no executable tokens")

    first = core_tokens[0]
    stmt_type = first.value.upper() if first.kind == "WORD" else "UNKNOWN"
    allowed_starts = {"SELECT", "WITH"} if active_policy.allow_cte else {"SELECT"}
    if stmt_type not in allowed_starts:
        violations.append(f"Top-level statement {stmt_type!r} is not permitted; only {sorted(allowed_starts)} allowed")

    # Block any mutation keyword anywhere in the token stream (including writable CTEs)
    for idx, tok in enumerate(core_tokens):
        if tok.kind == "WORD":
            upper = tok.value.upper()
            if upper in MUTATION_KEYWORDS:
                violations.append(f"Forbidden write/DDL keyword {upper!r} detected")
            if upper == "INTO" and idx + 1 < len(core_tokens):
                # Block SELECT ... INTO / INTO OUTFILE
                violations.append("SELECT INTO / OUTFILE clauses are forbidden")

    # Block dangerous system or timing functions (WORD followed by '(')
    blocked_funcs = {fn.lower() for fn in active_policy.blocked_functions}
    for idx, tok in enumerate(core_tokens[:-1]):
        if tok.kind in {"WORD", "IDENT"} and core_tokens[idx + 1].value == "(":
            if tok.value.lower() in blocked_funcs:
                violations.append(f"Blocked dangerous SQL function {tok.value!r}")

    tables = _extract_tables(core_tokens)
    blocked_table_set = {t.lower() for t in active_policy.blocked_tables}
    for tbl in tables:
        short = tbl.split(".")[-1].lower()
        if tbl.lower() in blocked_table_set or short in blocked_table_set:
            violations.append(f"Access to blocked table {tbl!r} is forbidden")

    if active_policy.allowed_tables is not None:
        allowed_set = {t.lower() for t in active_policy.allowed_tables}
        for tbl in tables:
            short = tbl.split(".")[-1].lower()
            if tbl.lower() not in allowed_set and short not in allowed_set:
                violations.append(f"Table {tbl!r} is outside policy allowed_tables")

    # Inspect or inject top-level LIMIT
    limit_idx = _find_top_level_limit(core_tokens)
    limit_applied: Optional[int] = None
    rewritten_sql: Optional[str] = None

    base_sql = sql.strip().rstrip(";").strip()
    if limit_idx is not None:
        if limit_idx + 1 >= len(core_tokens) or core_tokens[limit_idx + 1].kind != "NUMBER":
            violations.append("LIMIT clause must use a literal positive integer")
        else:
            num_tok = core_tokens[limit_idx + 1]
            try:
                val = int(num_tok.value)
            except ValueError:
                val = -1
            if val <= 0:
                violations.append("LIMIT value must be a positive integer")
            elif val > active_policy.max_limit:
                violations.append(f"LIMIT {val} exceeds max_limit={active_policy.max_limit}")
            else:
                limit_applied = val
                rewritten_sql = base_sql
    else:
        limit_applied = active_policy.default_limit
        rewritten_sql = f"{base_sql} LIMIT {active_policy.default_limit}"

    allowed = len(violations) == 0
    return SqlInspectionReport(
        allowed=allowed,
        statement_type=stmt_type,
        tables=tables,
        limit_applied=limit_applied if allowed else None,
        rewritten_sql=rewritten_sql if allowed else None,
        violations=violations,
    )
