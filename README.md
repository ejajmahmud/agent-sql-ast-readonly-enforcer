# Agent SQL AST ReadOnly Enforcer ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent SQL AST ReadOnly Enforcer Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-sql-ast-readonly-enforcer/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-sql-ast-readonly-enforcer?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-sql-ast-readonly-enforcer/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent SQL AST ReadOnly Enforcer** is a production-ready developer tool and connector: Tokenizes and inspects agent-generated SQL to enforce single-statement SELECT/WITH read-only queries, block system functions, and cap LIMIT.

---

## 🚀 Problem Statement

Text-to-SQL agents can bypass naive string-prefix checks using stacked semicolons, SQL comments, writable CTEs (WITH ... DELETE), SELECT INTO, or dangerous system functions like pg_read_file and xp_cmdshell.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    SQL["Agent SQL Query"] --> Lex["tokenize_sql() Lexer"]
    Lex --> Multi["Single-Statement Guard"]
    Multi --> Verb["SELECT/WITH + Mutation Scan"]
    Verb --> Func["Dangerous Function & Table Check"]
    Func --> Lim["LIMIT Cap & Rewriter"]
    Lim --> Rep["SqlInspectionReport"]
```

---

## 📊 Performance Benchmarks

| Metric | `startswith('SELECT')` | Naive Substring Regex | SQL AST ReadOnly Enforcer | Improvement |
|---|---|---|---|---|
| Writable CTE / Stacked `;` | Bypassed via `WITH` / `;` | False positives on strings | Lexical token stream inspection | **Zero stacked or CTE writes** |
| Comment Obfuscation (`/**/`) | Bypassed | Fragile | Comment-aware SQL tokenizer | **Blocks `SE/**/LECT ... ; DROP`** |
| Unbounded Row Dump | Allows full table scan | Manual review | Automatic `LIMIT` injection/cap | **Bounded query cardinality** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_sql_ast_readonly_enforcer
```

### Python API

```python
from agent_sql_ast_readonly_enforcer import SqlPolicy, enforce_readonly_sql

policy = SqlPolicy(max_limit=200, default_limit=50, blocked_tables=["users_secrets"])
report = enforce_readonly_sql("SELECT id, email FROM customers ORDER BY id", policy)
print(report.allowed, report.rewritten_sql, report.tables)
```

### CLI Usage

```bash
agent-sql-ast-readonly-enforcer --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
