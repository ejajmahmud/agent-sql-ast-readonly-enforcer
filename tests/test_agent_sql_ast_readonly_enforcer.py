import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_sql_ast_readonly_enforcer import SqlPolicy, SqlPolicyError, enforce_readonly_sql
from agent_sql_ast_readonly_enforcer.cli import main


class TestAgentSqlAstReadOnlyEnforcer(unittest.TestCase):
    def test_select_without_limit_gets_default_limit_and_allows_string_keywords(self):
        sql = "SELECT id, 'DROP TABLE x' AS msg FROM public.events WHERE note = 'INSERT';"
        rep = enforce_readonly_sql(sql, SqlPolicy(max_limit=200, default_limit=50))
        self.assertTrue(rep.allowed)
        self.assertEqual(rep.statement_type, "SELECT")
        self.assertEqual(rep.limit_applied, 50)
        self.assertEqual(rep.tables, ["public.events"])
        self.assertTrue((rep.rewritten_sql or "").endswith("LIMIT 50"))

    def test_blocks_stacked_statements_and_writable_cte(self):
        rep_stack = enforce_readonly_sql("SELECT 1; DROP TABLE users;")
        self.assertFalse(rep_stack.allowed)
        self.assertTrue(any("semicolons" in v for v in rep_stack.violations))

        rep_cte = enforce_readonly_sql("WITH del AS (DELETE FROM items RETURNING *) SELECT * FROM del")
        self.assertFalse(rep_cte.allowed)
        self.assertTrue(any("DELETE" in v for v in rep_cte.violations))

    def test_blocks_dangerous_functions_and_select_into(self):
        rep_fn = enforce_readonly_sql("SELECT /* trick */ pg_read_file('/etc/passwd') FROM t LIMIT 1")
        self.assertFalse(rep_fn.allowed)
        self.assertTrue(any("pg_read_file" in v for v in rep_fn.violations))

        rep_into = enforce_readonly_sql("SELECT * INTO outfile_tbl FROM users LIMIT 10")
        self.assertFalse(rep_into.allowed)
        self.assertTrue(any("INTO" in v for v in rep_into.violations))

    def test_enforces_limit_cap_and_table_policies(self):
        policy = SqlPolicy(max_limit=100, default_limit=25, allowed_tables=["orders"], blocked_tables=["secrets"])
        rep_big = enforce_readonly_sql("SELECT id FROM orders LIMIT 500", policy)
        self.assertFalse(rep_big.allowed)
        self.assertTrue(any("exceeds max_limit" in v for v in rep_big.violations))

        rep_tbl = enforce_readonly_sql("SELECT * FROM secrets JOIN orders ON orders.id = secrets.id LIMIT 10", policy)
        self.assertFalse(rep_tbl.allowed)
        self.assertGreaterEqual(len(rep_tbl.violations), 2)

    def test_empty_or_unterminated_sql_raises_error(self):
        with self.assertRaises(SqlPolicyError):
            enforce_readonly_sql("   -- comment only")
        with self.assertRaises(SqlPolicyError):
            enforce_readonly_sql("SELECT 'unterminated")
        with self.assertRaises(SqlPolicyError):
            enforce_readonly_sql("SELECT 1", SqlPolicy(max_limit=10, default_limit=20))

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertTrue(demo["reports"][0]["allowed"])
        self.assertFalse(demo["reports"][1]["allowed"])
        self.assertFalse(demo["reports"][2]["allowed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "query.sql"
            p.write_text("SELECT id FROM logs", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--default-limit", "20", "--json"])
            self.assertEqual(rc2, 0)
            res = json.loads(out.getvalue())
            self.assertTrue(res["allowed"])
            self.assertEqual(res["limit_applied"], 20)


if __name__ == "__main__":
    unittest.main()
