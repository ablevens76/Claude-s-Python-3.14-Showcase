"""Comprehensive unit and CLI tests for py314_showcase."""

from __future__ import annotations

import copy
import html.parser
import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from dataclasses import FrozenInstanceError

from py314_showcase import (
    BACKPORT_LABEL,
    NATIVE_LABEL,
    render_html,
    render_html_safe,
    render_sql,
    run_probe,
    template_from_parts,
)
from py314_showcase.benchmarks import (
    SCHEMA_VERSION,
    bench_annotations_and_compression,
    bench_concurrency,
    bench_data_models,
    bench_sqlite_journals,
    run_all_benchmarks,
)
from py314_showcase.probe import safe_find_spec
from py314_showcase.report import (
    CSP_POLICY,
    render_html as render_html_report,
    render_json,
    render_markdown,
    render_terminal,
)
from py314_showcase.tstrings import CompatInterpolation, CompatTemplate, SafeHTML, run_tstrings_demo

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class _TagBalanceChecker(html.parser.HTMLParser):
    """Verify basic well-formedness and collect external URL references."""

    VOID_TAGS = frozenset({"meta", "link", "br", "hr", "img", "input", "source", "line", "rect", "circle", "path"})

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.external_refs: list[str] = []
        self.csp_values: list[str] = []
        self.svg_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "svg":
            self.svg_count += 1
        if tag == "meta" and attr_map.get("http-equiv", "").lower() == "content-security-policy":
            self.csp_values.append(attr_map.get("content", ""))
        for key in ("href", "src", "action", "xlink:href"):
            val = attr_map.get(key, "").strip().lower()
            if val.startswith(("http://", "https://", "//")):
                self.external_refs.append(f"{tag}[{key}]={val}")
        if tag not in self.VOID_TAGS:
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.VOID_TAGS:
            return
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "svg":
            self.svg_count += 1


class TestFutureAnnotationsHygiene(unittest.TestCase):
    def test_all_python_files_have_future_annotations(self) -> None:
        py_files = list((REPO_ROOT / "py314_showcase").glob("*.py")) + [
            REPO_ROOT / "tests" / "test_showcase.py"
        ]
        self.assertGreaterEqual(len(py_files), 6)
        for path in py_files:
            text = path.read_text(encoding="utf-8")
            self.assertIn(
                "from __future__ import annotations",
                text,
                f"Missing future annotations import in {path}",
            )


class TestCapabilityProbe(unittest.TestCase):
    def test_safe_find_spec_handles_dotted_non_package(self) -> None:
        # Must not raise ModuleNotFoundError on Python 3.9-3.13 where `string` has no __path__.
        result = safe_find_spec("string.templatelib")
        if sys.version_info < (3, 14):
            self.assertIsNone(result)
        else:
            self.assertIsNotNone(result)

    def test_probe_schema_and_honest_labels(self) -> None:
        probe = run_probe()
        data = probe.to_dict()
        self.assertEqual(probe.version_tuple[:2], sys.version_info[:2])
        self.assertGreaterEqual(probe.cpu_count, 1)
        self.assertEqual(probe.native_count + probe.backport_count, len(probe.capabilities))
        self.assertTrue(probe.gil_status)

        cap_map = probe.capability_map()
        for key in (
            "pep703_free_threading",
            "pep649_annotationlib",
            "pep750_templatelib",
            "pep784_zstd",
            "pep695_type_params",
            "dataclass_slots",
        ):
            self.assertIn(key, cap_map)

        for cap in probe.capabilities:
            self.assertIn(cap.label, (NATIVE_LABEL, BACKPORT_LABEL))
            self.assertEqual(cap.available, cap.label == NATIVE_LABEL)

        if sys.version_info < (3, 13):
            self.assertTrue(probe.gil_enabled)
            self.assertEqual(probe.gil_status, "enabled (pre-3.13)")
        if sys.version_info < (3, 14):
            self.assertEqual(cap_map["pep649_annotationlib"].label, BACKPORT_LABEL)
            self.assertEqual(cap_map["pep750_templatelib"].label, BACKPORT_LABEL)
            self.assertEqual(cap_map["pep784_zstd"].label, BACKPORT_LABEL)
        if sys.version_info < (3, 10):
            self.assertFalse(cap_map["dataclass_slots"].available)
        self.assertIsInstance(data["capabilities"], list)


class TestTStringsSecurity(unittest.TestCase):
    def test_compat_template_invariants_and_concat(self) -> None:
        t1 = CompatTemplate(("Hello ", "!"), (CompatInterpolation("world", "name"),))
        t2 = CompatTemplate((" Age=", ""), (CompatInterpolation(7, "age"),))
        merged = t1 + t2
        self.assertEqual(merged.strings, ("Hello ", "! Age=", ""))
        self.assertEqual(merged.values, ("world", 7))
        self.assertEqual(len(list(merged)), 4)

        with self.assertRaises(FrozenInstanceError):
            t1.strings = ("x",)  # type: ignore[misc]
        with self.assertRaises(ValueError):
            CompatTemplate(("only_one",), (CompatInterpolation(1),))
        with self.assertRaises(ValueError):
            CompatInterpolation(1, conversion="x")

    def test_render_html_escapes_data_and_attributes(self) -> None:
        # Data context XSS
        out = render_html(template_from_parts(("<p>", "</p>"), ("<script>alert(1)</script>",)))
        self.assertEqual(out, "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>")

        # Double-quoted attribute breakout
        out_dq = render_html(template_from_parts(('<input value="', '">'), ('" onmouseover="alert(1)',)))
        self.assertNotIn('" onmouseover="', out_dq)
        self.assertIn("&quot; onmouseover=&quot;alert(1)", out_dq)

        # Single-quoted attribute breakout
        out_sq = render_html(template_from_parts(("<input value='", "'>"), ("' onfocus='alert(1)",)))
        self.assertNotIn("' onfocus='", out_sq)
        self.assertIn("&#x27; onfocus=&#x27;alert(1)", out_sq)

        # Unquoted attribute auto-quoted
        out_uq = render_html(template_from_parts(("<div title=", "></div>"), ('x onclick="alert(1)"',)))
        self.assertEqual(out_uq, '<div title="x onclick=&quot;alert(1)&quot;"></div>')

        # Split unquoted attribute fails closed
        with self.assertRaises(ValueError):
            render_html(template_from_parts(("<div class=prefix-", "></div>"), ("user",)))

        # Static '>' inside quoted attribute does not corrupt parser state
        out_gt = render_html(template_from_parts(('<input data-cmp="a>b" value="', '">'), ('"x"',)))
        self.assertIn("&quot;x&quot;", out_gt)

    def test_render_html_url_scheme_and_obfuscation_guards(self) -> None:
        dangerous = [
            "javascript:alert(1)",
            "  JaVa\tScRiPt:alert(1)",
            "&#106;avascript:alert(1)",
            "&#x6a;avascript:alert(1)",
            "vbscript:msgbox(1)",
            "data:text/html,<script>alert(1)</script>",
            "data:image/svg+xml,<svg onload=alert(1)>",
            "file:///etc/passwd",
        ]
        for payload in dangerous:
            rendered = render_html(template_from_parts(('<a href="', '">go</a>'), (payload,)))
            self.assertEqual(rendered, '<a href="#unsafe-url-blocked">go</a>', f"Failed on {payload!r}")

        # Safe URLs remain intact (with normal HTML escaping).
        safe_http = "https://example.org/search?a=1&b=2"
        self.assertEqual(
            render_html(template_from_parts(('<a href="', '">go</a>'), (safe_http,))),
            '<a href="https://example.org/search?a=1&amp;b=2">go</a>',
        )
        safe_png = "data:image/png;base64,iVBORw0KGgo="
        self.assertIn(
            safe_png,
            render_html(template_from_parts(('<img src="', '">'), (safe_png,))),
        )

    def test_render_html_fail_closed_contexts_and_safehtml(self) -> None:
        unsafe_templates = [
            template_from_parts(("<script>var a=", ";</script>"), ("1",)),
            template_from_parts(("<style>body{color:", "}</style>"), ("red",)),
            template_from_parts(("<!-- ", " -->"), ("note",)),
            template_from_parts(("<", ">hi</p>"), ("p",)),
            template_from_parts(("</", ">"), ("p",)),
            template_from_parts(("<div ", '="1"></div>'), ("onclick",)),
            template_from_parts(('<button onclick="', '">x</button>'), ("alert(1)",)),
            template_from_parts(('<div style="', '"></div>'), ("background:url(evil)",)),
            template_from_parts(('<iframe srcdoc="', '"></iframe>'), ("<script>alert(1)</script>",)),
            # Split-scheme URL smuggling across two interpolations must fail closed.
            template_from_parts(('<a href="', "", '">x</a>'), ("java", "script:alert(1)")),
        ]
        for tmpl in unsafe_templates:
            with self.assertRaises(ValueError):
                render_html(tmpl)

        # Plain str / f-string rejected
        with self.assertRaises(TypeError):
            render_html("<p>already interpolated</p>")

        # SafeHTML trusted only in DATA, escaped in attribute
        frag = render_html_safe(template_from_parts(("<em>", "</em>"), ("A & B",)))
        self.assertIsInstance(frag, SafeHTML)
        self.assertEqual(
            render_html(template_from_parts(("<div>", "</div>"), (frag,))),
            "<div><em>A &amp; B</em></div>",
        )
        attr_out = render_html(template_from_parts(('<div title="', '"></div>'), (frag,)))
        self.assertEqual(attr_out, '<div title="&lt;em&gt;A &amp;amp; B&lt;/em&gt;"></div>')

        # Conversion + format_spec applied before escaping
        interp = CompatInterpolation("<tag>", conversion="r", format_spec=">10")
        conv_out = render_html(template_from_parts(("<pre>", "</pre>"), (interp,)))
        self.assertEqual(conv_out, "<pre>   &#x27;&lt;tag&gt;&#x27;</pre>")

    def test_render_sql_parameterization_and_live_sqlite(self) -> None:
        payload = "' OR 1=1 --"
        sql, params = render_sql(
            template_from_parts(("SELECT id FROM users WHERE name = ", ""), (payload,))
        )
        self.assertEqual(sql, "SELECT id FROM users WHERE name = ?")
        self.assertEqual(params, (payload,))

        # Preserve native Python types when no conversion/format_spec is provided.
        sql2, params2 = render_sql(
            template_from_parts(
                ("SELECT * FROM items WHERE id = ", " AND price >= ", " AND tag IS ", " AND raw = ", ""),
                (42, 19.5, None, b"abc"),
            ),
            placeholder="%s",
        )
        self.assertEqual(sql2, "SELECT * FROM items WHERE id = %s AND price >= %s AND tag IS %s AND raw = %s")
        self.assertEqual(params2, (42, 19.5, None, b"abc"))
        self.assertIs(type(params2[0]), int)

        # Escaped single quote inside SQL literal closes properly before code context.
        sql_esc, params_esc = render_sql(
            template_from_parts(("SELECT 'it''s ok' WHERE id = ", ""), (7,))
        )
        self.assertEqual(sql_esc, "SELECT 'it''s ok' WHERE id = ?")
        self.assertEqual(params_esc, (7,))

        # Fail-closed contexts
        for bad in (
            template_from_parts(("SELECT * FROM u WHERE name = '", "'"), ("alice",)),
            template_from_parts(('SELECT * FROM u WHERE "', '" = 1'), ("col",)),
            template_from_parts(("SELECT 1 -- ", "\nWHERE 1=1"), ("x",)),
            template_from_parts(("SELECT /* ", " */ 1"), ("x",)),
        ):
            with self.assertRaises(ValueError):
                render_sql(bad)

        with self.assertRaises(ValueError):
            render_sql(template_from_parts(("SELECT ", ""), (1,)), placeholder="$$")
        with self.assertRaises(TypeError):
            render_sql("SELECT * FROM users WHERE name = 'alice'")

        # Live SQLite check
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
            conn.executemany("INSERT INTO users VALUES (?, ?)", [(1, "alice"), (2, "bob")])
            self.assertEqual(conn.execute(sql, params).fetchall(), [])
            legit_q, legit_p = render_sql(
                template_from_parts(("SELECT name FROM users WHERE name = ", ""), ("alice",))
            )
            self.assertEqual(conn.execute(legit_q, legit_p).fetchall(), [("alice",)])
        finally:
            conn.close()

    def test_tstrings_demo_all_pass(self) -> None:
        res = run_tstrings_demo(throughput_iters=200)
        self.assertTrue(res["all_checks_passed"], f"Failed demo cases: {res}")


class TestBenchmarksAndReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.quick_report = run_all_benchmarks(quick=True)

    def test_report_verification_flags_and_schema(self) -> None:
        r = self.quick_report
        self.assertEqual(r["schema"], SCHEMA_VERSION)
        for key, passed in r["verification"].items():
            self.assertTrue(passed, f"Verification check failed: {key}")

    def test_concurrency_checksums_match(self) -> None:
        probe = run_probe()
        res = bench_concurrency(probe, workers=2, tasks=2, iterations_per_task=40_000)
        self.assertTrue(res["all_verified"])
        checksums = {m["checksum"] for m in res["modes"] if m["available"]}
        self.assertEqual(len(checksums), 1)

    def test_data_models_slots_smaller_and_restores_tracemalloc(self) -> None:
        self.assertFalse(tracemalloc.is_tracing())
        probe = run_probe()
        res = bench_data_models(probe, record_count=4_000)
        self.assertFalse(tracemalloc.is_tracing())
        self.assertTrue(res["slots_smaller_than_dict"])

        by_name = {m["model"]: m for m in res["models"]}
        self.assertLess(by_name["slots_class"]["retained_bytes"], by_name["dict"]["retained_bytes"])
        self.assertLess(by_name["namedtuple"]["retained_bytes"], by_name["dict"]["retained_bytes"])

        # Confirm caller-owned tracemalloc session stays active after benchmark.
        tracemalloc.start()
        try:
            res2 = bench_data_models(probe, record_count=2_000)
            self.assertTrue(tracemalloc.is_tracing())
            self.assertTrue(res2["slots_smaller_than_dict"])
        finally:
            tracemalloc.stop()

    def test_sqlite_integrity_and_temp_cleanup(self) -> None:
        probe = run_probe()
        res = bench_sqlite_journals(probe, txn_count=40, read_count=60)
        self.assertTrue(res["all_integrity_ok"])
        self.assertTrue(res["temp_dir_cleaned"])
        self.assertEqual(len(res["configs"]), 3)
        for cfg in res["configs"]:
            self.assertEqual(cfg["integrity_check"].lower(), "ok")
            self.assertEqual(cfg["row_count"], 40)
            self.assertIn(cfg["journal_mode"], ("DELETE", "WAL"))

    def test_annotations_and_compression_sha256_roundtrip(self) -> None:
        probe = run_probe()
        res = bench_annotations_and_compression(probe, payload_bytes=32_768)
        comp = res["compression"]
        self.assertTrue(comp["all_sha256_verified"])
        codecs = {c["codec"]: c for c in comp["codecs"]}
        for name in ("zlib", "bz2", "lzma"):
            self.assertTrue(codecs[name]["available"])
            self.assertTrue(codecs[name]["sha256_verified"])
            self.assertGreater(codecs[name]["ratio"], 1.0)
        if sys.version_info < (3, 14):
            self.assertFalse(codecs["zstd"]["available"])
            self.assertEqual(codecs["zstd"]["label"], BACKPORT_LABEL)

    def test_renderers_json_markdown_terminal_html(self) -> None:
        r = self.quick_report

        json_text = render_json(r)
        parsed = json.loads(json_text)
        self.assertEqual(parsed["schema"], SCHEMA_VERSION)

        md_text = render_markdown(r)
        self.assertIn(r["probe"]["python_version"], md_text)
        self.assertIn("[COMPAT BACKPORT]" if sys.version_info < (3, 14) else "[NATIVE]", md_text)

        term_text = render_terminal(r)
        term_text.encode("ascii")  # Must remain ASCII-safe for cp1252/minimal consoles.
        self.assertIn("Verification Gate: PASS", term_text)

        html_text = render_html_report(r)
        self.assertTrue(html_text.startswith("<!DOCTYPE html>"))
        self.assertIn(CSP_POLICY, html_text)
        self.assertIn("connect-src 'none'", html_text)
        self.assertNotIn("http://", html_text.lower())
        self.assertNotIn("https://", html_text.lower())
        self.assertNotIn("url(", html_text.lower())
        self.assertIn(r["probe"]["python_version"], html_text)

        checker = _TagBalanceChecker()
        checker.feed(html_text)
        self.assertEqual(checker.stack, [], f"Unclosed HTML tags: {checker.stack}")
        self.assertEqual(checker.external_refs, [], f"External URLs found: {checker.external_refs}")
        self.assertGreaterEqual(checker.svg_count, 4)
        self.assertEqual(checker.csp_values, [CSP_POLICY])

    def test_html_report_escapes_injected_metadata(self) -> None:
        poisoned = copy.deepcopy(self.quick_report)
        poisoned["probe"]["platform"] = '<script>alert("xss")</script>'
        poisoned["benchmarks"]["concurrency"]["interpretation"] = '"><img src=x onerror=alert(1)>'
        html_out = render_html_report(poisoned)
        self.assertNotIn('<script>alert("xss")</script>', html_out)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_out)
        self.assertNotIn("<img src=x onerror=alert(1)>", html_out)


class TestCLISubprocess(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "py314_showcase", *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_cli_probe(self) -> None:
        proc = self._run_cli("probe")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Runtime Capability Probe", proc.stdout)

    def test_cli_demo_tstrings(self) -> None:
        proc = self._run_cli("demo-tstrings", "--iters", "100")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("[PASS] data_context_script_tag", proc.stdout)
        self.assertIn("[PASS] sqli_tautology_neutralized", proc.stdout)

    def test_cli_run_quick_outputs_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="py314_cli_") as tmpdir:
            json_p = pathlib.Path(tmpdir) / "nested" / "report.json"
            md_p = pathlib.Path(tmpdir) / "nested" / "report.md"
            html_p = pathlib.Path(tmpdir) / "nested" / "report.html"
            proc = self._run_cli(
                "run",
                "--quick",
                "--quiet",
                "--json",
                str(json_p),
                "--md",
                str(md_p),
                "--html",
                str(html_p),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json_p.exists() and json_p.stat().st_size > 100)
            self.assertTrue(md_p.exists() and md_p.stat().st_size > 100)
            self.assertTrue(html_p.exists() and html_p.stat().st_size > 1000)
            loaded = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(loaded["schema"], SCHEMA_VERSION)

    def test_cli_invalid_subcommand_fails(self) -> None:
        proc = self._run_cli("does-not-exist")
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
