# Upgrade Audit — `Claude-s-Python-3.14-Showcase`

> **Reviewer Scope:** Full 3-Round Ringer upgrade for Aaron Blevens (`ablevens76`).  
> **Local Execution Runtime:** `CPython 3.9.6` (64-bit, `Windows-10-10.0.19045-SP0`, 16 CPUs, SQLite `3.35.5`, GIL `enabled (pre-3.13)`).

---

## Pre-Upgrade Forensic Reality

- **Original repository contents:** Single 31-byte `README.md` containing only `# Claude-s-Python-3.14-Showcase` (no newline, no source code, no tests, no CI, no license).
- **Risk identified:** Any showcase claiming "Python 3.14 features" while running on Python 3.9–3.13 risks fabricating fake behavior or crashing on missing stdlib modules (`annotationlib`, `string.templatelib`, `compression.zstd`, `sys._is_gil_enabled()`, `dataclass(slots=True)`).
- **Design rule enforced:** Every capability and benchmark performs **real runtime detection** and explicitly emits **`[NATIVE]`** vs **`[COMPAT BACKPORT]`**. Pre-3.14 interpreters never claim 3.14 features are native and never fabricate `zstd` metrics.

---

## Round 1 — Core Architecture & First Implementation

Built the zero-dependency pure Python 3.9+ package (`py314_showcase/`), packaging, assets, tests, and CI:

- `py314_showcase/probe.py` — Runtime capability probe with `safe_find_spec()` (preventing `ModuleNotFoundError: __path__ attribute not found on 'string'` on pre-3.14 interpreters when probing dotted stdlib names like `string.templatelib`), GIL / `Py_GIL_DISABLED` detection, safe `compile()` checks for PEP 695 & PEP 634 syntax, `inspect.signature` check for `dataclass(slots=...)`, and 9 probed capabilities.
- `py314_showcase/tstrings.py` — PEP 750 native `string.templatelib` binding on 3.14+ with faithful immutable `CompatTemplate` / `CompatInterpolation` backport on 3.9–3.13; security-hardened `render_html()` (context-aware HTML5 lexical scanner + URL scheme sanitizer) and `render_sql()` (strict parameterization + SQL lexical scanner + live in-memory `sqlite3` verification).
- `py314_showcase/benchmarks.py` — 5 deterministic, verified benchmarks:
  1. PEP 703 Free-Threading & Concurrency (pure-Python GIL-holding mixing loop across `single_thread`, `ThreadPoolExecutor`, `ProcessPoolExecutor`).
  2. PEP 750 Safe Template Strings & Injection-Proof Escaping (7 HTML + 5 SQL checks + ops/sec throughput).
  3. Data Model Memory & Throughput (`tracemalloc`, shared 16-tuple pool isolating container overhead across `dict`, plain `class`, `@dataclass`, `__slots__`, `@dataclass(slots=True)` on 3.10+, `NamedTuple`).
  4. SQLite WAL vs Rollback Journal (`DELETE (sync=FULL)`, `WAL (sync=FULL)`, `WAL (sync=NORMAL)` with `PRAGMA integrity_check`, pre-checkpoint byte footprint, and verified temp cleanup).
  5. PEP 649 Deferred Annotations & PEP 784 Compression (`zlib`, `bz2`, `lzma`, plus native `zstd` on 3.14+ only; SHA-256 round-trip verified).
- `py314_showcase/report.py` — Strict RFC-8259 JSON (`py314.showcase/v1`, `allow_nan=False`), ASCII-safe terminal renderer, GFM Markdown renderer, and zero-CDN dark-mode standalone HTML report with inline SVG charts and strict CSP (`default-src 'none'; connect-src 'none'`).
- `py314_showcase/__main__.py` — CLI (`probe`, `demo-tstrings`, `run [--quick] [--json] [--md] [--html] [--quiet]`).
- `pyproject.toml`, `LICENSE` (MIT), `.gitignore`, `.github/workflows/ci.yml`, `docs/assets/banner.svg`, `docs/assets/favicon.svg`, and `tests/test_showcase.py`.

---

## Critique 1 — Adversarial Multi-Perspective Findings

Running Round 1 tests (`20 tests`) immediately surfaced **2 real bugs**, and multi-perspective adversarial review identified **5 additional hardening items**:

| Severity | Perspective | Finding |
| --- | --- | --- |
| **High** | Python 3.9 Compatibility | `Path.write_text(..., newline="\n")` in `__main__.py` crashed on Python 3.9 (`TypeError: unexpected keyword argument 'newline'`, added in Python 3.10). |
| **High** | AppSec / CWE-79 | `_HtmlContextScanner.feed()` stayed in `DATA` when a static chunk ended directly on `<` (e.g., `template_from_parts(("<", ">hi</p>"), ("p",))`), permitting dynamic tag-name injection! |
| **High** | AppSec / CWE-79 | `style` and `srcdoc` attributes were not fail-closed; `<iframe srcdoc="...">` re-parses HTML entities as markup, enabling script execution even after escaping. |
| **Medium** | AppSec / CWE-79 | Split-interpolation URL scheme smuggling (`<a href="{a}{b}">` with `a="java"`, `b="script:alert(1)"`) could bypass single-chunk prefix inspection. |
| **Medium** | Benchmarking PhD | Cold CPU frequency-scaling caused `ThreadPool (4 threads)` to measure `1.08x` vs `Single-Thread` on a GIL-enabled build; needed warmup + explicit turbo/scheduler jitter note. |
| **Medium** | DB Engineering | `sqlite_wal` `integrity_ok` did not assert that `PRAGMA journal_mode` matched the requested mode (`DELETE` / `WAL`). |
| **Low** | Reporting UX | On Python 3.14+, the PEP 649 HTML report callout should display `pep649_forwardref_format` when present rather than only PEP 563 fallback annotations. |

---

## Round 2 — Fixes & Hardening Verification

1. Replaced `Path.write_text(..., newline="\n")` with `with dest.open("w", encoding="utf-8", newline="\n")` in `py314_showcase/__main__.py`.
2. Fixed trailing `<` boundary detection in `_HtmlContextScanner.feed()` so `<` at end-of-chunk transitions immediately to `TAG_NAME` (fail-closed `ValueError`).
3. Added `_BLOCKED_ATTRS = frozenset({"style", "srcdoc"})` alongside `on*` event handler blocking.
4. Added capped `attr_value_buffer` prefix tracking (64 chars) in `_HtmlContextScanner` to block split-interpolation URL scheme smuggling (`<a href="java" + "script:alert(1)">`).
5. Added a tiny deterministic warmup loop before timing concurrency and explicit CPU turbo/scheduler jitter interpretation text when `thread_speedup > 1.0` under an active GIL.
6. Added `actual_journal == journal_mode.upper()` verification inside `integrity_ok` in `benchmarks.py`.
7. Updated `report.py` to prefer `pep649_forwardref_format` when available on Python 3.14+.
8. Expanded `tests/test_showcase.py` with tests covering `</` & `<` tag boundaries, `style`, `srcdoc`, split-scheme URL smuggling, journal-mode verification, and zero `url(` references in HTML output.

### Round 2 Verification Snapshot (CPython 3.9.6, Windows 10)

- `python -m py_compile ...` — **Exit 0**
- `python -m unittest discover -s tests -v` — **20/20 tests OK**
- `python -m py314_showcase probe` — **0 `[NATIVE]` / 9 `[COMPAT BACKPORT]`** (honest!)
- `python -m py314_showcase demo-tstrings` — **7/7 HTML + 5/5 SQL PASS**
- `python -m py314_showcase run --quick --html docs/report.html` — **Exit 0, all 5 verification gates PASS, 1,413.0 ms total**

Measured headline numbers from `docs/report.html` (`--quick`, CPython 3.9.6):
- **Concurrency:** Single `263.77 ms` (`1.00x`) | ThreadPool(4) `240.27 ms` (`1.10x`, jitter) | ProcessPool(4) `280.39 ms` (`0.94x`, cold Windows spawn overhead) — checksum `0xd05e1d3b` matched across all 3.
- **Data Models (N=12,000):** `dict` `241.08 B/rec` | `class` `161.09 B/rec` (`-33.2%`) | `@dataclass` `161.09 B/rec` (`-33.2%`) | `NamedTuple` `97.11 B/rec` (`-59.7%`) | `__slots__` `81.09 B/rec` (`-66.4%`) | `@dataclass(slots=True)` honestly skipped on 3.9.
- **SQLite (120 txns, SQLite 3.35.5):** `DELETE (FULL)` `404.5 txn/s` (`32,768 B`) | `WAL (FULL)` `1,989.1 txn/s` (`1,079,256 B` pre-checkpoint) | `WAL (NORMAL)` `28,905.9 txn/s` (`1,079,256 B` pre-checkpoint) — all `integrity_check = ok`.
- **Compression (131,072 B telemetry):** `zlib` `8.00x` (`97.0 MB/s`) | `bz2` `11.76x` (`13.2 MB/s`) | `lzma` `8.81x` (`17.4 MB/s`) | `zstd` honestly unavailable on 3.9.6 — all SHA-256 verified.

---

## Round 3 — Coordinator Review Handoff

- **No GitHub pushes performed.** All changes remain cleanly on disk in `Claude-s-Python-3.14-Showcase`.
- **Items for Coordinator to verify in CI / PR #1:**
  1. Confirm GitHub Actions matrix (`3.9`, `3.12`, `3.13`) passes green — especially `dataclass(slots=True)` active path on 3.12/3.13 and `inspect.get_annotations` path on 3.12/3.13 (which could not be executed locally on 3.9.6).
  2. When Python 3.14 / 3.14t runners are available, test native `string.templatelib`, `annotationlib`, `compression.zstd`, and `sys._is_gil_enabled() == False` code paths directly.
  3. Consider publishing `docs/report.html` snapshot or attaching CI HTML artifact if desired.
