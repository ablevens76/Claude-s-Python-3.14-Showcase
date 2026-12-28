<p align="center">
  <img src="docs/assets/banner.svg" alt="Claude's Python 3.14 Showcase Banner" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-34d399?style=flat-square"></a>
  <img alt="Python 3.9–3.14+" src="https://img.shields.io/badge/python-3.9%20--%203.14%2B-38bdf8?style=flat-square">
  <img alt="Dependencies: Zero" src="https://img.shields.io/badge/deps-zero%20(stdlib%20only)-10b981?style=flat-square">
  <img alt="Schema: py314.showcase/v1" src="https://img.shields.io/badge/schema-py314.showcase%2Fv1-fbbf24?style=flat-square">
  <img alt="Tests: 20 unittest" src="https://img.shields.io/badge/tests-20%20unittest%20OK-34d399?style=flat-square">
</p>

# Claude's Python 3.14 Showcase

A **zero-dependency, scientifically honest, version-aware Modern Python & 3.14-Readiness Showcase** (`py314_showcase/`). It runs cleanly across **Python 3.9 through 3.14+** using only the Python standard library — probing the live interpreter and running 5 real, correctness-verified benchmarks with terminal, JSON (`py314.showcase/v1`), Markdown, and **zero-CDN standalone HTML + inline SVG** reports.

> **Core Honesty Rule:** Pre-3.14 runtimes never pretend Python 3.14 features are built in.  
> Every runtime capability and benchmark output is explicitly stamped **`[NATIVE]`** or **`[COMPAT BACKPORT]`**. When `compression.zstd` is absent on Python 3.9–3.13, no synthetic zstd numbers are fabricated.

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI (__main__.py)<br/>probe | demo-tstrings | run"] --> PROBE["probe.py<br/>sys.version_info / GIL / safe_find_spec"]
    CLI --> TSTR["tstrings.py<br/>PEP 750 native or compat Template<br/>render_html() / render_sql()"]
    PROBE --> BENCH["benchmarks.py<br/>5 deterministic verified benchmarks"]
    TSTR --> BENCH
    BENCH --> REP["report.py<br/>Terminal | JSON v1 | Markdown | Zero-CDN HTML+SVG"]
    REP --> OUT["docs/report.html<br/>CSP: default-src 'none'; connect-src 'none'"]
```

---

## What It Measures & Demonstrates

| # | Module / Benchmark | What It Proves | `[NATIVE]` Path | `[COMPAT BACKPORT]` Path |
| --- | --- | --- | --- | --- |
| 0 | **Runtime Capability Probe** (`probe.py`) | Detects Python version, pointer width, CPUs, SQLite version, `Py_GIL_DISABLED`, `sys._is_gil_enabled()`, PEP 649, PEP 750, PEP 784, PEP 695, `dataclass(slots=...)`, `match/case`, `tomllib`, and `ExceptionGroup`. | Feature present on live interpreter | Honest fallback description (never crashes on `find_spec("string.templatelib")` on `<3.14`) |
| 1 | **PEP 703 Free-Threading & Concurrency** | Pure-Python CPU-bound mixing loop (deliberately avoids GIL-releasing C extensions like `hashlib`!) comparing `single_thread`, `ThreadPoolExecutor`, and `ProcessPoolExecutor` with checksum verification. | Free-threaded runtime (`gil_enabled == False`) | GIL-enabled build explaining contention, CPU jitter, and Windows spawn overhead |
| 2 | **PEP 750 Safe Template Strings** (`tstrings.py`) | Rejects plain `str` / f-strings with `TypeError`. `render_html()` tracks HTML5 lexical context (blocking `on*`, `style`, `srcdoc`, `<script>`, comments, tag/attr names, and obfuscated/split `javascript:` URLs). `render_sql()` outputs `(sql, params)` and fails closed inside SQL quotes/comments. Verified against live in-memory `sqlite3`. | `string.templatelib` (Python 3.14+) | Immutable `CompatTemplate` / `CompatInterpolation` dataclass backport (3.9–3.13) |
| 3 | **Data Model Memory & Throughput** (`tracemalloc`) | Measures retained bytes/record & allocation speed using a pre-allocated 16-tuple shared field pool (isolating container overhead!) across `dict`, plain `class`, `@dataclass`, `__slots__`, `@dataclass(slots=True)`, and `NamedTuple`. | `@dataclass(slots=True)` (3.10+) | Manual `__slots__` class (honestly skips `dataclass(slots=True)` on 3.9) |
| 4 | **SQLite WAL vs Rollback Journal** | Compares **`DELETE (sync=FULL)`**, **`WAL (sync=FULL)`** (apples-to-apples fsync!), and **`WAL (sync=NORMAL)`** (explicit power-loss trade-off note), verifying `PRAGMA journal_mode`, `PRAGMA integrity_check`, pre-checkpoint file footprint, read checksums, and temp directory cleanup. | stdlib `sqlite3` on all versions | — |
| 5 | **PEP 649 Annotations & PEP 784 Compression** | Inspects deferred annotations (`annotationlib` tested *without* PEP 563 future import on 3.14+, vs PEP 563 stringized fallback on 3.9–3.13) and benchmarks `zlib(6)`, `bz2(6)`, `lzma(3)` (+ native `zstd(3)` on 3.14+) on realistic JSON-lines telemetry with SHA-256 round-trip verification. | `annotationlib` + `compression.zstd` (3.14+) | PEP 563 + stdlib `zlib`/`bz2`/`lzma` (`zstd` explicitly marked unavailable) |

---

## Quickstart

Requires **Python 3.9+** and **zero third-party packages**.

```bash
# Run the live capability probe
python -m py314_showcase probe

# Run the PEP 750 XSS & SQLi defense demo (including live SQLite verification)
python -m py314_showcase demo-tstrings

# Run all 5 benchmarks (fast CI-friendly profile) and write reports
python -m py314_showcase run --quick --json report.json --md report.md --html docs/report.html

# Run the full benchmark profile
python -m py314_showcase run --html docs/report.html

# Run the automated unittest suite
python -m unittest discover -s tests -v
```

Optional editable install to expose the `py314-showcase` console script:

```bash
pip install --no-build-isolation --no-deps -e .
py314-showcase probe
```

---

## Measured Snapshot (`docs/report.html`)

Open [`docs/report.html`](docs/report.html) in any browser — it is **100% standalone**, dark-mode, zero-CDN, zero-JavaScript, uses inline accessible `<svg>` charts, and enforces `Content-Security-Policy: default-src 'none'; connect-src 'none'`.

Recorded on **CPython 3.9.6 (64-bit, Windows 10, 16 CPUs, SQLite 3.35.5, GIL `enabled (pre-3.13)`)** via `--quick` (`1.41s` total, **all 5 verification gates PASS**, `0 [NATIVE] / 9 [COMPAT BACKPORT]`):

- **Concurrency (`0xd05e1d3b` verified):** Single `263.8 ms` (`1.00x`) · ThreadPool(4) `240.3 ms` (`1.10x`, turbo/scheduler jitter under GIL) · ProcessPool(4) `280.4 ms` (`0.94x`, cold Windows spawn cost)
- **PEP 750 Security:** **7/7 HTML XSS checks PASS** (`31,200 ops/s`) · **5/5 SQL SQLi checks PASS** (`91,316 ops/s`)
- **Data Models (N=12,000):** `dict` `241.1 B/rec` · `class` `161.1 B/rec` (`-33.2%`) · `@dataclass` `161.1 B/rec` (`-33.2%`) · `NamedTuple` `97.1 B/rec` (`-59.7%`) · `__slots__` `81.1 B/rec` (`-66.4%`) · `@dataclass(slots=True)` skipped on 3.9
- **SQLite (120 txns):** `DELETE (FULL)` `404.5 txn/s` (`32 KB`) · `WAL (FULL)` `1,989.1 txn/s` (`1.08 MB` pre-checkpoint) · `WAL (NORMAL)` `28,905.9 txn/s` (`1.08 MB` pre-checkpoint) — all `integrity_check = ok`
- **Compression (131,072 B telemetry, SHA-256 OK):** `zlib` `8.00x` (`97.0 MB/s`) · `bz2` `11.76x` (`13.2 MB/s`) · `lzma` `8.81x` (`17.4 MB/s`) · `zstd` unavailable on 3.9.6

See [`docs/UPGRADE_AUDIT.md`](docs/UPGRADE_AUDIT.md) for the complete forensic upgrade log (Round 1 → Critique 1 → Round 2 → Round 3 handoff).

---

## Hidden High-Leverage Uses

1. **Fleet Upgrade Readiness Gate:** Run `python -m py314_showcase probe --json node.json` in CI or container startup checks to audit GIL status, SQLite version, and PEP availability across Python 3.9 → 3.14 migrations.
2. **Reusable Security-Hardened HTML/SQL Template Layer:** Drop `py314_showcase.tstrings` directly into small stdlib web/CLI tools to eliminate accidental f-string XSS and SQLi (`TypeError` on plain `str`, fail-closed on `<script>`, `style`, `srcdoc`, `on*`, split `javascript:` URLs, and quoted SQL placeholders).
3. **Database & Codec Baseline Harness:** Re-run `--json` before and after upgrading Python, SQLite, or storage volumes to produce reproducible, schema-versioned (`py314.showcase/v1`) regression baselines without installing heavy benchmarking frameworks.

---

## Scientific Notes & Limitations

- **Single-machine timings are directional, not universal constants:** Windows `spawn` startup overhead penalizes short `ProcessPoolExecutor` tasks, and CPU turbo/frequency scaling causes short GIL-bound runs to jitter near `1.0x`.
- **SQLite durability trade-off:** `WAL (sync=NORMAL)` is dramatically faster because it omits per-commit `fsync` on the WAL; it is safe across application crashes but can lose the most recent commit on sudden OS/power loss. `WAL (sync=FULL)` is included for an apples-to-apples comparison with `DELETE (sync=FULL)`.
- **Template scanner scope:** `_HtmlContextScanner` covers common HTML5 element, attribute, URL, comment, and raw-text contexts; it is designed as a compact, auditable reference engine rather than a full WHATWG HTML5 DOM parser. Always keep strict CSP headers alongside template escaping.

---

## Credits & License

Built and upgraded for the **`ablevens76`** portfolio by **Aaron Blevens (`ablevens76`)** & **Google Antigravity**.  
Released under the [MIT License](LICENSE).
