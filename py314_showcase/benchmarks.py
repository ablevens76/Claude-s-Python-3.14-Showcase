"""Real runnable benchmarks and feature probes for Python 3.9-3.14+.

All workloads are deterministic, zero-dependency, honest about GIL and
version-gated behavior, and verify correctness (checksums, integrity checks,
SHA-256 round-trips) alongside timing and memory measurements.
"""

from __future__ import annotations

import bz2
import dataclasses
import gc
import hashlib
import inspect
import lzma
import os
import pathlib
import sqlite3
import tempfile
import time
import tracemalloc
import zlib
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from . import __version__
from .probe import (
    BACKPORT_LABEL,
    NATIVE_LABEL,
    RuntimeProbe,
    mode_label,
    mode_name,
    run_probe,
    safe_find_spec,
)
from .tstrings import run_tstrings_demo

SCHEMA_VERSION = "py314.showcase/v1"


# ---------------------------------------------------------------------------
# 1. PEP 703 Free-Threading & Concurrency Readiness
# ---------------------------------------------------------------------------


def _cpu_work_task(args: Tuple[int, int]) -> int:
    """Pure-Python CPU-bound mixing loop that holds the GIL on pre-3.13/GIL builds.

    Intentionally avoids C extensions like ``hashlib.sha256`` (which release
    the GIL for large buffers) so GIL contention is measured honestly.
    """
    seed, iterations = args
    x = (seed + 0x9E3779B9) & 0xFFFFFFFF
    acc = 0
    for _ in range(iterations):
        x = ((x * 1664525) + 1013904223) & 0xFFFFFFFF
        x ^= (x >> 15)
        acc = (acc + x) & 0xFFFFFFFF
    return acc


def bench_concurrency(
    probe: RuntimeProbe,
    *,
    workers: Optional[int] = None,
    tasks: Optional[int] = None,
    iterations_per_task: int = 450_000,
) -> Dict[str, Any]:
    """Compare single-thread, ThreadPoolExecutor, and ProcessPoolExecutor."""
    chosen_workers = max(2, min(4, probe.cpu_count)) if workers is None else max(1, int(workers))
    chosen_tasks = chosen_workers if tasks is None else max(chosen_workers, int(tasks))
    iters = max(10_000, int(iterations_per_task))
    payload = [(idx + 1, iters) for idx in range(chosen_tasks)]

    # Tiny deterministic warmup to reduce cold CPU frequency-scaling bias.
    _ = _cpu_work_task((0, 10_000))

    # Single-thread baseline.
    t0 = time.perf_counter()
    single_results = [_cpu_work_task(item) for item in payload]
    single_ms = (time.perf_counter() - t0) * 1000.0
    expected_checksum = sum(single_results) & 0xFFFFFFFF

    # ThreadPoolExecutor.
    t1 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=chosen_workers) as pool:
        thread_results = list(pool.map(_cpu_work_task, payload))
    thread_ms = (time.perf_counter() - t1) * 1000.0
    thread_checksum = sum(thread_results) & 0xFFFFFFFF

    # ProcessPoolExecutor (with graceful sandbox guard).
    process_entry: Dict[str, Any]
    try:
        t2 = time.perf_counter()
        with ProcessPoolExecutor(max_workers=chosen_workers) as pool:
            proc_results = list(pool.map(_cpu_work_task, payload))
        proc_ms = (time.perf_counter() - t2) * 1000.0
        proc_checksum = sum(proc_results) & 0xFFFFFFFF
        proc_speedup = single_ms / max(proc_ms, 1e-6)
        process_entry = {
            "executor": "process_pool",
            "display_name": f"ProcessPool ({chosen_workers} procs)",
            "available": True,
            "wall_ms": round(proc_ms, 2),
            "speedup_vs_single": round(proc_speedup, 3),
            "efficiency_pct": round((proc_speedup / chosen_workers) * 100.0, 1),
            "checksum": f"0x{proc_checksum:08x}",
            "verified": (proc_checksum == expected_checksum),
        }
    except (OSError, PermissionError, RuntimeError) as exc:
        process_entry = {
            "executor": "process_pool",
            "display_name": f"ProcessPool ({chosen_workers} procs)",
            "available": False,
            "wall_ms": None,
            "speedup_vs_single": None,
            "efficiency_pct": None,
            "checksum": None,
            "verified": False,
            "error": f"{type(exc).__name__}: {exc}",
        }

    thread_speedup = single_ms / max(thread_ms, 1e-6)
    is_free_threaded_active = not probe.gil_enabled

    if is_free_threaded_active:
        interpretation = (
            f"Free-threaded runtime active ({probe.gil_status}): ThreadPoolExecutor can "
            f"scale pure-Python bytecode across {chosen_workers} cores without GIL serialization "
            f"(measured {thread_speedup:.2f}x)."
        )
    else:
        proc_clause = (
            f"ProcessPoolExecutor measured {process_entry['speedup_vs_single']:.2f}x "
            "(includes cold interpreter spawn + IPC overhead, especially notable on Windows)."
            if process_entry["available"] and process_entry["speedup_vs_single"] is not None
            else "ProcessPoolExecutor was unavailable in this environment."
        )
        jitter_note = (
            " (values near 1.0x reflect normal CPU turbo/scheduler jitter, not parallel GIL-free scaling)"
            if thread_speedup > 1.0
            else ""
        )
        interpretation = (
            f"GIL active ({probe.gil_status}): ThreadPoolExecutor measured {thread_speedup:.2f}x "
            f"on pure-Python bytecode due to GIL contention and context-switch overhead{jitter_note}. "
            + proc_clause
        )

    modes = [
        {
            "executor": "single_thread",
            "display_name": "Single-Thread",
            "available": True,
            "wall_ms": round(single_ms, 2),
            "speedup_vs_single": 1.0,
            "efficiency_pct": 100.0,
            "checksum": f"0x{expected_checksum:08x}",
            "verified": True,
        },
        {
            "executor": "thread_pool",
            "display_name": f"ThreadPool ({chosen_workers} threads)",
            "available": True,
            "wall_ms": round(thread_ms, 2),
            "speedup_vs_single": round(thread_speedup, 3),
            "efficiency_pct": round((thread_speedup / chosen_workers) * 100.0, 1),
            "checksum": f"0x{thread_checksum:08x}",
            "verified": (thread_checksum == expected_checksum),
        },
        process_entry,
    ]

    all_verified = all(item["verified"] for item in modes if item["available"])

    return {
        "id": "pep703_concurrency",
        "title": "PEP 703 Free-Threading & Concurrency Readiness",
        "pep": "PEP 703",
        "available_native": is_free_threaded_active,
        "mode": mode_name(is_free_threaded_active),
        "label": mode_label(is_free_threaded_active),
        "gil_enabled": probe.gil_enabled,
        "free_threaded_build": probe.free_threaded_build,
        "gil_status": probe.gil_status,
        "workers": chosen_workers,
        "tasks": chosen_tasks,
        "iterations_per_task": iters,
        "expected_checksum": f"0x{expected_checksum:08x}",
        "all_verified": all_verified,
        "modes": modes,
        "interpretation": interpretation,
        "spawn_overhead_note": (
            "ProcessPoolExecutor wall time includes fresh worker interpreter startup "
            "(cold start). On Windows/macOS 'spawn' start method, short CPU tasks can "
            "appear slower than single-thread until per-task work amortizes spawn cost."
        ),
    }


# ---------------------------------------------------------------------------
# 3. Data Model Memory & Throughput (tracemalloc)
# ---------------------------------------------------------------------------


class _PlainRecord:
    def __init__(self, record_id: int, name: str, score: float, active: bool, tag: str) -> None:
        self.record_id = record_id
        self.name = name
        self.score = score
        self.active = active
        self.tag = tag


@dataclass
class _DataclassRecord:
    record_id: int
    name: str
    score: float
    active: bool
    tag: str


class _SlotsRecord:
    __slots__ = ("record_id", "name", "score", "active", "tag")

    def __init__(self, record_id: int, name: str, score: float, active: bool, tag: str) -> None:
        self.record_id = record_id
        self.name = name
        self.score = score
        self.active = active
        self.tag = tag


class _NamedTupleRecord(NamedTuple):
    record_id: int
    name: str
    score: float
    active: bool
    tag: str


_HAS_DATACLASS_SLOTS = "slots" in inspect.signature(dataclasses.dataclass).parameters
_DataclassSlotsRecord: Optional[type] = None
if _HAS_DATACLASS_SLOTS:  # pragma: no cover - active on Python 3.10+
    _DataclassSlotsRecord = dataclasses.dataclass(slots=True)(
        type(
            "_DataclassSlotsRecord",
            (),
            {
                "__annotations__": {
                    "record_id": int,
                    "name": str,
                    "score": float,
                    "active": bool,
                    "tag": str,
                }
            },
        )
    )


def _measure_model(
    name: str,
    display_name: str,
    builder: Callable[[Tuple[Any, Any, Any, Any, Any]], Any],
    pool: List[Tuple[int, str, float, bool, str]],
    count: int,
    *,
    is_native: bool = True,
    note: str = "",
) -> Dict[str, Any]:
    pool_len = len(pool)
    gc.collect()
    was_tracing = tracemalloc.is_tracing()
    if was_tracing:
        baseline_cur, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
    else:
        tracemalloc.start()
        baseline_cur = 0

    container: List[Any] = []
    try:
        t0 = time.perf_counter()
        container = [builder(pool[i % pool_len]) for i in range(count)]
        wall_ms = (time.perf_counter() - t0) * 1000.0
        cur_bytes, peak_bytes = tracemalloc.get_traced_memory()
        retained = max(0, cur_bytes - baseline_cur)
        peak = max(retained, peak_bytes - baseline_cur)
    finally:
        # Hold length check before releasing so optimizer cannot skip work.
        checksum_len = len(container)
        del container
        if not was_tracing:
            tracemalloc.stop()
        gc.collect()

    return {
        "model": name,
        "display_name": display_name,
        "available": True,
        "mode": mode_name(is_native),
        "label": mode_label(is_native),
        "count": checksum_len,
        "retained_bytes": retained,
        "peak_bytes": peak,
        "bytes_per_record": round(retained / max(1, checksum_len), 2),
        "wall_ms": round(wall_ms, 2),
        "records_per_sec": round(checksum_len / max(wall_ms / 1000.0, 1e-9), 0),
        "note": note,
    }


def bench_data_models(probe: RuntimeProbe, *, record_count: int = 30_000) -> Dict[str, Any]:
    """Measure retained container memory & creation throughput with tracemalloc."""
    count = max(1_000, int(record_count))
    # Pre-allocated shared field pool isolates per-record container overhead
    # from string buffer allocation or interning effects.
    pool = [
        (1000 + i, f"sensor_node_{i:02d}", 98.5 - (i * 0.75), (i % 2 == 0), f"zone_{i % 4}")
        for i in range(16)
    ]

    entries: List[Dict[str, Any]] = [
        _measure_model(
            "dict",
            "dict",
            lambda r: {"record_id": r[0], "name": r[1], "score": r[2], "active": r[3], "tag": r[4]},
            pool,
            count,
            note="Hash-table mapping per record (highest container overhead).",
        ),
        _measure_model(
            "plain_class",
            "class (__dict__)",
            lambda r: _PlainRecord(r[0], r[1], r[2], r[3], r[4]),
            pool,
            count,
            note="Instance header + per-instance __dict__ hash table.",
        ),
        _measure_model(
            "dataclass",
            "@dataclass",
            lambda r: _DataclassRecord(r[0], r[1], r[2], r[3], r[4]),
            pool,
            count,
            note="Standard dataclass with __dict__ (slots=False).",
        ),
        _measure_model(
            "slots_class",
            "class (__slots__)",
            lambda r: _SlotsRecord(r[0], r[1], r[2], r[3], r[4]),
            pool,
            count,
            note="Fixed C-level descriptor offsets; eliminates per-instance __dict__.",
        ),
    ]

    if _HAS_DATACLASS_SLOTS and _DataclassSlotsRecord is not None:  # pragma: no cover
        dc_slots_cls = _DataclassSlotsRecord
        entries.append(
            _measure_model(
                "dataclass_slots",
                "@dataclass(slots=True)",
                lambda r: dc_slots_cls(r[0], r[1], r[2], r[3], r[4]),
                pool,
                count,
                is_native=True,
                note="Native Python 3.10+ slotted dataclass.",
            )
        )
    else:
        entries.append(
            {
                "model": "dataclass_slots",
                "display_name": "@dataclass(slots=True)",
                "available": False,
                "mode": mode_name(False),
                "label": mode_label(False),
                "count": 0,
                "retained_bytes": None,
                "peak_bytes": None,
                "bytes_per_record": None,
                "wall_ms": None,
                "records_per_sec": None,
                "note": (
                    f"Unavailable on Python {probe.python_version}; dataclass(slots=True) "
                    "was added in Python 3.10. Manual __slots__ class is measured above."
                ),
            }
        )

    entries.append(
        _measure_model(
            "namedtuple",
            "NamedTuple",
            lambda r: _NamedTupleRecord(r[0], r[1], r[2], r[3], r[4]),
            pool,
            count,
            note="Immutable tuple-backed floor (no mutability).",
        )
    )

    dict_bytes = entries[0]["retained_bytes"] or 1
    for item in entries:
        if item["available"] and item["retained_bytes"] is not None:
            item["savings_vs_dict_pct"] = round((1.0 - (item["retained_bytes"] / dict_bytes)) * 100.0, 1)
        else:
            item["savings_vs_dict_pct"] = None

    slots_entry = next(e for e in entries if e["model"] == "slots_class")
    slots_smaller_than_dict = bool(
        slots_entry["retained_bytes"] is not None and slots_entry["retained_bytes"] < dict_bytes
    )

    return {
        "id": "datamodel_memory",
        "title": "Data Model Memory & Throughput (tracemalloc)",
        "pep": "Python Data Model",
        "available_native": _HAS_DATACLASS_SLOTS,
        "mode": mode_name(_HAS_DATACLASS_SLOTS),
        "label": mode_label(_HAS_DATACLASS_SLOTS),
        "record_count": count,
        "fields_per_record": 5,
        "slots_smaller_than_dict": slots_smaller_than_dict,
        "models": entries,
        "methodology": (
            "Field values are drawn from a pre-allocated 16-tuple pool outside measurement "
            "so tracemalloc isolates container + list-pointer overhead rather than string buffers."
        ),
    }


# ---------------------------------------------------------------------------
# 4. SQLite WAL vs Rollback Journal Throughput
# ---------------------------------------------------------------------------


def _run_single_sqlite_mode(
    db_path: pathlib.Path,
    *,
    journal_mode: str,
    sync_mode: str,
    txn_count: int,
    read_count: int,
    durability_note: str,
) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        actual_journal = conn.execute(f"PRAGMA journal_mode={journal_mode}").fetchone()[0].upper()
        conn.execute(f"PRAGMA synchronous={sync_mode}")
        conn.execute(
            "CREATE TABLE events ("
            "id INTEGER PRIMARY KEY, "
            "stream TEXT NOT NULL, "
            "payload TEXT NOT NULL, "
            "seq INTEGER NOT NULL"
            ")"
        )
        conn.execute("CREATE INDEX idx_events_stream ON events(stream)")

        payload_blob = "evt:" + ("0123456789abcdef" * 8)
        t_write = time.perf_counter()
        for idx in range(txn_count):
            conn.execute("BEGIN")
            conn.execute(
                "INSERT INTO events (id, stream, payload, seq) VALUES (?, ?, ?, ?)",
                (idx + 1, f"s{idx % 8}", payload_blob, idx * 3),
            )
            conn.execute("COMMIT")
        write_ms = (time.perf_counter() - t_write) * 1000.0

        t_read = time.perf_counter()
        checksum = 0
        for idx in range(read_count):
            target_id = ((idx * 37) % txn_count) + 1
            row = conn.execute("SELECT seq FROM events WHERE id = ?", (target_id,)).fetchone()
            if row is not None:
                checksum += int(row[0])
        read_ms = (time.perf_counter() - t_read) * 1000.0

        row_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])

        # Capture total file footprint before WAL checkpoint.
        total_bytes = 0
        for suffix in ("", "-wal", "-shm", "-journal"):
            candidate = pathlib.Path(str(db_path) + suffix)
            if candidate.exists():
                total_bytes += candidate.stat().st_size

        if actual_journal == "WAL":
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()

    return {
        "config_id": f"{journal_mode.lower()}_{sync_mode.lower()}",
        "display_name": f"{journal_mode} (sync={sync_mode})",
        "journal_mode": actual_journal,
        "synchronous": sync_mode,
        "durability_note": durability_note,
        "txn_count": txn_count,
        "write_ms": round(write_ms, 2),
        "txns_per_sec": round(txn_count / max(write_ms / 1000.0, 1e-9), 1),
        "read_queries": read_count,
        "read_ms": round(read_ms, 2),
        "reads_per_sec": round(read_count / max(read_ms / 1000.0, 1e-9), 1),
        "read_checksum": checksum,
        "row_count": row_count,
        "db_bytes_pre_checkpoint": total_bytes,
        "integrity_check": integrity,
        "integrity_ok": (
            integrity.lower() == "ok"
            and row_count == txn_count
            and actual_journal == journal_mode.upper()
        ),
    }


def bench_sqlite_journals(
    probe: RuntimeProbe,
    *,
    txn_count: int = 250,
    read_count: int = 400,
) -> Dict[str, Any]:
    """Benchmark SQLite DELETE vs WAL rollback journals with matched durability."""
    txns = max(25, int(txn_count))
    reads = max(50, int(read_count))
    configs = [
        ("DELETE", "FULL", "Crash-safe & power-loss safe (classic rollback journal default)."),
        ("WAL", "FULL", "Apples-to-apples power-loss safe WAL comparison (fsync per commit)."),
        ("WAL", "NORMAL", "App-crash safe; may lose last commit on OS power loss (higher throughput)."),
    ]

    tmpdir_path = ""
    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="py314_sqlite_") as tmpdir:
        tmpdir_path = tmpdir
        for journal_mode, sync_mode, note in configs:
            db_file = pathlib.Path(tmpdir) / f"bench_{journal_mode.lower()}_{sync_mode.lower()}.sqlite3"
            results.append(
                _run_single_sqlite_mode(
                    db_file,
                    journal_mode=journal_mode,
                    sync_mode=sync_mode,
                    txn_count=txns,
                    read_count=reads,
                    durability_note=note,
                )
            )

    temp_cleaned = not pathlib.Path(tmpdir_path).exists()
    checksums = {item["read_checksum"] for item in results}
    all_ok = all(item["integrity_ok"] for item in results) and len(checksums) == 1 and temp_cleaned

    return {
        "id": "sqlite_wal",
        "title": "SQLite WAL vs Rollback Journal Throughput",
        "pep": "stdlib sqlite3",
        "available_native": True,
        "mode": mode_name(True),
        "label": mode_label(True),
        "sqlite_version": probe.sqlite_version,
        "txn_count": txns,
        "read_count": reads,
        "all_integrity_ok": all_ok,
        "temp_dir_cleaned": temp_cleaned,
        "configs": results,
        "methodology": (
            "Includes both WAL(sync=FULL) for an apples-to-apples fsync comparison against "
            "DELETE(sync=FULL) and WAL(sync=NORMAL) to illustrate the real durability/throughput trade-off."
        ),
    }


# ---------------------------------------------------------------------------
# 5. PEP 649 Deferred Annotations & PEP 784 Compression Probe
# ---------------------------------------------------------------------------


def _pep563_sample(node: _UnresolvedForwardRef, limit: int = 1) -> _UnresolvedForwardRef:  # type: ignore[name-defined]
    return node


def _build_telemetry_payload(target_bytes: int) -> bytes:
    """Generate a deterministic, realistic JSON-lines telemetry payload."""
    lines: List[str] = []
    size = 0
    idx = 0
    services = ("auth-api", "ingest", "worker", "billing", "edge-proxy")
    levels = ("INFO", "INFO", "INFO", "WARN", "ERROR")
    while size < target_bytes:
        svc = services[idx % len(services)]
        lvl = levels[(idx * 7) % len(levels)]
        lat = round(4.2 + ((idx * 13) % 247) * 0.37, 2)
        req_id = f"{(idx * 2654435761) & 0xFFFFFFFF:08x}-{(idx * 40503) & 0xFFFF:04x}"
        line = (
            f'{{"ts":"2026-12-28T04:{(idx // 60) % 60:02d}:{idx % 60:02d}Z",'
            f'"service":"{svc}","level":"{lvl}","latency_ms":{lat},'
            f'"status":{200 if lvl != "ERROR" else 503},"req":"{req_id}"}}\n'
        )
        lines.append(line)
        size += len(line)
        idx += 1
    return "".join(lines).encode("utf-8")[:target_bytes]


def _probe_annotations(probe: RuntimeProbe) -> Dict[str, Any]:
    has_annotationlib = safe_find_spec("annotationlib") is not None
    sample_raw_ann = dict(_pep563_sample.__annotations__)
    has_inspect_get_ann = hasattr(inspect, "get_annotations")

    if has_annotationlib:  # pragma: no cover - active on Python 3.14+
        import annotationlib  # type: ignore[import-not-found]

        ns: Dict[str, Any] = {}
        # Compile without PEP 563 future import to demonstrate genuine PEP 649.
        exec(
            "def _pep649_live(node: _FutureNode, limit: int = 1) -> _FutureNode:\n"
            "    return node\n",
            ns,
        )
        live_fn = ns["_pep649_live"]
        as_string = annotationlib.get_annotations(live_fn, format=annotationlib.Format.STRING)
        as_forward = annotationlib.get_annotations(live_fn, format=annotationlib.Format.FORWARDREF)
        return {
            "available_native": True,
            "mode": mode_name(True),
            "label": mode_label(True),
            "annotationlib_module": True,
            "inspect_get_annotations": has_inspect_get_ann,
            "pep563_module_annotations": {k: str(v) for k, v in sample_raw_ann.items()},
            "pep649_string_format": {k: str(v) for k, v in as_string.items()},
            "pep649_forwardref_format": {k: repr(v) for k, v in as_forward.items()},
            "note": "Native PEP 649 annotationlib active; tested on a function compiled without PEP 563.",
        }

    if has_inspect_get_ann:  # pragma: no cover - Python 3.10-3.13
        inspected = inspect.get_annotations(_pep563_sample)
        inspect_note = "inspect.get_annotations (3.10+) available"
    else:
        inspected = sample_raw_ann
        inspect_note = "inspect.get_annotations unavailable on Python 3.9; reading __annotations__ directly"

    return {
        "available_native": False,
        "mode": mode_name(False),
        "label": mode_label(False),
        "annotationlib_module": False,
        "inspect_get_annotations": has_inspect_get_ann,
        "pep563_module_annotations": {k: repr(v) for k, v in inspected.items()},
        "all_stringized": all(isinstance(v, str) for v in inspected.values()),
        "note": (
            f"Python {probe.python_version} lacks PEP 649 annotationlib; using PEP 563 "
            f"`from __future__ import annotations` ({inspect_note})."
        ),
    }


def _bench_codec(
    name: str,
    level_label: str,
    payload: bytes,
    raw_sha256: str,
    compress_fn: Callable[[bytes], bytes],
    decompress_fn: Callable[[bytes], bytes],
    *,
    is_native: bool = True,
) -> Dict[str, Any]:
    raw_bytes = len(payload)
    t0 = time.perf_counter()
    compressed = compress_fn(payload)
    compress_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    restored = decompress_fn(compressed)
    decompress_ms = (time.perf_counter() - t1) * 1000.0

    restored_sha256 = hashlib.sha256(restored).hexdigest()
    verified = (restored_sha256 == raw_sha256) and (len(restored) == raw_bytes)
    comp_bytes = len(compressed)
    raw_mb = raw_bytes / (1024.0 * 1024.0)

    return {
        "codec": name,
        "level": level_label,
        "available": True,
        "mode": mode_name(is_native),
        "label": mode_label(is_native),
        "raw_bytes": raw_bytes,
        "compressed_bytes": comp_bytes,
        "ratio": round(raw_bytes / max(1, comp_bytes), 2),
        "savings_pct": round((1.0 - (comp_bytes / max(1, raw_bytes))) * 100.0, 1),
        "compress_ms": round(compress_ms, 2),
        "decompress_ms": round(decompress_ms, 2),
        "compress_mb_s": round(raw_mb / max(compress_ms / 1000.0, 1e-9), 2),
        "decompress_mb_s": round(raw_mb / max(decompress_ms / 1000.0, 1e-9), 2),
        "sha256_verified": verified,
        "sha256_prefix": raw_sha256[:16],
    }


def bench_annotations_and_compression(
    probe: RuntimeProbe,
    *,
    payload_bytes: int = 262_144,
) -> Dict[str, Any]:
    """Probe PEP 649 annotations and benchmark PEP 784 zstd / stdlib fallbacks."""
    annotations_info = _probe_annotations(probe)
    raw_payload = _build_telemetry_payload(max(16_384, int(payload_bytes)))
    raw_sha256 = hashlib.sha256(raw_payload).hexdigest()

    codecs: List[Dict[str, Any]] = [
        _bench_codec(
            "zlib",
            "level=6",
            raw_payload,
            raw_sha256,
            lambda b: zlib.compress(b, level=6),
            zlib.decompress,
            is_native=True,
        ),
        _bench_codec(
            "bz2",
            "level=6",
            raw_payload,
            raw_sha256,
            lambda b: bz2.compress(b, compresslevel=6),
            bz2.decompress,
            is_native=True,
        ),
        _bench_codec(
            "lzma",
            "preset=3",
            raw_payload,
            raw_sha256,
            lambda b: lzma.compress(b, preset=3),
            lzma.decompress,
            is_native=True,
        ),
    ]

    zstd_native = safe_find_spec("compression.zstd") is not None
    if zstd_native:  # pragma: no cover - active on Python 3.14+
        from compression import zstd  # type: ignore[import-not-found]

        codecs.append(
            _bench_codec(
                "zstd",
                "level=3",
                raw_payload,
                raw_sha256,
                lambda b: zstd.compress(b, level=3),
                zstd.decompress,
                is_native=True,
            )
        )
    else:
        codecs.append(
            {
                "codec": "zstd",
                "level": "unavailable",
                "available": False,
                "mode": mode_name(False),
                "label": mode_label(False),
                "raw_bytes": len(raw_payload),
                "compressed_bytes": None,
                "ratio": None,
                "savings_pct": None,
                "compress_ms": None,
                "decompress_ms": None,
                "compress_mb_s": None,
                "decompress_mb_s": None,
                "sha256_verified": None,
                "sha256_prefix": raw_sha256[:16],
                "note": (
                    f"compression.zstd requires Python 3.14+ (PEP 784); not present on "
                    f"Python {probe.python_version}. No synthetic numbers fabricated."
                ),
            }
        )

    all_sha_ok = all(item["sha256_verified"] for item in codecs if item["available"])

    return {
        "id": "pep649_pep784",
        "title": "PEP 649 Deferred Annotations & PEP 784 Compression Probe",
        "pep": "PEP 649 / PEP 784",
        "available_native": bool(annotations_info["available_native"] and zstd_native),
        "mode": mode_name(bool(annotations_info["available_native"] and zstd_native)),
        "label": mode_label(bool(annotations_info["available_native"] and zstd_native)),
        "annotations": annotations_info,
        "compression": {
            "zstd_native": zstd_native,
            "mode": mode_name(zstd_native),
            "label": mode_label(zstd_native),
            "payload_bytes": len(raw_payload),
            "payload_sha256": raw_sha256,
            "all_sha256_verified": all_sha_ok,
            "codecs": codecs,
        },
    }


def run_all_benchmarks(*, quick: bool = False) -> Dict[str, Any]:
    """Execute the capability probe and all 5 benchmarks into a v1 report dict."""
    probe = run_probe()
    profile = "quick" if quick else "full"
    t_start = time.perf_counter()

    if quick:
        conc = bench_concurrency(probe, iterations_per_task=260_000)
        tstr = run_tstrings_demo(throughput_iters=1_500)
        models = bench_data_models(probe, record_count=12_000)
        sqlite_res = bench_sqlite_journals(probe, txn_count=120, read_count=200)
        ann_comp = bench_annotations_and_compression(probe, payload_bytes=131_072)
    else:
        conc = bench_concurrency(probe, iterations_per_task=650_000)
        tstr = run_tstrings_demo(throughput_iters=5_000)
        models = bench_data_models(probe, record_count=40_000)
        sqlite_res = bench_sqlite_journals(probe, txn_count=300, read_count=500)
        ann_comp = bench_annotations_and_compression(probe, payload_bytes=262_144)

    total_ms = (time.perf_counter() - t_start) * 1000.0

    return {
        "schema": SCHEMA_VERSION,
        "tool": "py314_showcase",
        "tool_version": __version__,
        "profile": profile,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_runtime_ms": round(total_ms, 2),
        "probe": probe.to_dict(),
        "benchmarks": {
            "concurrency": conc,
            "tstrings": tstr,
            "data_models": models,
            "sqlite_wal": sqlite_res,
            "annotations_compression": ann_comp,
        },
        "verification": {
            "concurrency_checksums_ok": conc["all_verified"],
            "tstrings_security_ok": tstr["all_checks_passed"],
            "slots_smaller_than_dict": models["slots_smaller_than_dict"],
            "sqlite_integrity_and_cleanup_ok": sqlite_res["all_integrity_ok"],
            "compression_sha256_ok": ann_comp["compression"]["all_sha256_verified"],
        },
    }
