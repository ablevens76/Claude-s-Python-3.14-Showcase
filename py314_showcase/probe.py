"""Runtime capability probe for Python 3.9 through 3.14+.

Every check inspects the live interpreter and explicitly labels capabilities
as ``[NATIVE]`` or ``[COMPAT BACKPORT]`` so pre-3.14 runtimes never pretend
that Python 3.14 features are built in.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import inspect
import os
import platform
import sqlite3
import struct
import sys
import sysconfig
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

NATIVE_MODE = "NATIVE"
BACKPORT_MODE = "COMPAT BACKPORT"
NATIVE_LABEL = "[NATIVE]"
BACKPORT_LABEL = "[COMPAT BACKPORT]"


def mode_label(is_native: bool) -> str:
    """Return the canonical human-readable honesty badge."""
    return NATIVE_LABEL if is_native else BACKPORT_LABEL


def mode_name(is_native: bool) -> str:
    """Return the canonical machine-readable mode string."""
    return NATIVE_MODE if is_native else BACKPORT_MODE


def safe_find_spec(module_name: str) -> Optional[object]:
    """Safely probe a possibly dotted module name without crashing on <3.14.

    On Python 3.9-3.13, ``importlib.util.find_spec("string.templatelib")``
    raises ``ModuleNotFoundError`` because ``string`` is a module (no
    ``__path__``), not a package. Returning ``None`` cleanly handles that.
    """
    try:
        return importlib.util.find_spec(module_name)
    except (ModuleNotFoundError, ValueError, AttributeError, ImportError):
        return None


def _detect_gil_status() -> Tuple[bool, bool, str]:
    """Return ``(gil_enabled, free_threaded_build, human_status)``."""
    raw_flag = sysconfig.get_config_var("Py_GIL_DISABLED")
    free_threaded_build = raw_flag in (1, "1", True)
    is_gil_enabled_fn = getattr(sys, "_is_gil_enabled", None)

    if callable(is_gil_enabled_fn):
        try:
            enabled = bool(is_gil_enabled_fn())
        except Exception as exc:  # pragma: no cover - defensive guard
            return True, free_threaded_build, f"unknown ({exc.__class__.__name__})"
        if enabled:
            suffix = " (free-threaded build, runtime re-enabled)" if free_threaded_build else ""
            return True, free_threaded_build, f"enabled{suffix}"
        return False, free_threaded_build, "disabled (free-threaded runtime)"

    if sys.version_info < (3, 13):
        return True, False, "enabled (pre-3.13)"
    return True, free_threaded_build, "enabled (sys._is_gil_enabled unavailable)"


def _supports_dataclass_slots() -> bool:
    """Detect whether ``dataclasses.dataclass`` accepts ``slots=...`` (3.10+)."""
    try:
        sig = inspect.signature(dataclasses.dataclass)
    except (TypeError, ValueError):
        return False
    return "slots" in sig.parameters


def _supports_pep695_type_alias() -> bool:
    """Detect PEP 695 ``type X = ...`` syntax support (3.12+) without SyntaxError."""
    if sys.version_info < (3, 12):
        return False
    try:
        compile("type _Py314ProbeAlias = int", "<py314_probe>", "exec")
    except SyntaxError:
        return False
    return True


def _supports_match_case() -> bool:
    """Detect PEP 634 structural pattern matching syntax (3.10+)."""
    if sys.version_info < (3, 10):
        return False
    try:
        compile("match 1:\n    case 1: pass\n", "<py314_probe>", "exec")
    except SyntaxError:
        return False
    return True


def _supports_exception_group() -> bool:
    """Detect PEP 654 ``ExceptionGroup`` builtin (3.11+)."""
    import builtins

    return hasattr(builtins, "ExceptionGroup") and hasattr(builtins, "BaseExceptionGroup")


@dataclass(frozen=True)
class Capability:
    """Single probed Python runtime capability."""

    key: str
    title: str
    pep: str
    target_version: str
    available: bool
    mode: str
    label: str
    detail: str
    fallback: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RuntimeProbe:
    """Complete snapshot of the active Python interpreter and capabilities."""

    python_version: str
    python_version_full: str
    version_tuple: Tuple[int, int, int]
    implementation: str
    platform: str
    architecture: str
    pointer_bits: int
    cpu_count: int
    sqlite_version: str
    gil_enabled: bool
    free_threaded_build: bool
    gil_status: str
    capabilities: Tuple[Capability, ...]

    @property
    def native_count(self) -> int:
        return sum(1 for cap in self.capabilities if cap.available)

    @property
    def backport_count(self) -> int:
        return sum(1 for cap in self.capabilities if not cap.available)

    def capability_map(self) -> Dict[str, Capability]:
        return {cap.key: cap for cap in self.capabilities}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "python_version": self.python_version,
            "python_version_full": self.python_version_full,
            "version_tuple": list(self.version_tuple),
            "implementation": self.implementation,
            "platform": self.platform,
            "architecture": self.architecture,
            "pointer_bits": self.pointer_bits,
            "cpu_count": self.cpu_count,
            "sqlite_version": self.sqlite_version,
            "gil_enabled": self.gil_enabled,
            "free_threaded_build": self.free_threaded_build,
            "gil_status": self.gil_status,
            "native_count": self.native_count,
            "backport_count": self.backport_count,
            "capabilities": [cap.to_dict() for cap in self.capabilities],
        }


def _make_capability(
    *,
    key: str,
    title: str,
    pep: str,
    target_version: str,
    available: bool,
    detail: str,
    fallback: str,
) -> Capability:
    return Capability(
        key=key,
        title=title,
        pep=pep,
        target_version=target_version,
        available=available,
        mode=mode_name(available),
        label=mode_label(available),
        detail=detail,
        fallback=fallback,
    )


def run_probe() -> RuntimeProbe:
    """Inspect the running interpreter and return a structured ``RuntimeProbe``."""
    v = sys.version_info
    gil_enabled, free_threaded_build, gil_status = _detect_gil_status()

    has_annotationlib = safe_find_spec("annotationlib") is not None
    has_templatelib = safe_find_spec("string.templatelib") is not None
    has_zstd = safe_find_spec("compression.zstd") is not None
    has_pep695 = _supports_pep695_type_alias()
    has_dataclass_slots = _supports_dataclass_slots()
    has_inspect_get_annotations = hasattr(inspect, "get_annotations")
    has_tomllib = safe_find_spec("tomllib") is not None
    has_exception_group = _supports_exception_group()
    has_match_case = _supports_match_case()

    capabilities: List[Capability] = [
        _make_capability(
            key="pep703_free_threading",
            title="Free-Threaded Runtime (No-GIL)",
            pep="PEP 703",
            target_version="3.13t / 3.14t",
            available=(not gil_enabled),
            detail=f"GIL status: {gil_status}; Py_GIL_DISABLED={int(free_threaded_build)}",
            fallback="Use ProcessPoolExecutor for CPU-bound parallelism on GIL-enabled builds.",
        ),
        _make_capability(
            key="pep649_annotationlib",
            title="Deferred Annotations (annotationlib)",
            pep="PEP 649",
            target_version="3.14+",
            available=has_annotationlib,
            detail=(
                "stdlib annotationlib detected for lazy VALUE/FORWARDREF/STRING inspection."
                if has_annotationlib
                else (
                    "annotationlib unavailable; using PEP 563 future annotations + "
                    + ("inspect.get_annotations (3.10+)." if has_inspect_get_annotations else "raw __annotations__ (3.9).")
                )
            ),
            fallback="from __future__ import annotations (PEP 563 stringized annotations).",
        ),
        _make_capability(
            key="pep750_templatelib",
            title="Template Strings (string.templatelib)",
            pep="PEP 750",
            target_version="3.14+",
            available=has_templatelib,
            detail=(
                "stdlib string.templatelib detected for native Template/Interpolation objects."
                if has_templatelib
                else "string.templatelib unavailable; using immutable Template/Interpolation dataclass backport."
            ),
            fallback="Immutable Template & Interpolation backport with identical static/dynamic split.",
        ),
        _make_capability(
            key="pep784_zstd",
            title="Zstandard Compression (compression.zstd)",
            pep="PEP 784",
            target_version="3.14+",
            available=has_zstd,
            detail=(
                "stdlib compression.zstd detected for native Zstandard compression."
                if has_zstd
                else "compression.zstd unavailable; benchmarking stdlib zlib, bz2, and lzma instead."
            ),
            fallback="Stdlib zlib (DEFLATE), bz2 (BZip2), and lzma (XZ/LZMA2) with SHA-256 verification.",
        ),
        _make_capability(
            key="pep695_type_params",
            title="Type Statement & Generic Syntax",
            pep="PEP 695",
            target_version="3.12+",
            available=has_pep695,
            detail=(
                "PEP 695 `type Alias = ...` syntax compiles cleanly."
                if has_pep695
                else "PEP 695 syntax unavailable; using typing.TypeVar / typing.Dict compat annotations."
            ),
            fallback="typing module annotations compatible with Python 3.9+.",
        ),
        _make_capability(
            key="dataclass_slots",
            title="dataclass(slots=True)",
            pep="bpo-42260",
            target_version="3.10+",
            available=has_dataclass_slots,
            detail=(
                "dataclasses.dataclass supports slots=True natively."
                if has_dataclass_slots
                else "dataclass(slots=...) unavailable on Python 3.9; manual __slots__ class benchmarked."
            ),
            fallback="Explicit __slots__ class for compact per-instance memory layout.",
        ),
        _make_capability(
            key="pep634_match_case",
            title="Structural Pattern Matching (match/case)",
            pep="PEP 634",
            target_version="3.10+",
            available=has_match_case,
            detail=(
                "match/case syntax compiles cleanly."
                if has_match_case
                else "match/case unavailable on Python 3.9; using if/elif dispatch."
            ),
            fallback="Explicit conditional/table dispatch compatible with Python 3.9+.",
        ),
        _make_capability(
            key="pep680_tomllib",
            title="TOML Parser (tomllib)",
            pep="PEP 680",
            target_version="3.11+",
            available=has_tomllib,
            detail=(
                "stdlib tomllib available for read-only TOML parsing."
                if has_tomllib
                else "tomllib unavailable on Python <3.11."
            ),
            fallback="JSON config/report schemas (stdlib json) across all versions.",
        ),
        _make_capability(
            key="pep654_exception_groups",
            title="ExceptionGroup / except*",
            pep="PEP 654",
            target_version="3.11+",
            available=has_exception_group,
            detail=(
                "ExceptionGroup and BaseExceptionGroup builtins available."
                if has_exception_group
                else "ExceptionGroup unavailable on Python <3.11."
            ),
            fallback="Structured per-task error records and standard exception chaining.",
        ),
    ]

    return RuntimeProbe(
        python_version=f"{v.major}.{v.minor}.{v.micro}",
        python_version_full=sys.version.replace("\n", " "),
        version_tuple=(v.major, v.minor, v.micro),
        implementation=platform.python_implementation(),
        platform=platform.platform(),
        architecture=platform.machine() or "unknown",
        pointer_bits=struct.calcsize("P") * 8,
        cpu_count=max(1, os.cpu_count() or 1),
        sqlite_version=sqlite3.sqlite_version,
        gil_enabled=gil_enabled,
        free_threaded_build=free_threaded_build,
        gil_status=gil_status,
        capabilities=tuple(capabilities),
    )


def format_probe_terminal(probe: RuntimeProbe) -> str:
    """Format a ``RuntimeProbe`` into ASCII-safe terminal text."""
    lines = [
        "Python 3.14-Readiness Runtime Capability Probe",
        "=" * 64,
        f"Python:         {probe.implementation} {probe.python_version} ({probe.pointer_bits}-bit)",
        f"Platform:       {probe.platform} [{probe.architecture}]",
        f"CPUs:           {probe.cpu_count}",
        f"SQLite:         {probe.sqlite_version}",
        f"GIL Status:     {probe.gil_status}",
        f"Summary:        {probe.native_count} {NATIVE_LABEL} / {probe.backport_count} {BACKPORT_LABEL}",
        "-" * 64,
    ]
    for cap in probe.capabilities:
        lines.append(f"{cap.label:<17} {cap.pep:<9} {cap.title} (target {cap.target_version})")
        lines.append(f"                  {cap.detail}")
    return "\n".join(lines)
