"""Version-aware modern Python & 3.14-readiness showcase (pure stdlib, 3.9+)."""

from __future__ import annotations

from .probe import (
    BACKPORT_LABEL,
    NATIVE_LABEL,
    Capability,
    RuntimeProbe,
    mode_label,
    run_probe,
)
from .tstrings import (
    Interpolation,
    SafeHTML,
    Template,
    render_html,
    render_html_safe,
    render_sql,
    template_from_parts,
)

__version__ = "1.0.0"
__all__ = [
    "BACKPORT_LABEL",
    "NATIVE_LABEL",
    "Capability",
    "Interpolation",
    "RuntimeProbe",
    "SafeHTML",
    "Template",
    "__version__",
    "mode_label",
    "render_html",
    "render_html_safe",
    "render_sql",
    "run_probe",
    "template_from_parts",
]
