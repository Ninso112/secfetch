"""Central engine: discovers, registers and runs all checks."""

from __future__ import annotations

import importlib
import pkgutil
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import secfetch.checks
from secfetch.core.config import is_enabled, load_config
from secfetch.core.logger import log_debug, log_error
from secfetch.core.types import CheckRegistration, CheckResult

# ── Registry ──────────────────────────────────
_checks: list[CheckRegistration] = []
_discovered = False
_discover_lock = threading.Lock()
_registry_lock = threading.Lock()

VALID_RISKS = frozenset({"high", "medium", "low", "info"})
VALID_CATEGORIES = frozenset({
    "system",
    "kernel_security",
    "kernel_hardening",
    "network",
    "filesystem",
})


def register(check: CheckRegistration) -> None:
    """Add a check dict to the global registry. Called by the @security_check decorator."""
    if check["risk"] not in VALID_RISKS:
        raise ValueError(
            f"Invalid risk {check['risk']!r} for {check['name']!r}; "
            f"expected one of {sorted(VALID_RISKS)}"
        )
    if check["category"] not in VALID_CATEGORIES:
        log_error(
            f"Unknown category {check['category']!r} for {check['name']!r}; "
            f"expected one of {sorted(VALID_CATEGORIES)}"
        )
    with _registry_lock:
        _checks.append(check)


def get_checks() -> list[CheckRegistration]:
    with _registry_lock:
        return list(_checks)


# ── Loader ────────────────────────────────────
def _discover_checks() -> None:
    """Auto-import all check modules so decorators fire."""
    global _discovered
    with _discover_lock:
        if _discovered:
            return
        # Only mark as discovered after a successful sweep so a single
        # broken module does not poison the registry for the rest of the
        # process lifetime.
        for mod in pkgutil.walk_packages(
            secfetch.checks.__path__,
            secfetch.checks.__name__ + ".",
        ):
            try:
                importlib.import_module(mod.name)
            except (ImportError, ModuleNotFoundError, SyntaxError) as e:
                log_error(f"Failed to load security check module {mod.name}: {e}")
        _discovered = True


# ── Runner ────────────────────────────────────
def _run_single(check: CheckRegistration) -> CheckResult:
    """Execute one check and return a fully-populated result dict."""
    try:
        raw = check["run"]()
        if (
            not isinstance(raw, dict)
            or "status" not in raw
            or "value" not in raw
            or not isinstance(raw["status"], str)
            or not isinstance(raw["value"], str)
            or raw["status"] not in {"ok", "warn", "bad", "info"}
        ):
            log_debug(
                f"Check {check['name']!r} returned an invalid result: {raw!r}"
            )
            raw = {"status": "info", "value": "invalid check result"}
        raw.update(
            {
                "name": check["name"],
                "category": check["category"],
                "risk": check["risk"],
            }
        )
        return raw
    except Exception as e:
        # Log details internally; never expose exception text to the user —
        # it can contain absolute paths, file content snippets, or future
        # database DSNs once more checks are added.
        log_debug(f"Check {check['name']!r} raised: {type(e).__name__}: {e}")
        return {
            "name": check["name"],
            "category": check["category"],
            "risk": check["risk"],
            "status": "info",
            "value": "check unavailable",
        }


def run_checks(fast: bool = False) -> list[CheckResult]:
    config = load_config()
    _discover_checks()

    checks = get_checks()
    active = [
        c
        for c in checks
        if not (fast and not is_enabled(config, c["name"].lower().replace(" ", "_")))
    ]

    results: list[CheckResult | None] = [None] * len(active)
    if not active:
        return []
    max_workers = min(len(active), 8)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_run_single, c): i for i, c in enumerate(active)}
        for future in as_completed(futures):
            idx = futures[future]
            results[idx] = future.result()
    return [r for r in results if r is not None]
