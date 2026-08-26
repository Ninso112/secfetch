# checks/network/firewall.py
from __future__ import annotations

import shutil

from secfetch.core.check import security_check
from secfetch.core.error_handling import handle_check_errors, safe_subprocess_run


def _ufw_status() -> bool:
    """Check if ufw is active. Works without sudo."""
    result = safe_subprocess_run(["ufw", "status"], timeout=3)
    if result.returncode == 0:
        return "Status: active" in result.stdout
    return False


def _ufw_rules() -> list[str] | None:
    """Parse ufw numbered rules. Returns None on timeout/error."""
    result = safe_subprocess_run(["ufw", "status", "numbered"], timeout=3)
    if result.returncode != 0:
        return None
    return [line.strip() for line in result.stdout.splitlines() if line.strip().startswith("[")]


def _iptables_rules() -> tuple[str, list[str] | None]:
    """Probe iptables for non-default rules (unprivileged only).

    Returns (status, rules) where:
    - status="missing"  → binary not on PATH
    - status="timeout"  → probe hung or binary missing at exec time
    - status="error"    → iptables ran but returned an error (likely permission)
    - status="empty"    → iptables ran successfully and reported no rules
    - status="ok"       → iptables ran and we found rule lines
    """
    if not shutil.which("iptables"):
        return ("missing", None)
    result = safe_subprocess_run(["iptables", "-L", "-n"], timeout=3)
    if result.returncode == -1:
        return ("timeout", None)
    if result.returncode != 0:
        return ("error", None)
    rules = [
        line
        for line in result.stdout.splitlines()
        if line.strip() and not line.startswith("Chain") and not line.startswith("target")
    ]
    return ("empty" if not rules else "ok", rules)


def _nft_rules() -> tuple[str, list[str] | None]:
    """Probe nftables (unprivileged only). See ``_iptables_rules`` for return shape."""
    if not shutil.which("nft"):
        return ("missing", None)
    result = safe_subprocess_run(["nft", "list", "ruleset"], timeout=3)
    if result.returncode == -1:
        return ("timeout", None)
    if result.returncode != 0:
        return ("error", None)
    rules = [
        line
        for line in result.stdout.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    return ("empty" if not rules else "ok", rules)


@security_check(
    name="Firewall Rules", category="network", risk="high"
)
@handle_check_errors
def check() -> dict[str, str]:
    if shutil.which("ufw") and _ufw_status():
        rules = _ufw_rules()
        if rules is None:
            return {"status": "info", "value": "ufw active: scan timeout"}
        return {"status": "ok", "value": f"ufw active: {len(rules)} rules"}

    tried_any = False
    for name, fn in [
        ("nftables", _nft_rules),
        ("iptables", _iptables_rules),
    ]:
        status, rules = fn()
        if status == "missing":
            continue
        tried_any = True
        if status == "ok":
            return {"status": "ok", "value": f"{name}: {len(rules)} rules"}
        if status == "empty":
            # We have evidence that the binary is installed but has no rules.
            return {"status": "bad", "value": f"{name} installed but no rules defined"}
        # status in {"timeout", "error"}: fall through to the next backend.
        # Don't mark "unable to check" until every backend has been tried.

    if not tried_any:
        return {"status": "info", "value": "firewall status unreadable"}

    return {"status": "bad", "value": "No active firewall found"}
