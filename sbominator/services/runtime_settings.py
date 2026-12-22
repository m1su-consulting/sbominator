"""Settings an administrator can change at run time on the Admin page (FR-67): the licence policy and blocking
on vulnerabilities.

Where a value comes from, first match wins:

1. the environment, a secret file or config.toml (``sbominator.config``): the page then shows it as fixed
2. the value saved on the Admin page (table ``runtime_settings``)
3. the default in ``sbominator.config``

Every API, web and worker process reads the saved values at most every ``CACHE_SECONDS``, so a change takes
effect on all instances within a few seconds without a restart.
"""

import json
import threading
import time
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sbominator.config import get_settings
from sbominator.models import RuntimeSetting

CACHE_SECONDS = 5.0
SEVERITIES = ("", "LOW", "MODERATE", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class Spec:
    name: str
    env: str
    label: str


SPECS = {
    "licence_policy": Spec("licence_policy", "SBOMINATOR_LICENCE_POLICY", "Licence policy"),
    "block_on_severity": Spec("block_on_severity", "SBOMINATOR_BLOCK_ON_SEVERITY", "Block on vulnerability severity"),
    "block_on_cvss": Spec("block_on_cvss", "SBOMINATOR_BLOCK_ON_CVSS", "Block on CVSS score"),
}

_lock = threading.Lock()
_cache: dict[str, Any] = {}
_loaded_at = 0.0


def clear_cache() -> None:
    global _loaded_at
    with _lock:
        _cache.clear()
        _loaded_at = 0.0


def _saved() -> dict[str, Any]:
    global _loaded_at
    now = time.monotonic()
    with _lock:
        if now - _loaded_at < CACHE_SECONDS:
            return dict(_cache)
    from sbominator.db import session_scope

    with session_scope() as session:
        rows = {r.name: json.loads(r.value) for r in session.scalars(select(RuntimeSetting))}
    with _lock:
        _cache.clear()
        _cache.update(rows)
        _loaded_at = now
        return dict(_cache)


def fixed(name: str) -> bool:
    """True when the environment, a secret file or config.toml sets it, so the Admin page can't change it."""
    return get_settings().is_set(name)


def value(name: str) -> Any:
    if name not in SPECS:
        raise KeyError(name)
    if fixed(name):
        return getattr(get_settings(), name)
    saved = _saved()
    return saved[name] if name in saved else getattr(get_settings(), name)


def licence_policy() -> bool:
    return bool(value("licence_policy"))


def block_on_severity() -> str:
    return str(value("block_on_severity") or "")


def block_on_cvss() -> float | None:
    v = value("block_on_cvss")
    return None if v in (None, "") else float(v)


def clean(name: str, raw: str) -> Any:
    """A value from the Admin page form, checked; ValueError with a message for the page if it isn't valid."""
    raw = (raw or "").strip()
    if name == "licence_policy":
        return raw in ("1", "true", "on")
    if name == "block_on_severity":
        v = raw.upper().replace("MEDIUM", "MODERATE")
        if v not in SEVERITIES:
            raise ValueError("Severity must be off, LOW, MODERATE, HIGH or CRITICAL")
        return v
    if name == "block_on_cvss":
        if not raw:
            return None
        try:
            v = float(raw.replace(",", "."))
        except ValueError:
            raise ValueError("The CVSS score must be a number from 0.1 to 10") from None
        if not 0 < v <= 10:
            raise ValueError("The CVSS score must be a number from 0.1 to 10")
        return v
    raise KeyError(name)


def save(session: Session, name: str, new: Any, user_id: int | None) -> Any:
    """Saves a value and returns the old one. The caller commits, then calls clear_cache()."""
    old = value(name)
    row = session.get(RuntimeSetting, name)
    if row is None:
        session.add(RuntimeSetting(name=name, value=json.dumps(new), updated_by_id=user_id))
    else:
        row.value, row.updated_by_id = json.dumps(new), user_id
    return old
