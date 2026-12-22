"""Background worker: registers queued SBOMs, keeps vulnerability data fresh, syncs groups and
sends notifications.

Run as many as you like next to the API: python -m sbominator.worker
"""

import logging
import signal
import threading
import time
import zlib
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from sqlalchemy import text
from sqlalchemy.engine import make_url

from sbominator.config import get_settings
from sbominator.db import get_engine, session_scope
from sbominator.services import ingest

log = logging.getLogger("sbominator.worker")


def _listen_connection() -> psycopg.Connection | None:
    url = make_url(get_settings().database_url).set(drivername="postgresql")
    try:
        conn = psycopg.connect(url.render_as_string(hide_password=False), autocommit=True)
        conn.execute(f"LISTEN {ingest.CHANNEL}")
        return conn
    except psycopg.Error as e:
        log.warning("LISTEN not available, polling instead: %s", e)
        return None


def _wait(conn: psycopg.Connection | None, seconds: float, stop: threading.Event) -> psycopg.Connection | None:
    """Sleep until a job is announced, the timeout passes or we are asked to stop."""
    if conn is None:
        stop.wait(seconds)
        return _listen_connection() if not stop.is_set() else None
    deadline = time.monotonic() + seconds
    try:
        while not stop.is_set() and (left := deadline - time.monotonic()) > 0:
            if list(conn.notifies(timeout=min(left, 1.0), stop_after=1)):
                break
        return conn
    except psycopg.Error as e:
        log.warning("Lost LISTEN connection: %s", e)
        conn.close()
        stop.wait(1)
        return None


@contextmanager
def only_one(name: str) -> Iterator[bool]:
    """Run a periodic job in one worker at a time: yields True to the worker that got the job, False to the rest.

    A Postgres advisory lock on its own autocommit connection, so it is never left behind in the pool
    and is released at once if the worker dies.
    """
    key = zlib.crc32(f"sbominator:{name}".encode())  # the same number in every process
    with get_engine().connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        got = bool(conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": key}))
        try:
            yield got
        finally:
            if got:
                conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})


def _osv_sync(session, interval_hours: int) -> None:
    """Fetch the OSV files that changed since the last check, import them and check the versions again."""
    from sbominator.services import osv_local
    from sbominator.services.osv import scan

    if not osv_local.sync_due(session, interval_hours):
        return
    with only_one("osv-sync") as mine:
        if not mine or not osv_local.sync_due(session, interval_hours):
            return
        results = osv_local.sync(session)
        for r in results:
            log.info("OSV %s: %s%s", r["ecosystem"], r["status"],
                     f", {r['records']} record(s)" if r["status"] == "imported" else "")
        if any(r["status"] == "imported" for r in results):
            scan(session, force=True)


def run(stop: threading.Event | None = None) -> None:
    settings = get_settings()
    stop = stop or threading.Event()
    conn = _listen_connection()
    next_scan = 0.0
    next_group_sync = 0.0
    next_notify = 0.0
    next_prune = 0.0
    next_osv_sync = 0.0
    log.info("Worker started")
    while not stop.is_set():
        try:
            with session_scope() as session:
                handled = ingest.drain(session, limit=100)
                if settings.osv_enabled and time.monotonic() >= next_scan:
                    from sbominator.services.osv import scan

                    with only_one("osv-scan") as mine:
                        if mine:
                            scan(session)  # versions whose data is older than SBOMINATOR_OSV_MAX_AGE_HOURS
                    next_scan = time.monotonic() + settings.worker_scan_interval_minutes * 60
                if (settings.osv_enabled and settings.osv_source == "local" and settings.osv_sync_interval_hours > 0
                        and time.monotonic() >= next_osv_sync):
                    next_osv_sync = time.monotonic() + 60  # cheap check; the files are only fetched when due
                    _osv_sync(session, settings.osv_sync_interval_hours)
                if settings.group_sync and time.monotonic() >= next_group_sync:
                    from sbominator.services.groupsync import sync_all

                    next_group_sync = time.monotonic() + settings.group_sync_interval_minutes * 60
                    with only_one("group-sync") as mine:
                        if mine:
                            sync_all(session)  # roles from Keycloak/AD; blocks people who left every linked group
                if time.monotonic() >= next_notify:
                    from sbominator.services import notify

                    next_notify = time.monotonic() + 10
                    notify.dispatch(session)  # webhooks, Slack, Teams, email
                    if time.monotonic() >= next_prune:
                        next_prune = time.monotonic() + 3600
                        with only_one("prune") as mine:
                            if mine:
                                notify.prune(session)
                                from sbominator.services.evaluate import prune_history

                                prune_history(session)  # SBOMINATOR_HISTORY_RETENTION_DAYS
                                from sbominator import throttle

                                throttle.prune()  # expired rate-limit counters
        except Exception:  # noqa: BLE001 - e.g. the database restarting; try again shortly
            log.exception("Worker loop failed")
            handled = 0
            stop.wait(5)
        if handled < 100:  # queue empty: wait for the next NOTIFY
            conn = _wait(conn, settings.worker_poll_seconds, stop)
    if conn is not None:
        conn.close()
    log.info("Worker stopped")


def start_thread() -> threading.Event:
    """Run a worker inside the web process (single-container installs)."""
    stop = threading.Event()
    threading.Thread(target=run, args=(stop,), name="sbominator-worker", daemon=True).start()
    return stop


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run(stop)


if __name__ == "__main__":
    main()
