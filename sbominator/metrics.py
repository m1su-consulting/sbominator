"""Prometheus metrics on the API's /metrics (NFR-14).

Per-request numbers (calls, response times, verdicts) are counted in each process. With several uvicorn workers,
set PROMETHEUS_MULTIPROC_DIR to an empty directory so every worker writes there and a scrape adds them up; the
compose file and the image do. State that lives in the database (the queue, failed jobs, how old the
vulnerability data is, the last group sync, failing notification rules) is read when Prometheus scrapes, so every
instance reports the same values.
"""

import os
import time
from datetime import datetime, timezone

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest
from prometheus_client.core import GaugeMetricFamily
from sqlalchemy import func, select

from sbominator import __version__

REQUESTS = Counter("sbominator_http_requests_total", "API requests", ["method", "route", "status"])
LATENCY = Histogram("sbominator_http_request_duration_seconds", "API response time", ["route"],
                    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.5, 1, 2.5, 5, 10))
VERDICTS = Counter("sbominator_verdicts_total", "SBOM verdicts given", ["endpoint", "verdict"])


def observe(method: str, route: str, status: int, seconds: float) -> None:
    REQUESTS.labels(method, route, str(status)).inc()
    LATENCY.labels(route).observe(seconds)


def verdict(endpoint: str, value: str) -> None:
    VERDICTS.labels(endpoint, value).inc()


def _age(ts: datetime | None, now: datetime) -> float:
    return (now - ts).total_seconds() if ts else float("nan")


class DatabaseCollector:
    """Read at scrape time: what the database knows, the same for every instance."""

    def collect(self):
        from sbominator.config import get_settings
        from sbominator.db import session_scope
        from sbominator.models import IngestJob, NotificationRule, OsvImport, PackageVersion
        from sbominator.services.groupsync import last_sync
        from sbominator.services.ingest import MAX_ATTEMPTS

        info = GaugeMetricFamily("sbominator_info", "Version of SBOMinator", labels=["version"])
        info.add_metric([__version__], 1)
        yield info
        now = datetime.now(timezone.utc)
        settings = get_settings()
        try:
            with session_scope() as s:
                waiting, oldest = s.execute(select(func.count(), func.min(IngestJob.received_at))
                                            .where(IngestJob.attempts < MAX_ATTEMPTS)).one()
                failed = s.scalar(select(func.count()).where(IngestJob.attempts >= MAX_ATTEMPTS))
                if settings.osv_source == "local":
                    vuln_data = s.scalar(select(func.min(OsvImport.imported_at)))
                else:
                    vuln_data = s.scalar(select(func.max(PackageVersion.vulns_checked_at)))
                synced = last_sync(s)
                failing = s.scalar(select(func.count()).where(NotificationRule.enabled, NotificationRule.failures > 0))
        except Exception:  # noqa: BLE001 - the database being down is itself what the scrape should show
            up = GaugeMetricFamily("sbominator_database_up", "1 if the database answered the scrape")
            up.add_metric([], 0)
            yield up
            return
        gauges = [
            ("sbominator_database_up", "1 if the database answered the scrape", 1),
            ("sbominator_ingest_queue_jobs", "SBOMs waiting to be registered by a worker", waiting),
            ("sbominator_ingest_queue_oldest_seconds", "Age of the oldest waiting SBOM (0 when the queue is empty)",
             _age(oldest, now) if oldest else 0),
            ("sbominator_ingest_failed_jobs", f"SBOMs that failed {MAX_ATTEMPTS} times and are no longer retried",
             failed),
            ("sbominator_vulnerability_data_age_seconds",
             "Age of the vulnerability data: the oldest offline import, or the latest online lookup",
             _age(vuln_data, now) if settings.osv_enabled else float("nan")),
            ("sbominator_group_sync_last_success_timestamp_seconds", "When group sync last updated a user (Unix time)",
             synced.timestamp() if synced else float("nan")),
            ("sbominator_notification_rules_failing", "Enabled notification rules whose last delivery failed", failing),
        ]
        for name, doc, value in gauges:
            g = GaugeMetricFamily(name, doc)
            g.add_metric([], float(value))
            yield g


def render() -> tuple[bytes, str]:
    """The text Prometheus scrapes: this process's (or every worker's) counters, then the database gauges."""
    if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
        from prometheus_client import multiprocess

        counters = CollectorRegistry()
        multiprocess.MultiProcessCollector(counters)
    else:
        from prometheus_client import REGISTRY as counters
    database = CollectorRegistry(auto_describe=False)
    database.register(DatabaseCollector())
    return generate_latest(counters) + generate_latest(database), CONTENT_TYPE_LATEST


def clock() -> float:
    return time.perf_counter()
