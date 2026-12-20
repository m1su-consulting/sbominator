"""Notifications to shared channels and to people with the security role.

Events are written to ``notification_events`` in the same transaction as the change that caused them (a
new dependency, a project becoming blocked, a new vulnerability, a decision, an admin change). The worker
then sends them per rule: to a webhook, Slack, Microsoft Teams or email. Each rule has a cursor, so a
failed delivery is retried later without losing or repeating anything, and events that arrive together
(one SBOM with 30 new dependencies) go out as one message. Rules with a digest interval collect events and
send at most once per interval. Nothing here runs on the verdict path.
"""

import hashlib
import hmac
import json
import logging
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import getaddresses

import httpx
from sqlalchemy import delete, event, func, select
from sqlalchemy.orm import Session

from sbominator import tls
from sbominator.config import get_settings
from sbominator.models import AuditEvent, NotificationEvent, NotificationRule, Role, User

log = logging.getLogger("sbominator.notify")

KINDS = {
    "new_dependencies": "New dependencies nobody has reviewed",
    "sbom_blocked": "A project's SBOM became blocked",
    "vulnerability": "New vulnerabilities in versions in use",
    "decision": "Allow/block decisions",
    "license_not_approved": "A project starts using a licence that isn't approved for it (licence policy on)",
    "license_decision": "Licence approvals and revocations",
    "admin": "Administration (users, rights, keys, group links)",
}
SECURITY_KINDS = ["new_dependencies", "sbom_blocked", "vulnerability", "decision"]  # what the security role can pick
LICENSE_KINDS = ["license_not_approved", "license_decision"]  # what the license role can pick
_PROJECT_KINDS = ("new_dependencies", "sbom_blocked", "vulnerability", "license_not_approved")
CHANNELS = {"webhook": "Webhook (JSON)", "slack": "Slack", "teams": "Microsoft Teams", "email": "Email"}
DIGESTS = {0: "right away", 15: "every 15 minutes", 60: "hourly", 1440: "daily"}
MAX_LINES = 40
BATCH = 2000
_DECISION_PREFIXES = ("package_", "version_", "range_", "namespace_")
_ADMIN_PREFIXES = ("user_", "admin_", "role_changed", "api_key_", "group_link_", "password_changed",
                   "notification_rule_")

_transport: httpx.BaseTransport | None = None  # tests plug in a fake receiver here
_smtp_factory = None  # tests replace this with a fake SMTP class


# ------------------------------------------------------------------ recording events
def record(session: Session, kind: str, payload: dict, project_path: str = "", severity: str = "") -> None:
    session.add(NotificationEvent(kind=kind, project_path=project_path, severity=severity, payload=payload))


def personal_kinds(user: User) -> list[str]:
    """The kinds a user may get by email: security news for the security role, licence news for the license role."""
    return (SECURITY_KINDS if user.has(Role.security) else []) + (LICENSE_KINDS if user.has(Role.license) else [])


def _audit_kind(action: str) -> str | None:
    if action.startswith("license_rule_"):
        return "license_decision"
    if action.startswith(_DECISION_PREFIXES):
        return "decision"
    if action.startswith(_ADMIN_PREFIXES):
        return "admin"
    return None


@event.listens_for(Session, "before_flush")
def _from_audit(session: Session, flush_context, instances) -> None:
    """Every decision and admin change is already audited: turn those audit events into notifications."""
    for obj in list(session.new):
        if not isinstance(obj, AuditEvent) or getattr(obj, "_notified", False):
            continue
        kind = _audit_kind(obj.action or "")
        if kind is None:
            continue
        obj._notified = True
        with session.no_autoflush:
            actor = session.get(User, obj.actor_user_id) if obj.actor_user_id else None
        session.add(NotificationEvent(kind=kind, project_path="", severity="", payload={
            "action": obj.action, "actor": actor.username if actor else "SBOMinator",
            "target_type": obj.target_type, "details": obj.details or {}}))


# ------------------------------------------------------------------ matching
def _rank(sev: str) -> int:
    from sbominator.services.osv import severity_rank

    return severity_rank((sev or "").upper())


def matches(rule: NotificationRule, ev: NotificationEvent) -> bool:
    if ev.kind not in (rule.kinds or []):
        return False
    if rule.user_id is not None and (ev.kind == "admin" or (rule.user and ev.kind not in personal_kinds(rule.user))):
        return False
    prefix = rule.project_prefix.strip().strip("/").lower()
    if prefix and ev.kind in _PROJECT_KINDS:
        path = ev.project_path.lower()
        if path != prefix and not path.startswith(prefix + "/"):
            return False
    if rule.min_severity and ev.kind == "vulnerability" and _rank(ev.severity) < _rank(rule.min_severity):
        return False
    return True


# ------------------------------------------------------------------ formatting
def _link(path: str) -> str:
    base = get_settings().public_url.rstrip("/")
    return f"{base}{path}" if base else ""


def _more(items: list, limit: int) -> str:
    return f" and {len(items) - limit} more" if len(items) > limit else ""


def describe(ev: NotificationEvent) -> str:
    p = ev.payload or {}
    if ev.kind == "new_dependencies":
        pkgs = p.get("packages", [])
        return (f"{ev.project_path}: {p.get('count', len(pkgs))} new dependenc"
                f"{'y' if p.get('count', len(pkgs)) == 1 else 'ies'}: {', '.join(pkgs[:10])}{_more(pkgs, 10)}")
    if ev.kind == "sbom_blocked":
        items = p.get("blocked", [])
        names = ", ".join(f"{b['purl']} ({b['reason']})" if b.get("reason") else b["purl"] for b in items[:5])
        return f"{ev.project_path} is now blocked by {p.get('count', len(items))} dependenc" \
               f"{'y' if p.get('count', len(items)) == 1 else 'ies'}: {names}{_more(items, 5)}"
    if ev.kind == "vulnerability":
        vulns = p.get("vulnerabilities", [])
        names = ", ".join(f"{v['id']} ({v['severity']})" for v in vulns[:5])
        return f"{ev.project_path} uses {p.get('purl')}, which has {names}{_more(vulns, 5)}"
    if ev.kind == "license_not_approved":
        lic = p.get("licenses", [])
        return f"{ev.project_path} now uses licences that aren't approved for it: {', '.join(lic[:10])}{_more(lic, 10)}"
    d = p.get("details") or {}
    what = d.get("license") or d.get("key") or d.get("purl") or d.get("prefix") or d.get("username") or d.get("group") or d.get("name") or ""
    extra = ", ".join(f"{k}: {d[k]}" for k in ("range", "role", "reason", "project", "note", "after") if d.get(k))
    return f"{p.get('actor', '?')}: {p.get('action', '').replace('_', ' ')} {what}".rstrip() + (f" ({extra})" if extra else "")


def _lines(events: list[NotificationEvent]) -> list[str]:
    lines = [describe(e) for e in events[:MAX_LINES]]
    if len(events) > MAX_LINES:
        lines.append(f"... and {len(events) - MAX_LINES} more")
    return lines


def _title(events: list[NotificationEvent]) -> str:
    kinds = {e.kind for e in events}
    if kinds == {"new_dependencies"}:
        n = sum(int((e.payload or {}).get("count", 1)) for e in events)
        return f"SBOMinator: {n} new dependenc{'y' if n == 1 else 'ies'}"
    if kinds == {"vulnerability"}:
        return f"SBOMinator: new vulnerabilities in {len(events)} version(s) in use"
    if kinds == {"sbom_blocked"}:
        return f"SBOMinator: {len(events)} project(s) blocked"
    return f"SBOMinator: {len(events)} notification{'s' if len(events) != 1 else ''}"


# ------------------------------------------------------------------ channels
class DeliveryError(Exception):
    pass


def _post(url: str, body: bytes, headers: dict) -> None:
    try:
        with httpx.Client(timeout=15, transport=_transport, headers={"User-Agent": "sbominator"}, verify=tls.context()) as http:
            r = http.post(url, content=body, headers={"Content-Type": "application/json", **headers})
    except httpx.HTTPError as e:
        raise DeliveryError(f"could not reach {httpx.URL(url).host}: {e}") from e
    if r.status_code >= 300:
        raise DeliveryError(f"{httpx.URL(url).host} answered {r.status_code}: {r.text[:200]}")


def _webhook(rule: NotificationRule, events: list[NotificationEvent], title: str) -> None:
    body = json.dumps({"source": "sbominator", "title": title, "url": _link("/") or None, "events": [
        {"id": e.id, "kind": e.kind, "project": e.project_path or None, "severity": e.severity or None,
         "created_at": e.created_at.isoformat() if e.created_at else None, "text": describe(e), **(e.payload or {})}
        for e in events]}, default=str).encode()
    headers = {"X-SBOMinator-Event": ",".join(sorted({e.kind for e in events}))}
    if rule.secret:
        headers["X-SBOMinator-Signature"] = "sha256=" + hmac.new(rule.secret.encode(), body, hashlib.sha256).hexdigest()
    _post(rule.target, body, headers)


def _slack(rule: NotificationRule, events: list[NotificationEvent], title: str) -> None:
    text = "\n".join(f"• {line}" for line in _lines(events))
    link = _link("/packages?new=1")
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": title[:150]}}]
    for start in range(0, len(text), 2900):  # Slack limits a section to 3000 characters
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text[start:start + 2900]}})
    if link:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"<{link}|Open SBOMinator>"}]})
    _post(rule.target, json.dumps({"text": title, "blocks": blocks}).encode(), {})


def _teams(rule: NotificationRule, events: list[NotificationEvent], title: str) -> None:
    body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True}]
    body += [{"type": "TextBlock", "text": f"- {line}", "wrap": True, "spacing": "Small"} for line in _lines(events)]
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
            "version": "1.4", "body": body}
    if link := _link("/packages?new=1"):
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open SBOMinator", "url": link}]
    _post(rule.target, json.dumps({"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}).encode(), {})


def _recipients(rule: NotificationRule) -> list[str]:
    if rule.user_id is not None:
        return [rule.user.email] if rule.user and rule.user.email else []
    return [addr for _, addr in getaddresses([rule.target]) if "@" in addr]


def _email(rule: NotificationRule, events: list[NotificationEvent], title: str) -> None:
    s = get_settings()
    to = _recipients(rule)
    if not to:
        raise DeliveryError("no email address to send to")
    if not s.smtp_host:
        raise DeliveryError("email is not set up (SBOMINATOR_SMTP_HOST)")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = title, s.smtp_from or s.smtp_username, ", ".join(to)
    footer = f"\n\nOpen SBOMinator: {_link('/')}" if s.public_url else ""
    msg.set_content("\n".join(f"- {line}" for line in _lines(events)) + footer +
                    f"\n\nSent by the SBOMinator rule \"{rule.name}\".")
    factory = _smtp_factory or (smtplib.SMTP_SSL if s.smtp_security == "ssl" else smtplib.SMTP)
    try:
        kwargs = {"context": tls.context()} if s.smtp_security == "ssl" and _smtp_factory is None else {}
        with factory(s.smtp_host, s.smtp_port, timeout=20, **kwargs) as smtp:
            if s.smtp_security == "starttls":
                smtp.starttls(context=tls.context())
            if s.smtp_username:
                smtp.login(s.smtp_username, s.smtp_password)
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException) as e:
        raise DeliveryError(f"email failed: {e}") from e


SENDERS = {"webhook": _webhook, "slack": _slack, "teams": _teams, "email": _email}


def send(rule: NotificationRule, events: list[NotificationEvent]) -> None:
    SENDERS[rule.channel](rule, events, _title(events))


def send_test(rule: NotificationRule) -> None:
    ev = NotificationEvent(id=0, kind="new_dependencies", project_path="example/project", severity="",
                           created_at=datetime.now(timezone.utc),
                           payload={"count": 1, "packages": ["pkg:npm/left-pad@1.3.0"], "test": True})
    SENDERS[rule.channel](rule, [ev], f"SBOMinator: test message for \"{rule.name}\"")


# ------------------------------------------------------------------ delivery (worker)
def latest_event_id(session: Session) -> int:
    return session.scalar(select(func.coalesce(func.max(NotificationEvent.id), 0))) or 0


def _personal_ok(rule: NotificationRule) -> bool:
    u = rule.user
    return u is not None and u.is_active and not u.sync_blocked and bool(personal_kinds(u)) and bool(u.email)


def deliver_rule(session: Session, rule: NotificationRule, now: datetime) -> str:
    """Send what is waiting for one (locked) rule: 'sent', 'waiting', 'idle' or 'failed'."""
    if rule.next_attempt_at and rule.next_attempt_at > now:
        return "waiting"
    events = session.scalars(select(NotificationEvent).where(NotificationEvent.id > rule.cursor)
                             .order_by(NotificationEvent.id).limit(BATCH)).all()
    if not events:
        return "idle"
    personal_off = rule.user_id is not None and not _personal_ok(rule)
    wanted = [] if personal_off else [e for e in events if matches(rule, e)]
    if not wanted:
        rule.cursor = events[-1].id
        return "idle"
    if rule.digest_minutes and rule.last_sent_at and now < rule.last_sent_at + timedelta(minutes=rule.digest_minutes):
        return "waiting"  # keep collecting; the cursor stays where it is
    try:
        send(rule, wanted)
    except DeliveryError as e:
        rule.failures += 1
        rule.last_error = str(e)[:1000]
        rule.next_attempt_at = now + timedelta(minutes=min(2 ** min(rule.failures, 6), 60))
        log.warning("Notification rule %s failed (%s attempt(s)): %s", rule.name, rule.failures, e)
        return "failed"
    rule.cursor = events[-1].id
    rule.last_sent_at, rule.failures, rule.last_error, rule.next_attempt_at = now, 0, "", None
    return "sent"


def dispatch(session: Session) -> dict:
    """Run every enabled rule once. Several workers may run this: each rule is locked while it is sent."""
    now = datetime.now(timezone.utc)
    stats = {"sent": 0, "failed": 0}
    ids = session.scalars(select(NotificationRule.id).where(NotificationRule.enabled.is_(True))).all()
    session.commit()
    for rid in ids:
        rule = session.scalars(select(NotificationRule).where(NotificationRule.id == rid)
                               .with_for_update(skip_locked=True)).first()
        if rule is None or not rule.enabled:
            session.commit()
            continue
        outcome = deliver_rule(session, rule, now)
        session.commit()
        if outcome in stats:
            stats[outcome] += 1
    return stats


def prune(session: Session) -> int:
    """Forget events every rule has passed and that are older than the retention period."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=get_settings().notification_retention_days)
    n = session.execute(delete(NotificationEvent).where(NotificationEvent.created_at < cutoff)).rowcount
    session.commit()
    return n or 0
