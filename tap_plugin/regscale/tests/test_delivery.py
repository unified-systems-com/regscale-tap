"""req-regscale-delivery, -credential, -remediation against the fake Trust Center, with a recording context."""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tap_plugin.regscale.delivery import AllFindingsUnsendable, DeliveryFailed, TrustCenterClient, deliver
from tap_plugin.regscale.payload import Finding, build_records, exposure_external_id
from tap_plugin.regscale.fake_trust_center import ApiKey, FakeTrustCenter

KEY = "tc-key-123"
SETTINGS = {"system_id": 7, "source": "tap", "vdr_scheme": "stackarmor", "publish_report": True, "unscored_severity": "critical"}


@dataclass
class Permit:
    index: int
    proceed: bool


@dataclass
class Ctx:
    """The four EmissionContext calls deliver() makes, recorded in order."""

    dry_run: bool = False
    deadline_at: datetime = field(default_factory=lambda: datetime.now(UTC) + timedelta(seconds=30))
    events: list[tuple[str, Any]] = field(default_factory=list)
    account: str | None = None

    def confirm_account(self, identity: str) -> None:
        assert not any(e[0] == "send" for e in self.events), "confirm_account after a send"
        self.account = identity
        self.events.append(("confirm", identity))

    def record_send(self, operation: str, idempotency_key: str | None = None) -> Permit:
        self.events.append(("send", operation))
        return Permit(index=len(self.events), proceed=not self.dry_run)

    def record_outcome(self, permit: Permit, outcome: str, **kw: Any) -> None:
        self.events.append(("outcome", (outcome, kw)))

    def record_versions(self, **kw: Any) -> None:
        self.events.append(("versions", kw))

    def outcomes(self) -> list[tuple[str, dict]]:
        return [e[1] for e in self.events if e[0] == "outcome"]


def finding(i: int, **kw) -> Finding:
    base = dict(entity_id=f"f-{i}", source="qualys", source_key=f"QID-{i}", name=f"Finding {i}", summary="",
                description="", status="open", first_detected_at="2026-11-01T00:00:00Z",
                likely_exploitable=None, internet_reachable=None, vulnerabilities=({"cvss_score": 7.5},))
    base.update(kw)
    base.setdefault("exposure_key", {"finding_source": base["source"], "finding_source_key": base["source_key"],
                                     "component_ref": "", "owner_kind": "none", "owner_ref": "", "container_ref": ""})
    return Finding(**base)


def run(fake: FakeTrustCenter, findings: list[Finding], ctx: Ctx | None = None, settings: dict | None = None,
        envelope: dict | None = None) -> Ctx:
    ctx = ctx or Ctx()
    settings = settings or SETTINGS
    with fake.serve() as base:
        env = {"api_key": KEY, "base_url": base, **(envelope or {})}
        client = TrustCenterClient(env, ctx.deadline_at)
        try:
            deliver(ctx, client, build_records(findings, source=settings["source"], vdr_scheme="stackarmor",
                                               unscored_severity="critical"), settings, env["api_key"])
        finally:
            client.close()
    return ctx


@pytest.fixture
def fake() -> FakeTrustCenter:
    return FakeTrustCenter([7], [ApiKey(KEY, allowed_source="tap", owner_id=42)])


def test_create_then_unchanged_then_close(fake):  # req-regscale-fake-2..4, -remediation-1
    first = run(fake, [finding(1), finding(2)])
    assert first.outcomes()[0] == ("delivered", {"response_status": 202, "accepted": 2, "rejected": 0,
                                                 "counts": {"created": 2, "gap_fill_only": 0, "unsendable": 0}})
    second = run(fake, [finding(1), finding(2)])
    assert second.outcomes()[0][1]["counts"]["created"] == 0 and second.outcomes()[0][1]["accepted"] == 2
    third = run(fake, [finding(1), finding(2, status="resolved")])
    assert third.outcomes()[0][1]["counts"]["created"] == 0
    last = [e for e in fake.ingest_log if e["record"]["external_id"] == exposure_external_id(finding(2).exposure_key)][-1]
    assert last["record"]["status"] == "remediated" and last["outcome"] != "rejected"
    assert len(fake.published) == 3  # each complete run published


def test_open_then_withdrawn_is_sent_remediated_once_and_a_rerun_changes_nothing(fake):  # req-regscale-remediation-3, George, Q56 option i
    """A finding sent open, then withdrawn, is sent remediated with its time and reason; the next run changes nothing."""
    withdrawn = finding(1, status="withdrawn", withdrawn_at="2026-12-10T08:00:00+00:00", withdrawal_reason="ignored_at_source")
    ext = exposure_external_id(finding(1).exposure_key)

    run(fake, [finding(1)])
    assert [f["status"] for f in fake.findings(7)] == ["open"]

    second = run(fake, [withdrawn])
    assert second.outcomes()[0][1]["counts"]["created"] == 0
    sent = [e["record"] for e in fake.ingest_log if e["record"]["external_id"] == ext][-1]
    assert sent["status"] == "remediated"
    assert sent["raw_payload"]["withdrawal"] == {"withdrawn_at": "2026-12-10T08:00:00+00:00", "reason": "ignored_at_source"}
    (stored,) = fake.findings(7)
    assert stored["raw_payload"]["withdrawal"]["reason"] == "ignored_at_source"
    updated_at = stored["updated_at"]

    third = run(fake, [withdrawn])
    assert third.outcomes()[0][1]["counts"]["created"] == 0
    assert [e["record"] for e in fake.ingest_log if e["record"]["external_id"] == ext][-1] == sent  # the same record
    (again,) = fake.findings(7)
    assert again["updated_at"] == updated_at  # the fake moves updated_at only on a change: nothing new landed


def test_recorded_before_sent_and_account_first(fake):  # -delivery-1, -credential-2
    ctx = run(fake, [finding(1)])
    kinds = [e[0] for e in ctx.events]
    assert kinds.index("confirm") < kinds.index("send")
    assert ctx.account.endswith(":-:42") and ctx.account.startswith("127.0.0.1:")
    sends = [e[1] for e in ctx.events if e[0] == "send"]
    assert sends == ["ingest", "publish"]
    assert [m for m, _ in fake.request_log] == ["GET", "POST", "POST"]


def test_dry_run_makes_no_request(fake):  # -delivery-2, regscale-tap#4
    ctx = run(fake, [finding(1)], ctx=Ctx(dry_run=True))
    assert fake.request_log == []
    assert ctx.account is None


def test_tenant_in_identity_and_header():  # -credential-3
    fake = FakeTrustCenter([7], [ApiKey(KEY, allowed_source="tap", owner_id=5)], tenant_header="required",
                           tenant_schema="acme")
    ctx = run(fake, [finding(1)], envelope={"tenant_schema": "acme"})
    assert ctx.account.endswith(":acme:5")


def test_partial_blocks_publish():  # -delivery-4, -delivery-6
    fake = FakeTrustCenter([7], [ApiKey(KEY, allowed_source="tap")])
    bad = finding(2, first_detected_at="not-a-date")
    with pytest.raises(DeliveryFailed, match="rejected"):
        run(fake, [finding(1), bad])
    assert fake.published == []


def test_gap_fill_blocks_publish():  # -delivery-6
    fake = FakeTrustCenter([7], [ApiKey(KEY)], privileged_sources={"tap"})  # unbound key, privileged source
    with pytest.raises(DeliveryFailed, match="gap-fill-only"):
        run(fake, [finding(1)])
    assert fake.published == []


def test_unsendable_blocks_publish(fake):  # -delivery-6
    with pytest.raises(DeliveryFailed, match="1 unsendable"):
        run(fake, [finding(1), finding(2, first_detected_at=None)])
    assert fake.published == []


def test_all_unsendable_is_loud(fake):  # -delivery-9
    with pytest.raises(AllFindingsUnsendable, match="3 findings under scheme stackarmor"):
        run(fake, [finding(i, first_detected_at=None) for i in range(3)])
    assert [p for m, p in fake.request_log if m == "POST"] == []


def test_nothing_selected_is_quiet(fake):
    ctx = run(fake, [])
    assert not any(e[0] == "send" for e in ctx.events)


def test_refused_on_auth():  # -delivery-5
    fake = FakeTrustCenter([7], [ApiKey("other")])
    with pytest.raises(DeliveryFailed, match="account check failed: status 401"):
        run(fake, [finding(1)])


def test_publish_off(fake):  # -delivery-6
    ctx = run(fake, [finding(1)], settings={**SETTINGS, "publish_report": False})
    assert [e[1] for e in ctx.events if e[0] == "send"] == ["ingest"]


def test_key_never_in_failure_text():  # -credential-4
    fake = FakeTrustCenter([7], [ApiKey(KEY)])
    with pytest.raises(DeliveryFailed) as info:
        run(fake, [finding(1)], settings={**SETTINGS, "system_id": 999})  # 404 envelope
    assert KEY not in str(info.value)


def test_io_bounded_by_deadline():  # -delivery-8
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    held: list[socket.socket] = []
    threading.Thread(target=lambda: held.append(listener.accept()[0]), daemon=True).start()
    ctx = Ctx(dry_run=True, deadline_at=datetime.now(UTC) + timedelta(seconds=1))
    client = TrustCenterClient({"api_key": KEY, "base_url": f"http://127.0.0.1:{port}"}, ctx.deadline_at)
    start = datetime.now(UTC)
    response = client.request("GET", "/api/auth/profile/")
    assert response.timed_out and (datetime.now(UTC) - start) < timedelta(seconds=5)
    listener.close()


# --- the self-test (Q128a) ------------------------------------------------------------------


def _self_test(fake: FakeTrustCenter, key: str = KEY):
    from tap_plugin.regscale.self_test import run_self_test

    with fake.serve() as base:
        return run_self_test({"api_key": key, "base_url": base})


def test_self_test_ready(fake):
    result = _self_test(fake)
    assert result.status == "ready" and result.checks[0].context["profile_id"] == 42
    assert fake.request_log == [("GET", "/api/auth/profile/")]  # one read, nothing written


def test_self_test_bad_key_is_misconfigured(fake):
    result = _self_test(fake, key="wrong")
    assert result.status == "misconfigured" and "wrong" not in result.checks[0].message


def test_self_test_unreachable_is_error():
    from tap_plugin.regscale.self_test import run_self_test

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listening
    result = run_self_test({"api_key": KEY, "base_url": f"http://127.0.0.1:{port}"})
    assert result.status == "error"


_SOON = datetime.now(UTC) + timedelta(seconds=30)


@pytest.mark.parametrize("base_url", ["http://trust.example.com", "ftp://trust.example.com", "trust.example.com"])
def test_client_refuses_plaintext_off_loopback(base_url):  # -credential-4 (the key never crosses in clear)
    with pytest.raises(ValueError, match="must be https") as raised:
        TrustCenterClient({"api_key": KEY, "base_url": base_url}, _SOON)
    assert KEY not in str(raised.value)


def test_identity_names_port_and_path():  # -credential-2: two endpoints on one hostname are two accounts
    hosts = {
        TrustCenterClient({"api_key": KEY, "base_url": url}, _SOON).host
        for url in ("https://tc.example.com", "https://tc.example.com:8443", "https://tc.example.com/b")
    }
    assert hosts == {"tc.example.com", "tc.example.com:8443", "tc.example.com/b"}


class _Answers:
    """A client stub: the profile, then one canned ingest answer."""

    host, tenant = "tc.example.com", "-"

    def __init__(self, ingest_body: dict) -> None:
        self._ingest = ingest_body

    def request(self, method: str, path: str, *, json: Any = None):
        from tap_plugin.regscale.delivery import Response

        if path == "/api/auth/profile/":
            return Response(status=200, body={"id": 1})
        return Response(status=202, body=self._ingest)


@pytest.mark.parametrize(
    "body",
    [
        {"accepted": 1, "created": 1, "rejected": []},  # one record unaccounted for
        {"accepted": 1, "created": 1, "rejected": ["not an object"]},  # an unreadable rejection
        {"accepted": 2, "created": 0, "rejected": [], "gap_fill_only": ["x"]},
    ],
)
def test_incomplete_ingest_is_recorded_partial(body):  # -delivery-4
    ctx = Ctx()
    records = build_records([finding(1), finding(2)], source="tap", vdr_scheme="stackarmor", unscored_severity="critical")
    with pytest.raises(DeliveryFailed, match="ingest incomplete"):
        deliver(ctx, _Answers(body), records, SETTINGS, KEY)
    assert ctx.outcomes()[0][0] == "partial"


def test_a_trickled_response_is_bounded_by_the_deadline():  # -delivery-8: wall clock, not inactivity
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def trickle() -> None:
        conn, _ = listener.accept()
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n")
        while not stop.is_set():  # a byte well inside every inactivity timeout, for as long as anyone waits
            try:
                conn.sendall(b" ")
            except OSError:
                return
            stop.wait(0.1)
        conn.close()

    threading.Thread(target=trickle, daemon=True).start()
    deadline = datetime.now(UTC) + timedelta(seconds=1)
    client = TrustCenterClient({"api_key": KEY, "base_url": f"http://127.0.0.1:{port}"}, deadline)
    start = datetime.now(UTC)
    try:
        response = client.request("GET", "/api/auth/profile/")
        assert response.timed_out
        assert datetime.now(UTC) - start < timedelta(seconds=3)
    finally:
        stop.set()
        listener.close()


@pytest.mark.parametrize("profile", [{"id": KEY}, {"id": f"prefix-{KEY}"}, {"id": ""}, {"id": "  "}, {"id": "a:b"}, {"id": "a b"}, {"id": "a\nb"}, {"id": True}, {"id": None}, {"id": 1.5}, {"id": {"x": 1}}, {}])
def test_a_profile_id_that_could_carry_the_key_is_refused(profile):  # -credential-4: nothing from the answer reaches the identity
    class _Profile(_Answers):
        def request(self, method, path, *, json=None):
            from tap_plugin.regscale.delivery import Response

            return Response(status=200, body=profile)

    ctx = Ctx()
    records = build_records([finding(1)], source="tap", vdr_scheme="stackarmor", unscored_severity="critical")
    with pytest.raises(DeliveryFailed, match="account check failed") as raised:
        deliver(ctx, _Profile({}), records, SETTINGS, KEY)
    assert ctx.account is None and KEY not in str(raised.value)


@pytest.mark.parametrize("status", [200, 202, 204])
def test_an_undocumented_publish_answer_is_not_delivered(status):  # -delivery-6: only 201 is documented
    from tap_plugin.regscale.delivery import Response

    class _Publish(_Answers):
        def request(self, method, path, *, json=None):
            if path.endswith("/vdr/publish/"):
                return Response(status=status, body={})
            return super().request(method, path, json=json)

    ctx = Ctx()
    records = build_records([finding(1)], source="tap", vdr_scheme="stackarmor", unscored_severity="critical")
    with pytest.raises(DeliveryFailed, match="undocumented answer"):
        deliver(ctx, _Publish({"accepted": 1, "created": 1, "rejected": []}), records, SETTINGS, KEY)
    assert [o[0] for o in ctx.outcomes()] == ["delivered", "unknown"]


@pytest.mark.parametrize("value", [42, "u_8f3a2c", "0b7c1e9e-2f4a-4e1b-9a7d-3c2b1a0f9e8d"])
def test_a_live_string_or_integer_profile_id_is_kept(value):  # -credential-2: the live service answers a string id
    class _Profile(_Answers):
        def request(self, method, path, *, json=None):
            from tap_plugin.regscale.delivery import Response

            if path == "/api/auth/profile/":
                return Response(status=200, body={"id": value})
            return super().request(method, path, json=json)

    ctx = Ctx()
    records = build_records([finding(1)], source="tap", vdr_scheme="stackarmor", unscored_severity="critical")
    deliver(ctx, _Profile({"accepted": 1, "created": 1, "rejected": []}), records, {**SETTINGS, "publish_report": False}, KEY)
    import json

    assert ctx.account is not None and ctx.account.endswith(":" + json.dumps(value))


def test_integer_and_string_ids_are_different_accounts():  # -credential-2: the ratchet must not conflate them
    from tap_plugin.regscale.delivery import account_identity

    assert account_identity("h", "-", 1) != account_identity("h", "-", "1")
