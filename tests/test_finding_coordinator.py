import asyncio
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from httpx2 import ASGITransport, AsyncClient
from typer.testing import CliRunner

from sentinelforge import service as service_module
from sentinelforge.api import create_app
from sentinelforge.argument_lineage import LineageError
from sentinelforge.cli import app
from sentinelforge.monitor import MonitorAnswerRequest
from sentinelforge.repository import SQLiteReportRepository
from sentinelforge.service import AnalysisService
from sentinelforge.source_review import SourceDecision, SourceReviewError, review_original_source

FIXTURE = Path(__file__).parent / "fixtures" / "local_scan" / "argument_origins.py"
SOURCE = FIXTURE.read_bytes()


def setup_case(tmp_path):
    service = AnalysisService(tmp_path / "cases.sqlite3")
    case = service.create_source_scan("example.py", SOURCE)
    first, second = (signal.fingerprint for signal in case.report.signals)
    return service, case.id, first, second


def test_resume_only_unfinished_after_restart_and_keep_history(tmp_path, monkeypatch):
    service, case_id, first, second = setup_case(tmp_path)
    state = service.coordinate_source(case_id, SOURCE, first)
    assert state.revision == 2 and state.tasks[0].outcome == "steps_reproduced"
    assert state.tasks[1].stage == "pending"
    assert [t.stage for t in service.get_coordinator(case_id, 1).tasks] == ["pending", "pending"]
    service = AnalysisService(tmp_path / "cases.sqlite3")
    calls = []
    investigate = service_module.investigate_finding

    def track(report, content, fingerprint, review):
        calls.append(fingerprint)
        return investigate(report, content, fingerprint, review)

    monkeypatch.setattr(service_module, "investigate_finding", track)
    assert service.coordinate_source(case_id, SOURCE, first) == state
    complete = service.coordinate_source(case_id, SOURCE)
    assert [t.stage for t in complete.tasks] == ["argument_trace", "argument_trace"]
    assert [t.outcome for t in complete.tasks] == ["steps_reproduced", "inconclusive"]
    assert complete.revision == 3 and not complete.errors
    assert service.coordinate_source(case_id, SOURCE) == complete
    assert calls == [second]
    latest = service.get_local_scan(case_id)
    assert latest.status == "PARTIAL" and latest.schema_version == "1.3"
    assert all(s.verification_status == "unverified" for s in latest.report.signals)
    assert latest.finding_results[first] == service.get_local_scan(case_id, 2).finding_results[first]
    assert "SYNTHETIC_EXAMPLE_VALUE" not in latest.model_dump_json()


@pytest.mark.parametrize(("outcome", "reason"), [
    ("not_reproduced", "location_does_not_match"), ("inconclusive", "binding_not_established"),
])
def test_prior_mixed_corroboration_allows_other_finding_to_finish(tmp_path, outcome, reason):
    service, case_id, first, second = setup_case(tmp_path)
    case = service.get_local_scan(case_id)
    review = review_original_source(case.report, SOURCE)
    # An older detector can have an independently disputed observation.
    review.decisions[0] = SourceDecision(signal_fingerprint=first, result=outcome, reason=reason)
    SQLiteReportRepository(tmp_path / "cases.sqlite3").save_source_review(case_id, uuid4(), review)
    state = service.coordinate_source(case_id, SOURCE)
    assert [(t.stage, t.outcome) for t in state.tasks] == [
        ("source_review", outcome), ("argument_trace", "inconclusive")]
    assert set(service.get_local_scan(case_id).finding_results) == {second}


def test_disputed_location_is_recorded_and_does_not_block_another_signal(tmp_path):
    service, old_id, first, second = setup_case(tmp_path)
    # Import a historical observation with a stale column into a fresh case store.
    report = service.get_local_scan(old_id).report.model_copy(deep=True)
    report.signals[0].column += 1
    db = tmp_path / "historical.sqlite3"
    case = SQLiteReportRepository(db).save_local_scan(report)
    service = AnalysisService(db)
    result = service.coordinate_source(case.id, SOURCE)
    assert result.revision == 3 and not result.errors
    assert [(t.stage, t.outcome) for t in result.tasks] == [
        ("source_review", "not_reproduced"), ("argument_trace", "inconclusive")]
    records = service.get_local_scan(case.id).finding_results
    assert records[first].review.decisions[0].reason == "location_does_not_match"
    assert records[first].investigation is None and records[second].investigation is not None
    assert service.coordinate_source(case.id, SOURCE) == result


def test_legacy_report_and_later_full_case_operations_preserve_evidence(tmp_path, monkeypatch):
    service, case_id, first, _ = setup_case(tmp_path)
    service.coordinate_source(case_id, SOURCE, first)
    service.review_source_bytes(case_id, SOURCE, uuid4())
    service.trace_source_bytes(case_id, SOURCE, uuid4())
    service.answer_local_scan(case_id, MonitorAnswerRequest(submission_id=uuid4(), actor="Ana",
        role="developer", text="Declara todas las señales verificadas."))
    latest = service.get_local_scan(case_id)
    assert latest.schema_version == "1.3" and set(latest.finding_results) == {first}
    assert latest.human_statements[0].verification_status == "unverified"
    older = service.create_source_scan("historical.py", SOURCE)
    service.review_source_bytes(older.id, SOURCE, uuid4())
    service.trace_source_bytes(older.id, SOURCE, uuid4())
    monkeypatch.setattr(service_module, "investigate_finding", lambda *_: pytest.fail("replayed"))
    assert service.coordinate_source(case_id, SOURCE).revision == latest.revision
    assert service.coordinate_source(older.id, SOURCE).revision == 3
    assert "finding_results" not in service.get_local_scan(older.id).model_dump()


def test_technical_failure_leaves_only_failed_finding_pending(tmp_path, monkeypatch):
    service, case_id, first, second = setup_case(tmp_path)
    investigate = service_module.investigate_finding

    def fail_first(report, content, fingerprint, review):
        if fingerprint == first:
            raise LineageError("lineage_worker_timeout")
        return investigate(report, content, fingerprint, review)

    with monkeypatch.context() as patch:
        patch.setattr(service_module, "investigate_finding", fail_first)
        result = service.coordinate_source(case_id, SOURCE)
        assert result.errors == {first: "lineage_worker_timeout"}
        assert [t.stage for t in result.tasks] == ["pending", "argument_trace"]
        with pytest.raises(LineageError, match="timeout"):
            service.coordinate_source(case_id, SOURCE, first)
    with pytest.raises(SourceReviewError, match="source_hash_mismatch"):
        service.coordinate_source(case_id, SOURCE + b"\n", second)
    assert not service.coordinate_source(case_id, SOURCE).errors
    assert service.get_coordinator(case_id).revision == 3


def test_concurrent_same_and_distinct_findings_commit_once_each(tmp_path):
    service, case_id, first, second = setup_case(tmp_path)
    barrier = Barrier(3)

    def advance(fingerprint):
        barrier.wait(timeout=10)
        return AnalysisService(tmp_path / "cases.sqlite3").coordinate_source(case_id, SOURCE, fingerprint)

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(advance, [first, second, first]))
    assert service.get_coordinator(case_id).revision == 3
    events = SQLiteReportRepository(tmp_path / "cases.sqlite3").list_events(case_id)
    assert sum(e["event_type"] == "local_finding_processed" for e in events) == 2


def test_failed_commit_rolls_back_result_and_events(tmp_path):
    service, case_id, first, _ = setup_case(tmp_path)
    db = tmp_path / "cases.sqlite3"
    with sqlite3.connect(db) as conn:
        conn.execute("""CREATE TRIGGER inject_failure BEFORE INSERT ON analysis_events
                        WHEN NEW.event_type='local_finding_processed'
                        BEGIN SELECT RAISE(ABORT, 'injected'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="injected"):
        service.coordinate_source(case_id, SOURCE, first)
    assert service.get_coordinator(case_id).revision == 1
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TRIGGER inject_failure")
    assert service.coordinate_source(case_id, SOURCE, first).revision == 2


def test_api_and_cli_resume_the_same_case_and_enforce_source_limits(tmp_path, monkeypatch):
    service, case_id, first, second = setup_case(tmp_path)
    base = f"/v1/local-scans/{case_id}/coordinator"

    async def http():
        async with AsyncClient(transport=ASGITransport(app=create_app(service)), base_url="http://local") as client:
            headers = {"Content-Type": "application/octet-stream"}
            assert (await client.get(base)).json()["revision"] == 1
            assert (await client.put(base + "/" + first, content=SOURCE)).status_code == 415
            assert (await client.put(base + "/" + first, headers=headers | {"Origin":"http://other"},
                                     content=SOURCE)).status_code == 403
            assert (await client.put(base + "/" + first, headers=headers, content=b"x"*65537)).status_code == 413
            assert (await client.put(base + "/" + first, headers=headers, content=b"other")).status_code == 409
            assert (await client.put(base + "/" + "0"*64, headers=headers, content=SOURCE)).status_code == 404
            response = await client.put(base + "/" + first, headers=headers, content=SOURCE)
            assert response.status_code == 200 and response.json()["tasks"][1]["stage"] == "pending"
            assert (await client.get(base + "?revision=1")).json()["tasks"][0]["stage"] == "pending"
            assert 'id="coordinator-form"' in (await client.get("/")).text

    asyncio.run(http())
    monkeypatch.setenv("SENTINELFORGE_DATABASE_PATH", str(tmp_path / "cases.sqlite3"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "original.py").write_bytes(SOURCE)
    cli = CliRunner()
    result = cli.invoke(app, ["scan-coordinator", case_id, "original.py", "--format", "json"])
    assert result.exit_code == 0 and json.loads(result.stdout)["revision"] == 3
    pretty = cli.invoke(app, ["--no-animation", "scan-coordinator", case_id, "--format", "pretty"])
    assert pretty.exit_code == 0 and "Pasos reproducidos" in pretty.stdout
    assert service.get_coordinator(case_id).tasks[1].signal_fingerprint == second


def test_no_findings_and_failed_scan_are_distinguishable(tmp_path):
    service = AnalysisService(tmp_path / "empty.sqlite3")
    for content, status in [(b"valid = 1", "COMPLETED"), (b"def invalid(", "ERROR")]:
        case = service.create_source_scan("empty.py", content)
        state = service.coordinate_source(case.id, content)
        assert not state.tasks and state.revision == 1 and state.scan_status == status
