"""Tests for SARIF 2.1.0 export, safe SARIF output, API/CLI endpoints, and CI/CD policy exit codes."""

import asyncio
import io
import json
import zipfile

import pytest
from httpx2 import ASGITransport, AsyncClient
from typer.testing import CliRunner

from sentinelforge.api import create_app
from sentinelforge.cli import app
from sentinelforge.sarif import (
    SARIF_SCHEMA_URL,
    SARIF_VERSION,
    SarifExportError,
    write_sarif_file,
)
from sentinelforge.service import AnalysisService


def _zip_from(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def _assert_valid_sarif_210(doc: dict) -> None:
    assert doc["$schema"] == SARIF_SCHEMA_URL
    assert doc["version"] == SARIF_VERSION
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "SentinelForge"
    assert isinstance(driver["semanticVersion"], str) and driver["semanticVersion"]
    rule_ids = {rule["id"] for rule in driver["rules"]}
    for rule in driver["rules"]:
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note"}
        assert "security" in rule["properties"]["tags"]
        float(rule["properties"]["security-severity"])
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        assert res["partialFingerprints"]["primaryLocationLineHash"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"]
        region = loc["region"]
        assert region["startLine"] >= 1
        if "endLine" in region:
            assert region["endLine"] >= region["startLine"]
        assert res["properties"]["verification_status"] == "unverified"
    assert isinstance(run["invocations"], list) and len(run["invocations"]) == 1


def test_sarif_210_export_covers_project_and_single_file_without_leaking_secrets(tmp_path):
    db = tmp_path / "sarif.sqlite3"
    service = AnalysisService(db, rulepack_dir=tmp_path / "rp", advisory_dir=tmp_path / "adv")
    fake_aws = "AKIA" + "111122223333DEMO"
    archive = _zip_from([
        ("backend/run.py", b"import subprocess\nsubprocess.run(cmd, shell=True)\n"),
        ("backend/broken.py", b"def bad(\n"),
        ("web/cfg.js", f'export const k = "{fake_aws}";\n'.encode()),
        ("requirements.txt", b"requests==2.19.0\n"),
        ("Dockerfile", b"FROM python:latest\n"),
    ])
    proj_case = service.create_zip_scan("demo.zip", archive)
    proj_sarif = service.export_sarif(proj_case.id)
    _assert_valid_sarif_210(proj_sarif)

    run = proj_sarif["runs"][0]
    result_rule_ids = {r["ruleId"] for r in run["results"]}
    assert {"SF-PY-001", "SF-SEC-001", "SF-DOCKER-001", "SF-DOCKER-002", "SCA:CVE-2023-32681"}.issubset(
        result_rule_ids
    )
    # Technical error in backend/broken.py is reported in toolExecutionNotifications, separate from alerts.
    notifications = run["invocations"][0].get("toolExecutionNotifications") or []
    assert any("backend/broken.py" in n["message"]["text"] for n in notifications)
    # Secret value must NEVER appear anywhere in SARIF output.
    assert fake_aws not in json.dumps(proj_sarif)

    # Single-file ScanCase SARIF export.
    single_case = service.create_source_scan(
        "one.py", b"import subprocess\nsubprocess.run(cmd, shell=True)\n"
    )
    single_sarif = service.export_sarif(single_case.id)
    _assert_valid_sarif_210(single_sarif)
    assert [r["ruleId"] for r in single_sarif["runs"][0]["results"]] == ["SF-PY-001"]

    # Safe SARIF file writing rejects path traversal, absolute paths, and bad extensions.
    saved = write_sarif_file(tmp_path, "reports/out.sarif", proj_sarif)
    assert saved == "reports/out.sarif"
    assert json.loads((tmp_path / "reports" / "out.sarif").read_text(encoding="utf-8")) == proj_sarif
    for bad in ("../escape.sarif", "/abs/out.sarif", "out.py", "CON.sarif"):
        with pytest.raises(SarifExportError):
            write_sarif_file(tmp_path, bad, proj_sarif)


def test_ci_scan_exit_codes_policies_non_interactive_and_api_sarif_routes(tmp_path, monkeypatch):
    db = tmp_path / "ci.sqlite3"
    rp_dir = tmp_path / "rp"
    adv_dir = tmp_path / "adv"

    clean_dir = tmp_path / "clean_app"
    clean_dir.mkdir()
    (clean_dir / "safe.py").write_bytes(b"import subprocess\nsubprocess.run(['ls'], shell=False)\n")

    vuln_dir = tmp_path / "vuln_app"
    vuln_dir.mkdir()
    (vuln_dir / "app.py").write_bytes(b"import subprocess\nsubprocess.run(cmd, shell=True)\n")
    (vuln_dir / "requirements.txt").write_bytes(b"requests==2.19.0\n")

    partial_dir = tmp_path / "partial_app"
    partial_dir.mkdir()
    (partial_dir / "ok.py").write_bytes(b"x = 1\n")
    (partial_dir / "broken.py").write_bytes(b"def oops(\n")

    broken_dir = tmp_path / "broken_app"
    broken_dir.mkdir()
    (broken_dir / "broken.py").write_bytes(b"def oops(\n")

    zip_path = tmp_path / "bundle.zip"
    zip_path.write_bytes(_zip_from([("app/main.py", b"eval(x)\n")]))

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINELFORGE_DATABASE_PATH", str(db))
    monkeypatch.setenv("SENTINELFORGE_RULEPACK_DIR", str(rp_dir))
    monkeypatch.setenv("SENTINELFORGE_ADVISORY_DIR", str(adv_dir))
    monkeypatch.setenv("NO_COLOR", "1")
    runner = CliRunner()

    # 1. Clean repo -> PASS (exit code 0) + writes SARIF.
    res_clean = runner.invoke(
        app,
        ["--no-animation", "ci-scan", "clean_app", "--sarif-out", "clean.sarif", "--format", "json"],
        input="",
    )
    assert res_clean.exit_code == 0, res_clean.output
    clean_data = json.loads(res_clean.stdout)
    assert clean_data["verdict"] == "PASS" and clean_data["sarif_output"] == "clean.sarif"
    _assert_valid_sarif_210(json.loads((tmp_path / "clean.sarif").read_text(encoding="utf-8")))

    # 2. Vulnerable repo under default `--policy fail --fail-on high` -> FAIL (exit code 1).
    res_fail = runner.invoke(
        app,
        ["--no-animation", "ci-scan", "vuln_app", "--sarif-out", "vuln.sarif", "--format", "json"],
        input="",
    )
    assert res_fail.exit_code == 1
    fail_data = json.loads(res_fail.stdout)
    assert fail_data["verdict"] == "FAIL" and fail_data["findings_at_or_above_threshold"] >= 2
    assert fail_data["pending_review"] is True and fail_data["non_interactive"] is True
    _assert_valid_sarif_210(json.loads((tmp_path / "vuln.sarif").read_text(encoding="utf-8")))

    # 3. Same vulnerable repo under `--policy warn --fail-on high` -> WARN (exit code 0, non-blocking).
    res_warn = runner.invoke(
        app,
        ["--no-animation", "ci-scan", "vuln_app", "--policy", "warn", "--format", "pretty"],
        input="",
    )
    assert res_warn.exit_code == 0
    assert "WARN (código de salida 0)" in res_warn.stdout and "\x1b" not in res_warn.stdout

    # 4. Threshold filtering: `--fail-on critical` passes when only high/warning exist.
    res_crit = runner.invoke(
        app,
        ["--no-animation", "ci-scan", "vuln_app", "--policy", "fail", "--fail-on", "critical", "--format", "json"],
        input="",
    )
    assert res_crit.exit_code == 0 and json.loads(res_crit.stdout)["verdict"] == "PASS"

    # 5. Incomplete scan under `--strict-partial` -> PARTIAL (exit code 3).
    res_partial = runner.invoke(
        app,
        ["--no-animation", "ci-scan", "partial_app", "--strict-partial", "--format", "json"],
        input="",
    )
    assert res_partial.exit_code == 3 and json.loads(res_partial.stdout)["verdict"] == "PARTIAL"

    # 6. All-error technical failure -> ERROR (exit code 2).
    res_err = runner.invoke(
        app,
        ["--no-animation", "ci-scan", "broken_app", "--format", "json"],
        input="",
    )
    assert res_err.exit_code == 2 and json.loads(res_err.stdout)["verdict"] == "ERROR"

    # 7. ZIP mode in CI scan -> FAIL (exit code 1) on eval(x).
    res_zip = runner.invoke(
        app,
        ["--no-animation", "ci-scan", "bundle.zip", "--zip", "--no-save", "--format", "json"],
        input="",
    )
    assert res_zip.exit_code == 1
    assert json.loads(res_zip.stdout)["analysis_id"] is None

    # 8. CLI `export-sarif` for saved project case.
    saved_id = fail_data["analysis_id"]
    exp_cli = runner.invoke(app, ["--no-animation", "export-sarif", saved_id, "--out", "exported.sarif"])
    assert exp_cli.exit_code == 0
    _assert_valid_sarif_210(json.loads((tmp_path / "exported.sarif").read_text(encoding="utf-8")))

    # 9. HTTP API `/v1/project-scans/{id}/sarif`, `/v1/local-scans/{id}/sarif`, and Web buttons.
    service = AnalysisService(db, rulepack_dir=rp_dir, advisory_dir=adv_dir)
    single = service.create_source_scan("s.py", b"import subprocess\nsubprocess.run(c, shell=True)\n")

    async def check_http():
        async with AsyncClient(
            transport=ASGITransport(app=create_app(service=service)), base_url="http://local"
        ) as client:
            home = (await client.get("/")).text
            assert 'id="download-project-sarif"' in home
            assert 'id="download-case-sarif"' in home

            p_resp = await client.get(f"/v1/project-scans/{saved_id}/sarif")
            assert p_resp.status_code == 200
            assert "application/sarif+json" in p_resp.headers["content-type"]
            _assert_valid_sarif_210(p_resp.json())

            s_resp = await client.get(f"/v1/local-scans/{single.id}/sarif")
            assert s_resp.status_code == 200
            assert "application/sarif+json" in s_resp.headers["content-type"]
            _assert_valid_sarif_210(s_resp.json())

            assert (await client.get("/v1/project-scans/missing/sarif")).status_code == 404
            assert (await client.get("/v1/local-scans/missing/sarif")).status_code == 404

    asyncio.run(check_http())
