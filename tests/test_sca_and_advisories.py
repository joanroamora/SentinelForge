"""Tests for offline-first SCA dependency matching, 8-ecosystem version parsers, and OSV packs."""

import asyncio
import io
import json
import zipfile

import pytest
from httpx2 import ASGITransport, AsyncClient
from typer.testing import CliRunner

from sentinelforge.advisory_pack import (
    AdvisoryPackError,
    AdvisoryPackManager,
    load_builtin_advisory_pack,
    parse_advisory_pack_bytes,
    seal_advisory_pack_payload,
)
from sentinelforge.api import create_app
from sentinelforge.cli import app
from sentinelforge.sca import (
    compare_versions,
    evaluate_dependencies,
    extract_dependency_specs,
    parse_version_spec,
)
from sentinelforge.service import AnalysisService


def _zip_from(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_version_parsing_and_comparison_handles_exact_ranges_prereleases_and_unpinned():
    assert parse_version_spec("==2.19.0") == ("2.19.0", "exact")
    assert parse_version_spec("v1.9.1") == ("1.9.1", "exact")
    assert parse_version_spec("4.17.15") == ("4.17.15", "exact")
    assert parse_version_spec(">=2.19.0,<3.0") == ("2.19.0", "lower_bound")
    assert parse_version_spec("^4.17.15") == ("4.17.15", "lower_bound")
    assert parse_version_spec("~> 7.0.0") == ("7.0.0", "lower_bound")
    assert parse_version_spec("") == (None, "unpinned")
    assert parse_version_spec("*") == (None, "unpinned")
    assert parse_version_spec("${log4j.version}") == (None, "unpinned")

    assert compare_versions("2.19.0", "2.31.0") == -1
    assert compare_versions("2.31.0", "2.31.0") == 0
    assert compare_versions("2.32.0", "2.31.0") == 1
    assert compare_versions("1.2.3-rc1", "1.2.3") == -1
    assert compare_versions("7.1.3.1", "7.1.3.2") == -1


def test_manifest_and_lockfile_extractors_cover_eight_ecosystems_and_block_xxe():
    samples = [
        ("requirements.txt", b"requests==2.19.0\nPyYAML>=5.1\nflask\n"),
        ("pyproject.toml", b'[project]\nname="a"\ndependencies=["fastapi==0.100.0", "pydantic>=2.9"]\n'),
        ("poetry.lock", b'[[package]]\nname = "urllib3"\nversion = "1.26.5"\n'),
        ("package.json", b'{"dependencies":{"lodash":"4.17.15","axios":"^1.5.0"}}'),
        ("package-lock.json", b'{"packages":{"node_modules/minimist":{"version":"1.2.5"}}}'),
        ("go.mod", b"module ex.com/a\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n"),
        (
            "pom.xml",
            (
                b"<project><properties><log4j.ver>2.14.1</log4j.ver></properties>"
                b"<dependencies><dependency><groupId>org.apache.logging.log4j</groupId>"
                b"<artifactId>log4j-core</artifactId><version>${log4j.ver}</version>"
                b"</dependency></dependencies></project>"
            ),
        ),
        ("build.gradle", b'dependencies { implementation "org.apache.commons:commons-text:1.9" }\n'),
        ("App.csproj", b'<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>'),
        ("composer.json", b'{"require":{"php":"^8.2","guzzlehttp/guzzle":"7.0.0"}}'),
        ("Gemfile.lock", b"GEM\n  specs:\n    nokogiri (1.15.0)\n"),
        ("Cargo.toml", b'[dependencies]\nhyper = "0.14.0"\n'),
    ]

    all_specs = []
    for path, raw in samples:
        extracted = extract_dependency_specs(path, raw)
        assert extracted, f"Expected dependencies from {path}"
        all_specs.extend(extracted)

    # Anti-XXE: XML containing DOCTYPE / ENTITY must be rejected cleanly with zero results.
    xxe_pom = (
        b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId>"
        b"<version>&xxe;</version></dependency></dependencies></project>"
    )
    assert extract_dependency_specs("pom.xml", xxe_pom) == []
    assert extract_dependency_specs("App.csproj", xxe_pom) == []

    # Match against builtin 46-advisory pack across all 8 ecosystems!
    pack = load_builtin_advisory_pack()
    assert pack.pack_id == "sentinelforge-osv-core" and len(pack.advisories) == 46
    findings, evaluated, unversioned = evaluate_dependencies(all_specs, pack)
    assert evaluated >= 12 and unversioned == 1  # unpinned `flask` counted honestly, never alerted
    cves = {f.cve_id for f in findings}
    assert {
        "CVE-2023-32681",  # requests
        "CVE-2020-14343",  # PyYAML (PEP 503 normalized + lower_bound)
        "CVE-2024-24762",  # fastapi
        "CVE-2023-45803",  # urllib3 from poetry.lock
        "CVE-2021-23337",  # lodash
        "CVE-2023-45857",  # axios
        "CVE-2021-44906",  # minimist from package-lock.json
        "CVE-2023-29401",  # gin
        "CVE-2021-44228",  # Log4Shell with ${log4j.ver} resolved
        "CVE-2022-42889",  # Text4Shell from build.gradle
        "CVE-2024-21907",  # Newtonsoft.Json
        "CVE-2022-31091",  # guzzlehttp/guzzle
        "CVE-2024-34459",  # nokogiri from Gemfile.lock
        "CVE-2024-24576",  # hyper
    }.issubset(cves)

    by_pkg = {f.package.lower(): f for f in findings}
    assert by_pkg["requests"].match_basis == "exact_version_match"
    assert by_pkg["pyyaml"].match_basis == "range_lower_bound_vulnerable"
    assert all(f.verification_status == "unverified" for f in findings)

    # Patched versions yield zero SCA findings.
    safe_specs = extract_dependency_specs(
        "requirements.txt",
        b"requests==2.32.3\nPyYAML==6.0.2\nfastapi==0.115.0\n",
    )
    safe_findings, safe_eval, safe_unver = evaluate_dependencies(safe_specs, pack)
    assert safe_findings == [] and safe_eval == 3 and safe_unver == 0


def test_advisory_pack_verify_install_hmac_signature_tamper_and_rollback(tmp_path):
    store = tmp_path / "adv"
    manager = AdvisoryPackManager(store)
    initial = manager.status()
    assert initial.active_source == "builtin" and initial.can_rollback is False
    with pytest.raises(AdvisoryPackError, match="advisory_rollback_unavailable"):
        manager.rollback()

    builtin_dict = load_builtin_advisory_pack().model_dump(mode="json")
    custom_dict = json.loads(json.dumps(builtin_dict))
    custom_dict["pack_version"] = "1.1.0"
    custom_dict["source"] = "security-team-signed"
    custom_dict["advisories"].append({
        "id": "GHSA-test-0001-demo",
        "cve": "CVE-2026-99999",
        "ecosystem": "PyPI",
        "package": "demo-internal-pkg",
        "introduced": "0",
        "fixed": "2.0.0",
        "last_affected": None,
        "severity": "critical",
        "summary": "Falla sintetica de prueba para validar actualizacion firmada.",
        "remediation": "Actualiza demo-internal-pkg a 2.0.0.",
        "reference_url": "https://osv.dev/vulnerability/GHSA-test-0001-demo",
    })

    # Tampered SHA-256 rejected fail-closed.
    tampered = json.loads(json.dumps(custom_dict))
    with pytest.raises(AdvisoryPackError, match="advisory_sha256_mismatch"):
        parse_advisory_pack_bytes(json.dumps(tampered).encode())

    # Seal with HMAC-SHA256 signing key and test verification under strict signed policy!
    signing_key = b"synthetic-local-test-signing-key-2027"
    signed_payload = seal_advisory_pack_payload(
        custom_dict, signing_key=signing_key, key_id="team-key-1"
    )
    pack_file = tmp_path / "signed_v11.json"
    pack_file.write_text(json.dumps(signed_payload, indent=2), encoding="utf-8")

    # Wrong signing key fails closed.
    with pytest.raises(AdvisoryPackError, match="advisory_signature_invalid"):
        manager.verify_file(tmp_path, "signed_v11.json", signing_key=b"wrong-key", require_signed=True)

    # Unsigned pack rejected when require_signed=True.
    unsigned_file = tmp_path / "unsigned_v11.json"
    unsigned_file.write_text(
        json.dumps(seal_advisory_pack_payload(custom_dict), indent=2), encoding="utf-8"
    )
    with pytest.raises(AdvisoryPackError, match="advisory_signature_required"):
        manager.verify_file(tmp_path, "unsigned_v11.json", signing_key=signing_key, require_signed=True)

    # Valid key passes verification and installs atomically with rollback.
    verified = manager.verify_file(tmp_path, "signed_v11.json", signing_key=signing_key, require_signed=True)
    assert verified.valid is True and verified.signature_verified is True and verified.total_advisories == 47

    installed = manager.install_file(tmp_path, "signed_v11.json", signing_key=signing_key, require_signed=True)
    assert installed.action == "installed" and installed.status.pack_version == "1.1.0"
    assert installed.status.can_rollback is True

    # Corrupted installed file on disk fails closed.
    installed_files = [p for p in store.iterdir() if p.name != "state.json"]
    saved = installed_files[0].read_bytes()
    installed_files[0].write_bytes(saved.replace(b'"critical"', b'"info"', 1))
    with pytest.raises(AdvisoryPackError, match="advisory_store_corrupted"):
        manager.load_active()
    installed_files[0].write_bytes(saved)

    rolled = manager.rollback()
    assert rolled.action == "rolled_back" and rolled.status.active_source == "builtin"


def test_controlled_osv_sync_requires_consent_sends_only_coords_and_updates_project_scans(
    tmp_path, monkeypatch
):
    repo = tmp_path / "sample_proj"
    repo.mkdir()
    (repo / "requirements.txt").write_text("demo-acme-lib==1.0.0\n", encoding="utf-8")
    (repo / "app.py").write_text("SECRET_NEVER_SENT = 'do_not_transmit'\nx = 1\n", encoding="utf-8")

    db = tmp_path / "sca.sqlite3"
    adv_dir = tmp_path / "advisories"
    rp_dir = tmp_path / "rulepacks"
    service = AnalysisService(db, rulepack_dir=rp_dir, advisory_dir=adv_dir)

    # Before sync: clean code + unknown package -> COMPLETED with 0 SCA findings.
    before_case = service.create_directory_scan("sample_proj", root=tmp_path)
    assert before_case.status == "COMPLETED"
    assert before_case.report.total_dependency_findings == 0
    assert before_case.report.dependencies_evaluated == 1

    # Sync without consent fails closed with zero network calls.
    with pytest.raises(AdvisoryPackError, match="advisory_external_consent_required"):
        service.sync_project_advisories("sample_proj", allow_external=False, root=tmp_path)

    # Sync with explicit consent + fake OSV client: verify ONLY package coordinates are transmitted!
    captured_requests: list[dict] = []

    def fake_post(url: str, payload: dict) -> dict:
        captured_requests.append({"url": url, "payload": payload})
        return {"results": [{"vulns": [{"id": "GHSA-sync-0001-test"}]}]}

    def fake_get(url: str) -> dict:
        assert url.endswith("GHSA-sync-0001-test")
        return {
            "id": "GHSA-sync-0001-test",
            "aliases": ["CVE-2026-54321"],
            "summary": "Vulnerabilidad sincronizada desde OSV para demo-acme-lib.",
            "database_specific": {"severity": "CRITICAL"},
            "affected": [{
                "package": {"ecosystem": "PyPI", "name": "demo-acme-lib"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
            }],
        }

    receipt = service.sync_project_advisories(
        "sample_proj",
        allow_external=True,
        root=tmp_path,
        post_json=fake_post,
        get_json=fake_get,
    )
    assert receipt.action == "synced" and receipt.added_advisories == 1 and receipt.queried_packages == 1
    assert receipt.status.pack_version == "1.0.1-osv"
    sent_json = json.dumps(captured_requests)
    assert "demo-acme-lib" in sent_json and "1.0.0" in sent_json
    assert "SECRET_NEVER_SENT" not in sent_json and "do_not_transmit" not in sent_json

    # Re-scan same project -> NEW proj-<sha256> ID, PARTIAL status, detects synced CVE-2026-54321!
    after_case = service.create_directory_scan("sample_proj", root=tmp_path)
    assert after_case.id != before_case.id
    assert after_case.status == "PARTIAL"
    assert after_case.report.total_dependency_findings == 1
    assert after_case.report.dependency_findings[0].cve_id == "CVE-2026-54321"
    assert after_case.report.advisory_pack_version == "1.0.1-osv"

    # HTTP GET /v1/advisories/status + CLI commands & pretty rendering!
    async def check_http():
        async with AsyncClient(
            transport=ASGITransport(app=create_app(service=service)), base_url="http://local"
        ) as client:
            resp = await client.get("/v1/advisories/status")
            assert resp.status_code == 200
            body = resp.json()
            assert body["pack_version"] == "1.0.1-osv" and body["can_rollback"] is True
            home = (await client.get("/")).text
            assert 'id="proj-sca-card"' in home

    asyncio.run(check_http())

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINELFORGE_DATABASE_PATH", str(db))
    monkeypatch.setenv("SENTINELFORGE_ADVISORY_DIR", str(adv_dir))
    monkeypatch.setenv("SENTINELFORGE_RULEPACK_DIR", str(rp_dir))
    monkeypatch.setenv("NO_COLOR", "1")
    runner = CliRunner()

    st = runner.invoke(app, ["--no-animation", "advisories-status", "--format", "pretty"])
    assert st.exit_code == 0 and "1.0.1-osv" in st.stdout and "\x1b" not in st.stdout

    no_consent = runner.invoke(app, ["--no-animation", "advisories-sync", "sample_proj"])
    assert no_consent.exit_code == 2 and "advisory_external_consent_required" in no_consent.output

    rep_pretty = runner.invoke(
        app, ["--no-animation", "project-report", after_case.id, "--format", "pretty"]
    )
    assert rep_pretty.exit_code == 0
    assert "CVE-2026-54321" in rep_pretty.stdout and "Dependencias vulnerables (SCA / OSV" in rep_pretty.stdout

    rb = runner.invoke(app, ["--no-animation", "advisories-rollback", "--format", "pretty"])
    assert rb.exit_code == 0 and "1.0.0" in rb.stdout

    # Also verify ZIP scan catches SCA CVEs end-to-end.
    archive = _zip_from([
        ("svc/requirements.txt", b"requests==2.19.0\n"),
        ("svc/main.py", b"x = 1\n"),
    ])
    zip_case = service.create_zip_scan("vuln_deps.zip", archive)
    assert zip_case.status == "PARTIAL"
    assert zip_case.report.total_signals == 0
    assert zip_case.report.total_dependency_findings >= 1
    assert any(f.cve_id == "CVE-2023-32681" for f in zip_case.report.dependency_findings)
