"""Tests for declarative updatable rulepacks, Python F1-F5 AST, redacted secrets, and Dockerfile."""

import asyncio
import io
import json
import sqlite3
import zipfile

import pytest
from httpx2 import ASGITransport, AsyncClient
from typer.testing import CliRunner

from sentinelforge.api import create_app
from sentinelforge.cli import app
from sentinelforge.detectors import (
    scan_dockerfile_with_rulepack,
    scan_python_with_rulepack,
    scan_secrets_with_rulepack,
)
from sentinelforge.project_scan import scan_zip_bytes
from sentinelforge.rulepack import (
    RulepackError,
    RulepackManager,
    load_builtin_rulepack,
    parse_rulepack_bytes,
    seal_rulepack_payload,
)
from sentinelforge.service import AnalysisService


def _zip_from(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def _synthetic_secrets() -> dict[str, str]:
    """Construct synthetic test tokens dynamically so literal keys never live in source."""
    return {
        "aws": "AKIA" + "0123456789ABCDEF",
        "github": "ghp_" + ("aB12cD34eF56" * 3),
        "google": "AIza" + ("SyA0123456789abcdef_-" + "0123456789abcd"),
        "stripe": "sk_" + "live_" + ("0123456789abcdef" * 2),
        "pem": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "uri": "postgresql://" + "svcuser:" + "Sup3rS3cr3tPass!@db.internal:5432/app",
    }


def test_builtin_rulepack_integrity_and_local_update_rollback_lifecycle(tmp_path):
    builtin = load_builtin_rulepack()
    assert builtin.pack_id == "sentinelforge-core"
    assert builtin.pack_version == "1.1.0"
    assert len(builtin.rules) == 50
    assert set(builtin.rules_by_family()) == {
        "F1_COMMAND_INJECTION",
        "F2_DYNAMIC_EXEC",
        "F3_UNSAFE_DESERIALIZATION",
        "F4_SQL_INJECTION",
        "F5_WEAK_CRYPTO_TLS",
        "F6_XSS_AND_MEMORY",
        "SEC_SECRETS",
        "INFRA_DOCKERFILE",
    }

    store = tmp_path / "packs"
    manager = RulepackManager(store)
    initial = manager.status()
    assert initial.active_source == "builtin"
    assert initial.can_rollback is False
    with pytest.raises(RulepackError, match="rulepack_rollback_unavailable"):
        manager.rollback()

    # Build a valid custom v1.2.0 pack (adding a custom secret rule) and verify/install/rollback.
    custom_dict = builtin.model_dump(mode="json")
    custom_dict["pack_version"] = "1.2.0"
    custom_dict["source"] = "local-security-team"
    custom_dict["rules"].append({
        "id": "SF-SEC-099",
        "family": "SEC_SECRETS",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "severity": "high",
        "kind": "regex_secret",
        "languages": ["all"],
        "check": "regex_match",
        "pattern": r"\bSFTOK_[A-Z0-9]{16}\b",
        "title": "Token interno de prueba",
        "message": "Token interno detectado (redactado).",
        "remediation": "Rota el token interno.",
        "enabled": True,
    })
    sealed_v12 = seal_rulepack_payload(custom_dict)
    pack_file = tmp_path / "core_v12.json"
    pack_file.write_text(json.dumps(sealed_v12, indent=2), encoding="utf-8")

    verified = manager.verify_file(tmp_path, "core_v12.json")
    assert verified.valid is True and verified.pack_version == "1.2.0" and verified.total_rules == 51
    assert manager.status().pack_version == "1.1.0"  # verify does not mutate state

    installed = manager.install_file(tmp_path, "core_v12.json")
    assert installed.action == "installed"
    assert installed.status.active_source == "installed"
    assert installed.status.pack_version == "1.2.0"
    assert installed.status.can_rollback is True
    assert "builtin:sentinelforge-core@1.1.0" == installed.status.rollback_target

    # Idempotent reinstall of identical pack does not duplicate history.
    again = manager.install_file(tmp_path, "core_v12.json")
    assert again.action == "already_active"

    # Tampering the installed file on disk fails closed instead of running unverified rules.
    active_files = [p for p in store.iterdir() if p.name != "state.json"]
    assert len(active_files) == 1
    saved_bytes = active_files[0].read_bytes()
    active_files[0].write_bytes(saved_bytes.replace(b'"enabled": true', b'"enabled": false', 1))
    with pytest.raises(RulepackError, match="rulepack_store_corrupted"):
        manager.load_active()
    active_files[0].write_bytes(saved_bytes)

    # Atomic rollback restores builtin 1.1.0 cleanly.
    rolled = manager.rollback()
    assert rolled.action == "rolled_back"
    assert rolled.status.active_source == "builtin"
    assert rolled.status.pack_version == "1.1.0"
    assert rolled.status.can_rollback is False


def test_rulepack_rejects_tampering_redos_duplicate_ids_and_extra_fields():
    builtin = load_builtin_rulepack().model_dump(mode="json")

    # 1. Tampered SHA-256 rejected.
    tampered = json.loads(json.dumps(builtin))
    tampered["rules"][0]["enabled"] = False
    with pytest.raises(RulepackError, match="rulepack_sha256_mismatch"):
        parse_rulepack_bytes(json.dumps(tampered).encode("utf-8"))

    # 2. Extra / executable field rejected by strict Contract (extra="forbid").
    extra = json.loads(json.dumps(builtin))
    extra["python_hook"] = "import os"
    with pytest.raises(RulepackError, match="rulepack_invalid_schema"):
        parse_rulepack_bytes(json.dumps(extra).encode("utf-8"))

    # 3. Catastrophic backtracking (ReDoS) regex rejected.
    redos = json.loads(json.dumps(builtin))
    redos["rules"].append({
        "id": "SF-SEC-090",
        "family": "SEC_SECRETS",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "severity": "high",
        "kind": "regex_secret",
        "languages": ["all"],
        "check": "regex_match",
        "pattern": r"(a+)+b",
        "title": "ReDoS pattern",
        "message": "Should never pass validation.",
        "remediation": "Fix regex.",
        "enabled": True,
    })
    with pytest.raises(RulepackError, match="rulepack_pattern_redos_rejected"):
        parse_rulepack_bytes(json.dumps(redos).encode("utf-8"))

    # 4. Empty-matching regex rejected.
    empty_re = json.loads(json.dumps(builtin))
    empty_re["rules"].append({
        "id": "SF-SEC-091",
        "family": "SEC_SECRETS",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "severity": "high",
        "kind": "regex_secret",
        "languages": ["all"],
        "check": "regex_match",
        "pattern": r"[a-z]*",
        "title": "Empty match",
        "message": "Should never pass validation.",
        "remediation": "Require non-empty match.",
        "enabled": True,
    })
    with pytest.raises(RulepackError, match="rulepack_pattern_matches_empty"):
        parse_rulepack_bytes(json.dumps(empty_re).encode("utf-8"))

    # 5. Unsupported python_ast check ID rejected.
    bad_check = json.loads(json.dumps(builtin))
    bad_check["rules"][0]["check"] = "exec_arbitrary_code"
    with pytest.raises(RulepackError, match="rulepack_invalid_python_rule"):
        parse_rulepack_bytes(json.dumps(bad_check).encode("utf-8"))


def test_python_five_security_families_positive_and_negative_without_executing():
    pack = load_builtin_rulepack()
    vulnerable = (
        b"import os, subprocess, pickle, yaml, hashlib, requests, ssl\n"
        b"raise RuntimeError('MUST_NEVER_EXECUTE')\n"
        b"def all_families(cmd, expr, blob, uid, cur):\n"
        b"    subprocess.run(cmd, shell=True)\n"
        b"    os.system(cmd)\n"
        b"    eval(expr)\n"
        b"    pickle.loads(blob)\n"
        b"    yaml.load(blob)\n"
        b"    cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
        b"    cur.execute('DELETE FROM items WHERE id = ' + uid)\n"
        b"    hashlib.md5(b'pw')\n"
        b"    requests.get('https://example.invalid', verify=False)\n"
        b"    ssl._create_unverified_context()\n"
    )
    status, signals, errors = scan_python_with_rulepack("vuln.py", vulnerable, pack)
    assert status == "COMPLETED" and not errors
    found_ids = {s.rule_id for s in signals}
    assert found_ids == {
        "SF-PY-001", "SF-PY-001B", "SF-PY-002", "SF-PY-003", "SF-PY-004", "SF-PY-005"
    }
    assert all(s.verification_status == "unverified" and s.cwe.startswith("CWE-") for s in signals)

    safe = (
        b"import ast, hashlib, requests, subprocess, yaml\n"
        b"class Model:\n"
        b"    def eval(self): return True\n"
        b"def clean(args, text, uid, cur):\n"
        b"    subprocess.run(args, shell=False)\n"
        b"    ast.literal_eval(text)\n"
        b"    Model().eval()\n"
        b"    yaml.safe_load(text)\n"
        b"    yaml.load(text, Loader=yaml.SafeLoader)\n"
        b"    cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
        b"    cur.execute('SELECT * ' + 'FROM users')\n"
        b"    hashlib.sha256(b'ok')\n"
        b"    hashlib.md5(b'etag', usedforsecurity=False)\n"
        b"    requests.get('https://example.invalid', verify=True)\n"
    )
    safe_status, safe_signals, safe_errors = scan_python_with_rulepack("safe.py", safe, pack)
    assert safe_status == "COMPLETED" and not safe_errors and safe_signals == []


def test_cross_language_secret_detection_never_leaks_secret_values_into_report_or_sqlite(tmp_path):
    pack = load_builtin_rulepack()
    sec = _synthetic_secrets()

    # Check direct secret scanner across all 6 patterns.
    blob = "\n".join(f"const k_{name} = '{val}';" for name, val in sec.items()).encode("utf-8")
    signals = scan_secrets_with_rulepack("web/config.ts", blob, pack)
    assert {s.rule_id for s in signals} == {
        "SF-SEC-001", "SF-SEC-002", "SF-SEC-003", "SF-SEC-004", "SF-SEC-005", "SF-SEC-006"
    }
    for sig in signals:
        assert "[REDACTED]" in sig.call

    # Run full project ZIP scan across JS, Go, Java, and Python and verify SQLite has ZERO secret bytes!
    archive = _zip_from([
        ("svc/auth.go", f'package auth\nconst Key = "{sec["aws"]}"\n'.encode()),
        ("web/client.js", f'export const tok = "{sec["github"]}";\n'.encode()),
        ("api/Db.java", f'class Db {{ String u = "{sec["uri"]}"; }}\n'.encode()),
        ("backend/pay.py", f'STRIPE = "{sec["stripe"]}"\n'.encode()),
    ])
    db = tmp_path / "redacted.sqlite3"
    service = AnalysisService(db, rulepack_dir=tmp_path / "packs")
    case = service.create_zip_scan("secrets.zip", archive)
    assert case.report.files_scanned == 4
    assert case.report.total_signals == 4
    serialized = case.model_dump_json()
    with sqlite3.connect(db) as conn:
        dump = "".join(conn.iterdump())
    for secret_val in sec.values():
        assert secret_val not in serialized
        assert secret_val not in dump


def test_dockerfile_rules_detect_risks_and_allow_hardened_multistage_file():
    pack = load_builtin_rulepack()
    secret_val = "SuperSecretTokenValue12345"
    risky = (
        "FROM python:latest\n"
        f"ENV DB_PASSWORD={secret_val}\n"
        "RUN curl -fsSL https://example.invalid/install.sh | bash\n"
        "USER root\n"
    ).encode()
    signals = scan_dockerfile_with_rulepack("Dockerfile", risky, pack)
    assert {s.rule_id for s in signals} == {
        "SF-DOCKER-001", "SF-DOCKER-002", "SF-DOCKER-003", "SF-DOCKER-004"
    }
    # Secret value in ENV must never be echoed in the finding.
    assert secret_val not in json.dumps([s.model_dump(mode="json") for s in signals])

    hardened = (
        b"FROM python:3.12-slim AS builder\n"
        b"ARG API_TOKEN\n"
        b"RUN pip install --no-cache-dir .\n"
        b"FROM builder\n"
        b"USER 10001:10001\n"
        b"CMD [\"python\", \"-m\", \"app\"]\n"
    )
    assert scan_dockerfile_with_rulepack("Dockerfile.prod", hardened, pack) == []


def test_rulepack_update_changes_project_scan_fingerprint_and_api_cli_work(tmp_path, monkeypatch):
    db = tmp_path / "rp.sqlite3"
    store = tmp_path / "rulepacks"
    custom_tok = "SFTOK_" + "1234567890ABCDEF"
    archive = _zip_from([("app/main.ts", f'export const k = "{custom_tok}";\n'.encode())])

    # Scan under builtin 1.1.0 -> 0 signals.
    service = AnalysisService(db, rulepack_dir=store)
    case_v11 = service.create_zip_scan("app.zip", archive)
    assert case_v11.report.rulepack_version == "1.1.0"
    assert case_v11.report.total_signals == 0

    # Prepare and install v1.2.0 with custom token rule via CLI!
    custom_dict = load_builtin_rulepack().model_dump(mode="json")
    custom_dict["pack_version"] = "1.2.0"
    custom_dict["rules"].append({
        "id": "SF-SEC-099",
        "family": "SEC_SECRETS",
        "cwe": "CWE-798",
        "owasp": "A02:2021",
        "severity": "high",
        "kind": "regex_secret",
        "languages": ["all"],
        "check": "regex_match",
        "pattern": r"\bSFTOK_[A-Z0-9]{16}\b",
        "title": "Token interno",
        "message": "Token interno detectado (redactado).",
        "remediation": "Rota el token.",
        "enabled": True,
    })
    (tmp_path / "v12.json").write_text(
        json.dumps(seal_rulepack_payload(custom_dict), indent=2), encoding="utf-8"
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINELFORGE_DATABASE_PATH", str(db))
    monkeypatch.setenv("SENTINELFORGE_RULEPACK_DIR", str(store))
    monkeypatch.setenv("NO_COLOR", "1")
    runner = CliRunner()

    st = runner.invoke(app, ["--no-animation", "rules-status", "--format", "pretty"])
    assert st.exit_code == 0 and "sentinelforge-core@1.1.0" in st.stdout and "\x1b" not in st.stdout

    ver = runner.invoke(app, ["--no-animation", "rules-verify", "v12.json", "--format", "pretty"])
    assert ver.exit_code == 0 and "VALIDO" in ver.stdout

    ins = runner.invoke(app, ["--no-animation", "rules-install", "v12.json", "--format", "pretty"])
    assert ins.exit_code == 0 and "1.2.0" in ins.stdout

    # Re-scan same ZIP under v1.2.0 -> NEW proj-<sha256> ID and detects SF-SEC-099!
    case_v12 = service.create_zip_scan("app.zip", archive)
    assert case_v12.id != case_v11.id
    assert case_v12.report.rulepack_version == "1.2.0"
    assert case_v12.report.total_signals == 1
    assert case_v12.report.files[0].signals[0].rule_id == "SF-SEC-099"
    assert custom_tok not in case_v12.model_dump_json()

    # HTTP GET /v1/rules/status reflects installed v1.2.0.
    async def check_http():
        async with AsyncClient(
            transport=ASGITransport(app=create_app(service=service)), base_url="http://local"
        ) as client:
            resp = await client.get("/v1/rules/status")
            assert resp.status_code == 200
            body = resp.json()
            assert body["pack_version"] == "1.2.0" and body["can_rollback"] is True

    asyncio.run(check_http())

    # Rollback via CLI returns to 1.1.0.
    rb = runner.invoke(app, ["--no-animation", "rules-rollback", "--format", "pretty"])
    assert rb.exit_code == 0 and "1.1.0" in rb.stdout
    assert scan_zip_bytes("app.zip", archive).report_type == "local_project_scan"
