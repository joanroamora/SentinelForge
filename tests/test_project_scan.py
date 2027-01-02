"""Security, persistence, API, and CLI tests for multi-file directory and ZIP project scans."""

import asyncio
import io
import json
import sqlite3
import stat
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from httpx2 import ASGITransport, AsyncClient
from typer.testing import CliRunner

from sentinelforge import project_scan as project_module
from sentinelforge.api import create_app
from sentinelforge.cli import app
from sentinelforge.project_scan import (
    MAX_ZIP_BYTES,
    PROJECT_LIMITATIONS,
    ProjectScanError,
    scan_local_directory,
    scan_zip_bytes,
)
from sentinelforge.service import AnalysisService

POSITIVE = (
    b"import subprocess\n"
    b"def run(cmd):\n"
    b"    return subprocess.run(cmd, shell=True, check=False)\n"
    b"raise RuntimeError('MUST_NEVER_EXECUTE')\n"
)
NEGATIVE = b"import subprocess\ndef safe(args):\n    return subprocess.run(args, shell=False)\n"
SYNTAX_ERR = b"def broken(\n"


def _make_zip(entries: list[tuple[str, bytes]], *, compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=compress) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_directory_scan_covers_signals_errors_skips_idempotency_and_immutability(tmp_path):
    project = tmp_path / "sample_repo"
    (project / "pkg").mkdir(parents=True)
    (project / "pkg" / "runner.py").write_bytes(POSITIVE)
    (project / "pkg" / "safe.py").write_bytes(NEGATIVE)
    (project / "pkg" / "broken.py").write_bytes(SYNTAX_ERR)
    (project / "pkg" / "huge.py").write_bytes(b"# " + b"x" * 66_000)
    (project / "README.md").write_text("docs", encoding="utf-8")
    (project / ".env").write_text("SECRET_NEVER_READ=1", encoding="utf-8")
    (project / ".git").mkdir()
    (project / ".git" / "config.py").write_bytes(POSITIVE)
    (project / "__pycache__").mkdir()
    (project / "__pycache__" / "cached.py").write_bytes(POSITIVE)

    db = tmp_path / "projects.sqlite3"
    service = AnalysisService(db)
    case = service.create_directory_scan("sample_repo", root=tmp_path)
    assert case.id.startswith("proj-") and case.status == "PARTIAL"
    rep = case.report
    assert rep.input_kind == "directory" and rep.project_label == "sample_repo"
    assert rep.files_scanned == 3 and rep.files_with_signals == 1 and rep.files_with_errors == 1
    assert rep.total_signals == 1 and rep.non_python_files_ignored == 1
    assert {f.relative_path for f in rep.files} == {"pkg/broken.py", "pkg/runner.py", "pkg/safe.py"}
    skip_map = {s.relative_path: s.reason for s in rep.skipped}
    assert skip_map[".env"] == "hidden_skipped"
    assert skip_map[".git"] == "hidden_skipped"
    assert skip_map["__pycache__"] == "ignored_directory"
    assert skip_map["pkg/huge.py"] == "file_too_large"

    # Idempotent on restart, never stores source or .env secrets, and table is immutable.
    restarted = AnalysisService(db)
    assert restarted.create_directory_scan("sample_repo", root=tmp_path) == case
    assert restarted.get_project_scan(case.id) == case
    assert restarted.list_project_scans() == [case]
    with sqlite3.connect(db) as conn:
        dump = "".join(conn.iterdump())
        assert "MUST_NEVER_EXECUTE" not in dump and "SECRET_NEVER_READ" not in dump
        for sql in (
            "UPDATE project_scan_revisions SET analysis_id='other'",
            "DELETE FROM project_scan_revisions",
        ):
            with pytest.raises(sqlite3.IntegrityError, match="project_scan_revisions_are_immutable"):
                conn.execute(sql)


def test_directory_clean_case_limits_traversal_and_symlink_skip(tmp_path, monkeypatch):
    clean = tmp_path / "clean_repo"
    clean.mkdir()
    (clean / "ok.py").write_bytes(NEGATIVE)
    report = scan_local_directory(tmp_path, "clean_repo")
    assert report.status == "COMPLETED" and report.files_scanned == 1 and report.total_signals == 0

    with pytest.raises(ProjectScanError, match="project_path_invalid"):
        scan_local_directory(tmp_path, "../escape")
    with pytest.raises(ProjectScanError, match="project_dir_not_found"):
        scan_local_directory(tmp_path, "missing_dir")
    with pytest.raises(ProjectScanError, match="project_not_directory"):
        scan_local_directory(clean, "ok.py")

    # Enforce file cap cleanly as PARTIAL with explicit file_limit_exceeded entries.
    (clean / "two.py").write_bytes(NEGATIVE)
    (clean / "three.py").write_bytes(NEGATIVE)
    monkeypatch.setattr(project_module, "MAX_PROJECT_FILES", 2)
    capped = scan_local_directory(tmp_path, "clean_repo")
    assert capped.status == "PARTIAL" and capped.files_scanned == 2
    assert any(s.reason == "file_limit_exceeded" for s in capped.skipped)

    # Symlink entry inside directory is skipped safely without following.
    real_is_link = project_module._is_link
    target_ino = (clean / "two.py").lstat().st_ino
    monkeypatch.setattr(project_module, "MAX_PROJECT_FILES", 100)
    monkeypatch.setattr(
        project_module, "_is_link", lambda meta: meta.st_ino == target_ino or real_is_link(meta)
    )
    with_link = scan_local_directory(tmp_path, "clean_repo")
    assert with_link.status == "PARTIAL"
    assert any(s.relative_path == "two.py" and s.reason == "symlink_skipped" for s in with_link.skipped)


def test_zip_scan_happy_path_and_security_defenses(tmp_path, monkeypatch):
    archive = _make_zip([
        ("repo/app/runner.py", POSITIVE),
        ("repo/app/safe.py", NEGATIVE),
        ("repo/.env", b"API_KEY=NEVER_READ"),
        ("repo/.git/hooks.py", POSITIVE),
        ("repo/__MACOSX/junk.py", POSITIVE),
        ("repo/README.md", b"hello"),
        ("repo/app/big.py", b"#" * 70_000),
    ])
    report = scan_zip_bytes("repo.zip", archive)
    assert report.input_kind == "zip" and report.status == "PARTIAL"
    assert report.files_scanned == 2 and report.total_signals == 1
    assert report.non_python_files_ignored == 1
    skip_map = {s.relative_path: s.reason for s in report.skipped}
    assert skip_map["repo/.env"] == "hidden_skipped"
    assert skip_map["repo/.git"] == "hidden_skipped"
    assert skip_map["repo/__MACOSX"] == "ignored_directory"
    assert skip_map["repo/app/big.py"] == "file_too_large"
    assert "MUST_NEVER_EXECUTE" not in report.model_dump_json()
    assert "API_KEY=NEVER_READ" not in report.model_dump_json()

    # Path traversal and absolute paths rejected fail-closed.
    for bad_name in ("../evil.py", "a/../../evil.py", "/etc/passwd", "C:\\evil.py", "a//b.py"):
        with pytest.raises(ProjectScanError, match="archive_unsafe_path"):
            scan_zip_bytes("bad.zip", _make_zip([(bad_name, NEGATIVE)]))

    # UNIX symlink inside ZIP rejected fail-closed.
    sym_buf = io.BytesIO()
    with zipfile.ZipFile(sym_buf, "w") as zf:
        zi = zipfile.ZipInfo("repo/link.py")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, b"/etc/passwd")
    with pytest.raises(ProjectScanError, match="archive_unsafe_path"):
        scan_zip_bytes("sym.zip", sym_buf.getvalue())

    # Encrypted entry rejected fail-closed (set bit 0 in local & central headers).
    raw_enc = bytearray(_make_zip([("repo/secret.py", NEGATIVE)]))
    raw_enc[raw_enc.index(b"PK\x03\x04") + 6] |= 0x1
    raw_enc[raw_enc.index(b"PK\x01\x02") + 8] |= 0x1
    with pytest.raises(ProjectScanError, match="archive_encrypted"):
        scan_zip_bytes("enc.zip", bytes(raw_enc))

    # Duplicate path rejected fail-closed.
    dup_buf = io.BytesIO()
    with zipfile.ZipFile(dup_buf, "w") as zf:
        zf.writestr("repo/a.py", NEGATIVE)
        zf.writestr("repo/a.py", POSITIVE)
    with pytest.raises(ProjectScanError, match="archive_duplicate_entry"):
        scan_zip_bytes("dup.zip", dup_buf.getvalue())

    # Corrupt, empty, bad label, and too-deep ZIPs rejected.
    with pytest.raises(ProjectScanError, match="archive_invalid"):
        scan_zip_bytes("corrupt.zip", b"not-a-zip")
    with pytest.raises(ProjectScanError, match="archive_label_invalid"):
        scan_zip_bytes("../bad.zip", archive)
    with pytest.raises(ProjectScanError, match="unsupported_archive_type"):
        scan_zip_bytes("repo.tar", archive)
    deep = "/".join(f"d{i}" for i in range(13)) + "/a.py"
    with pytest.raises(ProjectScanError, match="archive_too_deep"):
        scan_zip_bytes("deep.zip", _make_zip([(deep, NEGATIVE)]))

    # Suspicious compression ratio (zip bomb) rejected fail-closed.
    bomb = _make_zip([("repo/zeros.py", b"#" * 60_000)], compress=zipfile.ZIP_DEFLATED)
    with pytest.raises(ProjectScanError, match="archive_suspicious_compression"):
        scan_zip_bytes("bomb.zip", bomb)

    # Too many entries rejected fail-closed.
    monkeypatch.setattr(project_module, "MAX_ARCHIVE_ENTRIES", 3)
    with pytest.raises(ProjectScanError, match="archive_too_many_entries"):
        scan_zip_bytes("many.zip", _make_zip([(f"a{i}.py", NEGATIVE) for i in range(4)]))


def test_schema_seven_migration_and_concurrent_project_saves(tmp_path):
    db = tmp_path / "migrate7.sqlite3"
    service = AnalysisService(db)
    demo = service.create_demo_analysis()
    single = service.create_source_scan("one.py", POSITIVE)
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE project_scan_revisions")
        conn.execute("PRAGMA user_version = 7")
        tables = [
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            if not row[0].startswith("sqlite_")
        ]
        before = {table: conn.execute(f"SELECT * FROM {table}").fetchall() for table in tables}

    restarted = AnalysisService(db)
    assert restarted.get_report(demo.analysis.id) == demo
    assert restarted.get_local_scan(single.id) == single
    assert restarted.list_project_scans() == []
    with sqlite3.connect(db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 8
        assert {table: conn.execute(f"SELECT * FROM {table}").fetchall() for table in tables} == before

    # Concurrent identical ZIP saves converge to one record without duplicate events.
    archive = _make_zip([("app/main.py", POSITIVE)])
    barrier = Barrier(4)

    def save(_):
        barrier.wait(timeout=10)
        return AnalysisService(db).create_zip_scan("app.zip", archive)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(save, range(4)))
    assert all(item == results[0] for item in results)


def test_api_cli_and_web_support_project_scans_and_limits(tmp_path, monkeypatch):
    db = tmp_path / "adapters.sqlite3"
    archive = _make_zip([("repo/a.py", POSITIVE), ("repo/b.py", NEGATIVE)])
    bad_zip = _make_zip([("../escape.py", POSITIVE)])

    async def exercise_http():
        async with AsyncClient(
            transport=ASGITransport(app=create_app(database_path=db)), base_url="http://local"
        ) as client:
            home = (await client.get("/")).text
            for marker in ('id="zip-form"', 'id="view-project"', 'id="hist-tab-projects"'):
                assert marker in home
            headers = {"Content-Type": "application/octet-stream"}
            created = await client.post("/v1/project-scans?filename=repo.zip", content=archive, headers=headers)
            assert created.status_code == 200
            case = created.json()
            assert case["id"].startswith("proj-") and case["report"]["files_scanned"] == 2
            assert (await client.get("/v1/project-scans")).json() == [case]
            assert (await client.get(f"/v1/project-scans/{case['id']}")).json() == case
            assert (await client.get("/v1/project-scans/missing")).status_code == 404
            assert (await client.post("/v1/project-scans?filename=bad.zip", content=bad_zip, headers=headers)).status_code == 422
            assert (await client.post("/v1/project-scans?filename=repo.zip", content=b"x" * (MAX_ZIP_BYTES + 1), headers=headers)).status_code == 413
            assert (await client.post("/v1/project-scans?filename=repo.zip", content=archive, headers=headers | {"Origin": "https://evil.invalid"})).status_code == 403
            assert (await client.post("/v1/project-scans?filename=repo.zip", json={"bad": 1})).status_code == 415

    asyncio.run(exercise_http())

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINELFORGE_DATABASE_PATH", str(db))
    monkeypatch.setenv("NO_COLOR", "1")
    proj_dir = tmp_path / "myproj"
    proj_dir.mkdir()
    (proj_dir / "runner.py").write_bytes(POSITIVE)
    (proj_dir / "ok.py").write_bytes(NEGATIVE)
    (tmp_path / "bundle.zip").write_bytes(archive)

    runner = CliRunner()
    dir_json = runner.invoke(app, ["scan-dir", "myproj", "--format", "json"])
    assert dir_json.exit_code == 0, dir_json.output
    dir_case = json.loads(dir_json.stdout)
    assert dir_case["report"]["files_scanned"] == 2 and dir_case["report"]["total_signals"] == 1

    pretty = runner.invoke(app, ["--no-animation", "project-report", dir_case["id"], "--format", "pretty"])
    assert pretty.exit_code == 0, pretty.output
    assert "Informe de proyecto" in pretty.stdout and "runner.py" in pretty.stdout
    assert "Alcance y qué NO se revisó" in pretty.stdout and "\x1b" not in pretty.stdout

    zip_cli = runner.invoke(app, ["--no-animation", "scan-zip", "bundle.zip", "--format", "pretty"])
    assert zip_cli.exit_code == 0 and "Archivo ZIP (en memoria)" in zip_cli.stdout

    listed = runner.invoke(app, ["--no-animation", "project-scans", "--format", "pretty"])
    assert listed.exit_code == 0 and "Expedientes de proyecto" in listed.stdout

    i18n_js = (Path(__file__).resolve().parents[1] / "src/sentinelforge/static/i18n.js").read_text(encoding="utf-8")
    for limitation in PROJECT_LIMITATIONS:
        assert limitation in i18n_js
