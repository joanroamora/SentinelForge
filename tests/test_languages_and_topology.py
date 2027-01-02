"""Tests for the 10-language registry, manifest dependency extraction, and pluggable analyzers."""

import io
import zipfile

from typer.testing import CliRunner

from sentinelforge.cli import app
from sentinelforge.languages import (
    SUPPORTED_LANGUAGES,
    AnalyzerRegistry,
    FileAnalysisResult,
    PythonAstAnalyzer,
    detect_language,
    detect_manifest,
    extract_manifest_dependencies,
)
from sentinelforge.project_scan import scan_local_directory, scan_zip_bytes


def _zip_from(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_ten_target_languages_and_manifests_are_registered():
    assert len(SUPPORTED_LANGUAGES) == 10
    assert {spec.id for spec in SUPPORTED_LANGUAGES} == {
        "python", "javascript", "typescript", "java", "go",
        "csharp", "php", "ruby", "rust", "cpp",
    }
    assert detect_language("app/main.py") == "python"
    assert detect_language("web/index.tsx") == "typescript"
    assert detect_language("svc/Program.cs") == "csharp"
    assert detect_language("native/core.cpp") == "cpp"
    assert detect_manifest("backend/pyproject.toml") == ("python", "manifest")
    assert detect_manifest("web/package.json") == ("javascript", "manifest")
    assert detect_manifest("svc/App.csproj") == ("csharp", "manifest")
    assert detect_manifest("Dockerfile.prod") == ("container", "container")


def test_manifest_dependency_extraction_handles_six_ecosystems_and_malformed_inputs():
    py_deps = extract_manifest_dependencies(
        "pyproject.toml",
        b'[project]\nname="x"\ndependencies=["fastapi>=0.115", "pydantic>=2"]\n'
        b'[project.optional-dependencies]\ndev=["pytest>=8"]\n',
    )
    assert py_deps == ["fastapi", "pydantic", "pytest"]

    req_deps = extract_manifest_dependencies(
        "requirements-dev.txt",
        b"# comment\n-r base.txt\nrequests==2.32.0\nuvicorn[standard]>=0.30\n",
    )
    assert req_deps == ["requests", "uvicorn"]

    js_deps = extract_manifest_dependencies(
        "package.json",
        b'{"name":"ui","scripts":{"postinstall":"curl evil"},"dependencies":{"react":"19"},"devDependencies":{"vitest":"2"}}',
    )
    assert js_deps == ["react", "vitest"]

    php_deps = extract_manifest_dependencies(
        "composer.json",
        b'{"require":{"symfony/http-foundation":"^7.0"},"require-dev":{"phpunit/phpunit":"^11"}}',
    )
    assert php_deps == ["phpunit/phpunit", "symfony/http-foundation"]

    rust_deps = extract_manifest_dependencies(
        "Cargo.toml",
        b'[package]\nname="demo"\n[dependencies]\nserde="1.0"\ntokio={version="1"}\n',
    )
    assert rust_deps == ["serde", "tokio"]

    go_deps = extract_manifest_dependencies(
        "go.mod",
        b"module example.com/app\ngo 1.23\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n",
    )
    assert go_deps == ["github.com/gin-gonic/gin"]

    # Malformed or binary manifests degrade cleanly to empty dependency lists.
    assert extract_manifest_dependencies("package.json", b"{bad json") == []
    assert extract_manifest_dependencies("pyproject.toml", b"\xff\xfe") == []


def test_polyglot_ten_language_zip_and_dir_capture_topology_and_skip_vendor_dirs(tmp_path):
    entries: list[tuple[str, bytes]] = [
        ("py_svc/pyproject.toml", b'[project]\nname="py"\ndependencies=["fastapi>=0.115"]\n'),
        ("py_svc/app.py", b"import subprocess\nsubprocess.run('x', shell=True)\n"),
        ("web_js/package.json", b'{"dependencies":{"express":"4.21.0"}}'),
        ("web_js/index.js", b"console.log('hi');\n"),
        ("web_js/node_modules/pkg/evil.py", b"import subprocess\nsubprocess.run('x', shell=True)\n"),
        ("web_ts/tsconfig.json", b"{}"),
        ("web_ts/main.ts", b"export const x: number = 1;\n"),
        ("java_svc/pom.xml", b"<project></project>"),
        ("java_svc/Main.java", b"class Main {}\n"),
        ("java_svc/target/gen.py", b"import subprocess\nsubprocess.run('x', shell=True)\n"),
        ("go_svc/go.mod", b"module example.com/s\nrequire github.com/pkg/errors v0.9.1\n"),
        ("go_svc/main.go", b"package main\n"),
        ("go_svc/vendor/lib.go", b"package lib\n"),
        ("dotnet_svc/App.csproj", b"<Project></Project>"),
        ("dotnet_svc/Program.cs", b"class Program {}\n"),
        ("dotnet_svc/obj/tmp.cs", b"// ignored\n"),
        ("php_svc/composer.json", b'{"require":{"monolog/monolog":"^3.0"}}'),
        ("php_svc/index.php", b"<?php echo 1;\n"),
        ("ruby_svc/Gemfile", b'gem "rails"\n'),
        ("ruby_svc/app.rb", b"puts 1\n"),
        ("rust_svc/Cargo.toml", b'[dependencies]\nserde = "1.0"\n'),
        ("rust_svc/src/main.rs", b"fn main() {}\n"),
        ("cpp_svc/CMakeLists.txt", b"project(demo)\n"),
        ("cpp_svc/main.cpp", b"int main() { return 0; }\n"),
        ("Dockerfile", b"FROM python:3.12-slim\n"),
    ]
    report = scan_zip_bytes("polyglot.zip", _zip_from(entries))
    topo = report.topology
    assert topo.supported_languages == 10
    assert len(topo.languages) == 10
    by_lang = {item.language: item for item in topo.languages}
    assert by_lang["python"].coverage == "ast_rules_active"
    assert by_lang["python"].files_analyzed == 1
    assert {"SF-PY-001", "SF-PY-001B", "SF-PY-002", "SF-PY-003", "SF-PY-004", "SF-PY-005"} == set(
        by_lang["python"].active_rules
    )
    for other in ("javascript", "typescript", "java", "go", "csharp", "php", "ruby", "rust", "cpp"):
        assert by_lang[other].coverage == "ast_rules_active"
        assert by_lang[other].files_detected == 1 and by_lang[other].files_analyzed == 1
        assert len(by_lang[other].active_rules) >= 2

    manifest_paths = {m.relative_path: m for m in topo.manifests}
    assert "py_svc/pyproject.toml" in manifest_paths and manifest_paths["py_svc/pyproject.toml"].dependency_count == 1
    assert "web_js/package.json" in manifest_paths and manifest_paths["web_js/package.json"].dependency_count == 1
    assert "go_svc/go.mod" in manifest_paths and manifest_paths["go_svc/go.mod"].dependency_count == 1
    assert "rust_svc/Cargo.toml" in manifest_paths and manifest_paths["rust_svc/Cargo.toml"].dependency_count == 1
    assert "Dockerfile" in manifest_paths and manifest_paths["Dockerfile"].ecosystem == "container"
    assert {"py_svc", "web_js", "rust_svc"}.issubset(set(topo.top_level_dirs))
    assert "." in topo.package_roots and "py_svc" in topo.package_roots

    # Ecosystem dependency/build directories must be skipped without scanning their contents.
    skipped_paths = {s.relative_path for s in report.skipped if s.reason == "ignored_directory"}
    assert {"web_js/node_modules", "java_svc/target", "go_svc/vendor", "dotnet_svc/obj"}.issubset(skipped_paths)
    # py_svc/app.py (SF-PY-001) + Dockerfile missing non-root USER (SF-DOCKER-002); ignored dirs never scanned.
    assert report.total_signals == 2

    # Same polyglot structure works identically via local directory scan.
    repo = tmp_path / "poly"
    for rel, raw in entries:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    dir_report = scan_local_directory(tmp_path, "poly")
    assert len(dir_report.topology.languages) == 10
    assert dir_report.total_signals == 2


def test_pluggable_analyzer_registry_routes_new_language_without_modifying_scanner(tmp_path, monkeypatch):
    class StubJsAnalyzer:
        language_id = "javascript"
        engine_name = "stub-js-ast"
        rules = ("SF-JS-001",)

        def analyze(self, relative_path: str, content: bytes) -> FileAnalysisResult:
            return FileAnalysisResult(language="javascript", status="COMPLETED")

    custom = AnalyzerRegistry((PythonAstAnalyzer(), StubJsAnalyzer()))
    archive = _zip_from([("src/app.js", b"const x = 1;\n"), ("src/run.py", b"x = 1\n")])
    report = scan_zip_bytes("custom.zip", archive, registry=custom)
    assert report.files_scanned == 2
    by_lang = {item.language: item for item in report.topology.languages}
    assert by_lang["javascript"].coverage == "ast_rules_active"
    assert by_lang["javascript"].files_analyzed == 1
    assert by_lang["javascript"].active_rules == ["SF-JS-001"]

    # CLI pretty output renders topology panel cleanly.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINELFORGE_DATABASE_PATH", str(tmp_path / "cli.sqlite3"))
    monkeypatch.setenv("NO_COLOR", "1")
    (tmp_path / "poly.zip").write_bytes(archive)
    result = CliRunner().invoke(app, ["--no-animation", "scan-zip", "poly.zip", "--format", "pretty"])
    assert result.exit_code == 0, result.output
    assert "Arquitectura detectada (10 lenguajes objetivo)" in result.stdout
    assert "JavaScript" in result.stdout and "AST + secretos" in result.stdout
