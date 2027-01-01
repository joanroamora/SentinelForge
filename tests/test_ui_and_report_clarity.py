"""Verify web i18n completeness, simplified case structure, XSS safety, and clearer CLI reports."""

import asyncio
import re
from pathlib import Path

from httpx2 import ASGITransport, AsyncClient
from typer.testing import CliRunner

from sentinelforge.api import create_app
from sentinelforge.cli import app
from sentinelforge.local_scan import DETECTOR_VERSION, LIMITATIONS
from sentinelforge.service import AnalysisService

STATIC_DIR = Path(__file__).resolve().parents[1] / "src" / "sentinelforge" / "static"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "local_scan"


def _extract_lang_keys(i18n_js: str, lang: str) -> set[str]:
    marker = f"\n    {lang}: {{"
    start = i18n_js.index(marker) + len(marker)
    end = i18n_js.index("\n    },", start)
    block = i18n_js[start:end]
    return set(re.findall(r"^\s+([a-zA-Z0-9_]+):", block, flags=re.MULTILINE))


def test_web_serves_i18n_asset_top_right_selector_and_summary_structure(tmp_path):
    async def exercise():
        async with AsyncClient(
            transport=ASGITransport(app=create_app(database_path=tmp_path / "ui.sqlite3")),
            base_url="http://test",
        ) as client:
            home = await client.get("/")
            assert home.status_code == 200
            html = home.text
            assert 'src="/assets/i18n.js"' in html
            assert 'id="lang-select"' in html
            assert 'value="es"' in html and 'value="en"' in html
            # Language selector lives inside the top-right header area.
            topbar_right = html.split('class="topbar-right"', 1)[1].split("</header>", 1)[0]
            assert 'id="lang-select"' in topbar_right
            # Simplified case view surfaces summary facts, limitations, and collapses legacy forms.
            for element_id in (
                'id="case-summary"',
                'id="case-facts"',
                'id="case-limitations"',
                'id="case-legacy-tools"',
                'id="coordinator-form"',
            ):
                assert element_id in html
            for asset in ("i18n.js", "app.js", "demo.js", "app.css"):
                resp = await client.get("/assets/" + asset)
                assert resp.status_code == 200 and resp.text

    asyncio.run(exercise())


def test_i18n_dictionaries_cover_all_html_keys_limitations_and_avoid_innerhtml():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    i18n_js = (STATIC_DIR / "i18n.js").read_text(encoding="utf-8")
    es_keys = _extract_lang_keys(i18n_js, "es")
    en_keys = _extract_lang_keys(i18n_js, "en")
    assert es_keys == en_keys and len(es_keys) > 100

    html_keys = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', html))
    missing_es = html_keys - es_keys
    missing_en = html_keys - en_keys
    assert not missing_es and not missing_en

    js_keys: set[str] = set()
    pattern = r"(?:^|[^a-zA-Z0-9_])(?:t|noticeKey|setStatusKey)\('([a-zA-Z0-9_]+)'[,)]"
    for js_file in ("app.js", "demo.js"):
        source = (STATIC_DIR / js_file).read_text(encoding="utf-8")
        js_keys.update(re.findall(pattern, source))
    assert js_keys and not (js_keys - es_keys) and not (js_keys - en_keys)

    for limitation in LIMITATIONS:
        assert limitation in i18n_js, f"Missing EN translation for limitation: {limitation}"

    for js_file in ("i18n.js", "app.js", "demo.js"):
        source = (STATIC_DIR / js_file).read_text(encoding="utf-8")
        assert "innerHTML" not in source
        assert "outerHTML" not in source
        assert "insertAdjacentHTML" not in source


def test_cli_pretty_report_explains_what_was_reviewed_for_positive_and_negative_files(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NO_COLOR", "1")
    (tmp_path / "pos.py").write_bytes((FIXTURES / "shell_enabled.py").read_bytes())
    (tmp_path / "neg.py").write_bytes((FIXTURES / "shell_disabled.py").read_bytes())
    runner = CliRunner()

    pos = runner.invoke(app, ["--no-animation", "scan-file", "pos.py", "--format", "pretty"])
    assert pos.exit_code == 0, pos.output
    assert "Informe de inspección" in pos.stdout
    assert f"sentinelforge-python-ast v{DETECTOR_VERSION}" in pos.stdout
    assert "SF-PY-001" in pos.stdout
    assert "Hallazgos observados" in pos.stdout
    assert "Alcance y qué NO se revisó" in pos.stdout
    assert "sin coincidencias en esta regla" not in pos.stdout
    assert "\x1b" not in pos.stdout

    neg = runner.invoke(app, ["--no-animation", "scan-file", "neg.py", "--format", "pretty"])
    assert neg.exit_code == 0, neg.output
    assert "Sin coincidencias en SF-PY-001" in neg.stdout
    assert "Alcance y qué NO se revisó" in neg.stdout
    assert f"sentinelforge-python-ast v{DETECTOR_VERSION}" in neg.stdout


def test_cli_scan_report_displays_coordinator_finding_results_and_progress(tmp_path, monkeypatch):
    database = tmp_path / "cases.sqlite3"
    source = (FIXTURES / "argument_origins.py").read_bytes()
    service = AnalysisService(database)
    case = service.create_source_scan("argument_origins.py", source)
    service.coordinate_source(case.id, source)

    monkeypatch.setenv("SENTINELFORGE_DATABASE_PATH", str(database))
    monkeypatch.setenv("NO_COLOR", "1")
    runner = CliRunner()
    result = runner.invoke(app, ["--no-animation", "scan-report", case.id, "--format", "pretty"])
    assert result.exit_code == 0, result.output
    assert "Comprobación por alerta: 2/2" in result.stdout
    assert "Origen del comando" in result.stdout
    assert "Pasos reproducidos" in result.stdout
    assert "Inconcluso" in result.stdout
    assert "Alcance y qué NO se revisó" in result.stdout
    assert "SYNTHETIC_EXAMPLE_VALUE" not in result.stdout
    assert "\x1b" not in result.stdout
