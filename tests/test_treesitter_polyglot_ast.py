"""Positive, negative, comment-immunity, and polyglot project tests for Tree-sitter AST rules."""

import io
import sqlite3
import zipfile

from sentinelforge.detectors import scan_treesitter_with_rulepack
from sentinelforge.rulepack import RulepackManifest, load_builtin_rulepack, seal_rulepack_payload
from sentinelforge.service import AnalysisService


def _zip_from(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def test_javascript_and_typescript_ast_rules_positive_negative_and_comment_immunity():
    pack = load_builtin_rulepack()

    js_vuln = (
        b"const cp = require('child_process');\n"
        b"const crypto = require('crypto');\n"
        b"cp.exec(userCmd);\n"
        b"eval(expr);\n"
        b"new Function(expr);\n"
        b"el.innerHTML = userHtml;\n"
        b"db.query(`SELECT * FROM users WHERE id = ${uid}`);\n"
        b"crypto.createHash('md5');\n"
        b"const opts = { rejectUnauthorized: false };\n"
    )
    status, sigs, errs = scan_treesitter_with_rulepack("javascript", "app.js", js_vuln, pack)
    assert status == "COMPLETED" and not errs
    assert {s.rule_id for s in sigs} == {
        "SF-JS-001", "SF-JS-002", "SF-JS-003", "SF-JS-004", "SF-JS-005"
    }

    js_safe = (
        b"// eval(x); cp.exec(y); el.innerHTML = z; createHash('md5')\n"
        b"const msg = 'eval(x) SELECT * FROM users WHERE id = ';\n"
        b"const crypto = require('crypto');\n"
        b"crypto.createHash('sha256');\n"
        b"el.textContent = userText;\n"
        b"db.query('SELECT * FROM users WHERE id = $1', [uid]);\n"
        b"setTimeout(() => console.log('ok'), 100);\n"
    )
    s_ok, s_sigs, s_errs = scan_treesitter_with_rulepack("javascript", "safe.js", js_safe, pack)
    assert s_ok == "COMPLETED" and not s_errs and s_sigs == []

    tsx_vuln = (
        b"import { execSync } from 'child_process';\n"
        b"export function View({ h, c }: { h: string; c: string }) {\n"
        b"  execSync(c);\n"
        b"  eval(c);\n"
        b"  return <div dangerouslySetInnerHTML={{ __html: h }} />;\n"
        b"}\n"
    )
    t_st, t_sigs, t_errs = scan_treesitter_with_rulepack("typescript", "View.tsx", tsx_vuln, pack)
    assert t_st == "COMPLETED" and not t_errs
    assert {"SF-TS-001", "SF-TS-002", "SF-TS-003"}.issubset({s.rule_id for s in t_sigs})


def test_go_java_csharp_php_ruby_rust_cpp_ast_positive_and_negative():
    pack = load_builtin_rulepack()

    matrix = [
        (
            "go", "main.go",
            (
                b'package main\nimport ("os/exec"; "crypto/md5"; "crypto/tls"; "fmt")\n'
                b'func run(c string) {\n'
                b'  _ = exec.Command("sh", "-c", c)\n'
                b'  db.Query("SELECT * FROM users WHERE id = " + c)\n'
                b'  _ = md5.New()\n'
                b'  _ = &tls.Config{InsecureSkipVerify: true}\n'
                b'}\n'
            ),
            {"SF-GO-001", "SF-GO-002", "SF-GO-003"},
            (
                b'package main\n// exec.Command("sh", "-c", x)\n'
                b'func safe(c string) { _ = exec.Command("ls", c); db.Query("SELECT * FROM users WHERE id = $1", c) }\n'
            ),
        ),
        (
            "java", "App.java",
            (
                b'class App {\n'
                b'  void f(String u) throws Exception {\n'
                b'    Runtime.getRuntime().exec(u);\n'
                b'    ois.readObject();\n'
                b'    stmt.executeQuery("SELECT * FROM users WHERE id = " + u);\n'
                b'    MessageDigest.getInstance("MD5");\n'
                b'  }\n'
                b'}\n'
            ),
            {"SF-JAVA-001", "SF-JAVA-002", "SF-JAVA-003", "SF-JAVA-004"},
            (
                b'class Safe {\n'
                b'  // Runtime.getRuntime().exec(u); MessageDigest.getInstance("MD5");\n'
                b'  void ok() throws Exception { MessageDigest.getInstance("SHA-256"); stmt.executeQuery("SELECT 1"); }\n'
                b'}\n'
            ),
        ),
        (
            "csharp", "Service.cs",
            (
                b'class Svc {\n'
                b'  void Run(string id) {\n'
                b'    Process.Start("cmd.exe", id);\n'
                b'    new BinaryFormatter().Deserialize(stream);\n'
                b'    new SqlCommand($"SELECT * FROM users WHERE id = {id}");\n'
                b'    MD5.Create();\n'
                b'  }\n'
                b'}\n'
            ),
            {"SF-CS-001", "SF-CS-002", "SF-CS-003", "SF-CS-004"},
            (
                b'class Safe {\n'
                b'  // Process.Start("cmd.exe", id); BinaryFormatter;\n'
                b'  void Ok() { SHA256.Create(); new SqlCommand("SELECT * FROM users WHERE id = @id"); }\n'
                b'}\n'
            ),
        ),
        (
            "php", "index.php",
            (
                b'<?php\n'
                b'system($cmd);\n'
                b'eval($code);\n'
                b'unserialize($blob);\n'
                b'$pdo->query("SELECT * FROM users WHERE id = " . $id);\n'
                b'md5($pass);\n'
                b'?>\n'
            ),
            {"SF-PHP-001", "SF-PHP-002", "SF-PHP-003", "SF-PHP-004", "SF-PHP-005"},
            (
                b'<?php\n// system($cmd); eval($x); md5($p);\n'
                b'unserialize($blob, ["allowed_classes" => false]);\n'
                b'$pdo->prepare("SELECT * FROM users WHERE id = ?");\n'
                b'hash("sha256", $data);\n?>\n'
            ),
        ),
        (
            "ruby", "worker.rb",
            (
                b'system("ls #{arg}")\n'
                b'eval(code)\n'
                b'Marshal.load(blob)\n'
                b'YAML.load(text)\n'
                b'Digest::MD5.hexdigest(pw)\n'
            ),
            {"SF-RB-001", "SF-RB-002", "SF-RB-003", "SF-RB-004"},
            (
                b'# system("ls #{arg}"); eval(x); YAML.load(y)\n'
                b'system("ls", "-la")\n'
                b'YAML.safe_load(text)\n'
                b'Digest::SHA256.hexdigest(pw)\n'
            ),
        ),
        (
            "rust", "main.rs",
            (
                b'fn main() {\n'
                b'  std::process::Command::new("sh").arg("-c").arg(cmd);\n'
                b'  unsafe { std::mem::transmute::<u32, f32>(1); }\n'
                b'}\n'
            ),
            {"SF-RS-001", "SF-RS-002"},
            (
                b'// Command::new("sh"); unsafe { }\n'
                b'fn main() { let _ = std::process::Command::new("ls").arg("-la"); }\n'
            ),
        ),
        (
            "cpp", "legacy.c",
            (
                b'int run(char *in) {\n'
                b'  char buf[32];\n'
                b'  system(in);\n'
                b'  strcpy(buf, in);\n'
                b'  gets(buf);\n'
                b'  return 0;\n'
                b'}\n'
            ),
            {"SF-CPP-001", "SF-CPP-002"},
            (
                b'// system(in); strcpy(a, b); gets(a);\n'
                b'int safe(const char *in) { char buf[32]; snprintf(buf, sizeof(buf), "%s", in); return 0; }\n'
            ),
        ),
    ]

    for lang, filename, vuln_bytes, expected_ids, safe_bytes in matrix:
        st, sigs, errs = scan_treesitter_with_rulepack(lang, filename, vuln_bytes, pack)
        assert st == "COMPLETED" and not errs, f"{lang} failed: {errs}"
        assert {s.rule_id for s in sigs} == expected_ids, f"{lang} mismatch: {sigs}"
        assert all(s.verification_status == "unverified" for s in sigs)

        ok_st, ok_sigs, ok_errs = scan_treesitter_with_rulepack(lang, "safe_" + filename, safe_bytes, pack)
        assert ok_st == "COMPLETED" and not ok_errs and ok_sigs == [], f"{lang} false positive: {ok_sigs}"

    # Binary bytes with NUL fail cleanly without crashing.
    bin_st, bin_sigs, bin_errs = scan_treesitter_with_rulepack("go", "bad.go", b"\x00\xffbad", pack)
    assert bin_st == "ERROR" and not bin_sigs and bin_errs[0].code == "invalid_encoding"


def test_full_ten_language_polyglot_zip_scan_and_rule_toggle(tmp_path):
    fake_aws = "AKIA" + "999988887777DEMO"
    archive = _zip_from([
        ("py/app.py", b"import subprocess\nsubprocess.run(cmd, shell=True)\n"),
        ("js/app.js", b"eval(userInput);\n"),
        ("ts/app.ts", f'export const k = "{fake_aws}";\nexport const r = eval(x);\n'.encode()),
        ("go/main.go", b'package main\nfunc f(){ exec.Command("sh", "-c", x) }\n'),
        ("java/App.java", b'class A { void f(){ Runtime.getRuntime().exec(x); } }\n'),
        ("cs/App.cs", b'class A { void F(){ MD5.Create(); } }\n'),
        ("php/index.php", b'<?php system($c); ?>\n'),
        ("rb/app.rb", b'YAML.load(raw)\n'),
        ("rs/main.rs", b'fn main(){ unsafe { let _ = 1; } }\n'),
        ("cpp/main.cpp", b'int main(char* s){ strcpy(dst, s); }\n'),
        ("Dockerfile", b"FROM python:latest\n"),
    ])

    db = tmp_path / "poly10.sqlite3"
    service = AnalysisService(db, rulepack_dir=tmp_path / "packs")
    case = service.create_zip_scan("all10.zip", archive)
    rep = case.report
    assert rep.files_scanned == 11
    assert rep.files_with_signals == 11
    assert len(rep.topology.languages) == 10
    assert all(lang.coverage == "ast_rules_active" for lang in rep.topology.languages)
    all_rule_ids = {sig.rule_id for f in rep.files for sig in f.signals}
    assert {
        "SF-PY-001", "SF-JS-002", "SF-TS-002", "SF-SEC-001", "SF-GO-001",
        "SF-JAVA-001", "SF-CS-004", "SF-PHP-001", "SF-RB-003", "SF-RS-002",
        "SF-CPP-002", "SF-DOCKER-001", "SF-DOCKER-002",
    }.issubset(all_rule_ids)

    # Secret value never appears in JSON or SQLite.
    with sqlite3.connect(db) as conn:
        dump = "".join(conn.iterdump())
    assert fake_aws not in case.model_dump_json() and fake_aws not in dump

    # Disabling SF-JS-002 in a custom rulepack suppresses it deterministically.
    custom = load_builtin_rulepack().model_dump(mode="json")
    custom["pack_version"] = "1.2.0"
    for rule in custom["rules"]:
        if rule["id"] == "SF-JS-002":
            rule["enabled"] = False
    disabled_pack = RulepackManifest.model_validate(seal_rulepack_payload(custom))
    st, sigs, errs = scan_treesitter_with_rulepack("javascript", "app.js", b"eval(x);\n", disabled_pack)
    assert st == "COMPLETED" and not errs and sigs == []
