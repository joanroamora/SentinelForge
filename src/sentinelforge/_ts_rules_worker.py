"""Bounded, standalone Tree-sitter AST worker for 9 languages (JS, TS, Go, Java, C#, PHP, Ruby, Rust, C/C++).

Run with ``python -I path/to/_ts_rules_worker.py <grammar_key> <comma-checks>``.
Input bytes are pure data and are never compiled, linked, or executed.
Uses iterative traversal (no recursion overflow) with hard byte, node, and signal caps.
"""

from __future__ import annotations

import json
import re
import sys

import tree_sitter as ts

MAX_SOURCE_BYTES = 65_536
MAX_AST_NODES = 40_000
MAX_SIGNALS = 100

_SQL_START_RE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|MERGE)\b",
    re.IGNORECASE,
)
_SQL_CLAUSE_RE = re.compile(
    r"\b(?:FROM|INTO|SET|WHERE|VALUES|TABLE|JOIN|DATABASE)\b",
    re.IGNORECASE,
)
_SHELL_NAMES = frozenset({"sh", "bash", "ash", "dash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"})
_WEAK_HASH_LITERALS = frozenset({"md5", "sha1", "sha-1"})
_C_UNSAFE_MEM = frozenset({"gets", "strcpy", "strcat", "sprintf", "vsprintf"})
_PHP_CMD_FUNCS = frozenset({"system", "shell_exec", "exec", "passthru", "popen", "proc_open"})
_CS_UNSAFE_DESER = frozenset({
    "BinaryFormatter",
    "SoapFormatter",
    "NetDataContractSerializer",
    "LosFormatter",
    "ObjectStateFormatter",
})


def _load_language(grammar_key: str) -> ts.Language:
    if grammar_key == "javascript":
        import tree_sitter_javascript as mod

        return ts.Language(mod.language())
    if grammar_key == "typescript":
        import tree_sitter_typescript as mod

        return ts.Language(mod.language_typescript())
    if grammar_key == "tsx":
        import tree_sitter_typescript as mod

        return ts.Language(mod.language_tsx())
    if grammar_key == "go":
        import tree_sitter_go as mod

        return ts.Language(mod.language())
    if grammar_key == "java":
        import tree_sitter_java as mod

        return ts.Language(mod.language())
    if grammar_key == "csharp":
        import tree_sitter_c_sharp as mod

        return ts.Language(mod.language())
    if grammar_key == "php":
        import tree_sitter_php as mod

        return ts.Language(mod.language_php())
    if grammar_key == "ruby":
        import tree_sitter_ruby as mod

        return ts.Language(mod.language())
    if grammar_key == "rust":
        import tree_sitter_rust as mod

        return ts.Language(mod.language())
    if grammar_key == "cpp":
        import tree_sitter_cpp as mod

        return ts.Language(mod.language())
    if grammar_key == "c":
        import tree_sitter_c as mod

        return ts.Language(mod.language())
    raise ValueError(f"unsupported_grammar:{grammar_key}")


def _text(node: ts.Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _strip_quotes(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {'"', "'", "`"}:
        return raw[1:-1]
    return raw


def _looks_like_sql(text: str) -> bool:
    return bool(_SQL_START_RE.search(text) and _SQL_CLAUSE_RE.search(text))


def _named_children(node: ts.Node | None) -> list[ts.Node]:
    if node is None:
        return []
    return [child for child in node.children if child.is_named]


def _has_descendant_type(node: ts.Node, types: set[str]) -> bool:
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in types:
            return True
        stack.extend(cur.children)
    return False


def _is_dynamic_sql_expr(node: ts.Node | None, lang_family: str) -> bool:
    if node is None:
        return False
    # Unwrap language-specific argument wrappers (e.g. PHP/C# argument nodes).
    if node.type == "argument" and node.named_child_count == 1:
        node = node.named_children[0]
    raw = _text(node)
    if not _looks_like_sql(raw):
        return False
    if lang_family in {"javascript", "typescript"}:
        if node.type == "template_string":
            return _has_descendant_type(node, {"template_substitution"})
        if node.type == "binary_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            return not (
                left is not None and right is not None
                and left.type == "string" and right.type == "string"
            )
        return False
    if lang_family == "go":
        if node.type == "binary_expression":
            return _has_descendant_type(node, {"identifier", "selector_expression", "call_expression"})
        if node.type == "call_expression":
            fn = _text(node.child_by_field_name("function"))
            return fn.endswith("Sprintf")
        return False
    if lang_family == "java":
        if node.type == "binary_expression":
            return _has_descendant_type(node, {"identifier", "field_access", "method_invocation"})
        if node.type == "method_invocation":
            return _text(node.child_by_field_name("name")) in {"format", "concat"}
        return False
    if lang_family == "csharp":
        if node.type == "interpolated_string_expression":
            return _has_descendant_type(node, {"interpolation"})
        if node.type == "binary_expression":
            return _has_descendant_type(
                node, {"identifier", "member_access_expression", "invocation_expression"}
            )
        if node.type == "invocation_expression":
            return _text(node.child_by_field_name("function")).endswith(".Format")
        return False
    if lang_family == "php":
        if node.type == "binary_expression":
            return _has_descendant_type(
                node, {"variable_name", "subscript_expression", "member_access_expression"}
            )
        if node.type == "encapsed_string":
            return _has_descendant_type(node, {"variable_name", "subscript_expression"})
        return False
    return False


def _first_arg_shell_name(args_node: ts.Node | None) -> str | None:
    args = _named_children(args_node)
    if not args:
        return None
    first = args[0]
    if first.type == "argument" and first.named_child_count == 1:
        first = first.named_children[0]
    val = _strip_quotes(_text(first)).lower()
    base = val.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return base if base in _SHELL_NAMES else None


def _emit_dict(check: str, call_name: str, node: ts.Node) -> dict:
    start_row, start_col = node.start_point
    end_row, end_col = node.end_point
    return {
        "check": check,
        "call": call_name,
        "line": start_row + 1,
        "column": start_col + 1,
        "end_line": end_row + 1,
        "end_column": max(start_col + 2, end_col + 1) if start_row == end_row else end_col + 1,
    }


def _inspect_js_ts(
    nodes: list[ts.Node], checks: set[str], lang_family: str
) -> list[dict]:
    signals: list[dict] = []
    has_child_process = any(
        node.type in {"string", "string_fragment"}
        and _strip_quotes(_text(node)) in {"child_process", "node:child_process"}
        for node in nodes
    )
    for node in nodes:
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            arg_list = _named_children(args)
            fn_name = _text(fn) if fn and fn.type == "identifier" else None
            prop = _text(fn.child_by_field_name("property")) if fn and fn.type == "member_expression" else None
            obj = _text(fn.child_by_field_name("object")) if fn and fn.type == "member_expression" else None

            if "js_command_exec" in checks:
                if has_child_process and (
                    fn_name in {"exec", "execSync"} or prop in {"exec", "execSync"}
                ):
                    signals.append(
                        _emit_dict("js_command_exec", f"child_process.{fn_name or prop}", node)
                    )
                elif (fn_name in {"spawn", "spawnSync"} or prop in {"spawn", "spawnSync"}) and any(
                    re.search(r"\bshell\s*:\s*true\b", _text(arg)) for arg in arg_list
                ):
                    signals.append(
                        _emit_dict("js_command_exec", f"{fn_name or prop}(shell:true)", node)
                    )

            if "js_dynamic_exec" in checks:
                if fn_name == "eval":
                    signals.append(_emit_dict("js_dynamic_exec", "eval", node))
                elif fn_name in {"setTimeout", "setInterval"} and arg_list:
                    first = arg_list[0]
                    if first.type in {"string", "template_string"}:
                        signals.append(_emit_dict("js_dynamic_exec", f"{fn_name}(string)", node))

            if "js_dom_xss_sink" in checks:
                if obj == "document" and prop in {"write", "writeln"}:
                    signals.append(_emit_dict("js_dom_xss_sink", f"document.{prop}", node))
                elif prop == "insertAdjacentHTML":
                    signals.append(_emit_dict("js_dom_xss_sink", "insertAdjacentHTML", node))

            if (
                "js_sql_concat" in checks
                and prop in {"query", "execute", "raw"}
                and arg_list
                and _is_dynamic_sql_expr(arg_list[0], lang_family)
            ):
                signals.append(_emit_dict("js_sql_concat", f"sql.{prop}", node))

            if "js_weak_crypto_tls" in checks and (fn_name == "createHash" or prop == "createHash") and arg_list:
                algo = _strip_quotes(_text(arg_list[0])).lower()
                if algo in _WEAK_HASH_LITERALS:
                    signals.append(_emit_dict("js_weak_crypto_tls", f"createHash({algo})", node))

        elif node.type == "new_expression" and "js_dynamic_exec" in checks:
            ctor = _text(node.child_by_field_name("constructor"))
            if ctor == "Function":
                signals.append(_emit_dict("js_dynamic_exec", "new Function", node))

        elif node.type == "assignment_expression" and "js_dom_xss_sink" in checks:
            left = node.child_by_field_name("left")
            if left and left.type == "member_expression":
                prop = _text(left.child_by_field_name("property"))
                if prop in {"innerHTML", "outerHTML"}:
                    signals.append(_emit_dict("js_dom_xss_sink", f"dom.{prop}", node))

        elif node.type == "jsx_attribute" and "js_dom_xss_sink" in checks:
            if _text(node).startswith("dangerouslySetInnerHTML"):
                signals.append(_emit_dict("js_dom_xss_sink", "dangerouslySetInnerHTML", node))

        elif node.type == "pair" and "js_weak_crypto_tls" in checks:
            key = _strip_quotes(_text(node.child_by_field_name("key")))
            val = _text(node.child_by_field_name("value"))
            if key == "rejectUnauthorized" and val == "false":
                signals.append(_emit_dict("js_weak_crypto_tls", "tls.rejectUnauthorized=false", node))

    return signals


def _inspect_go(nodes: list[ts.Node], checks: set[str]) -> list[dict]:
    signals: list[dict] = []
    for node in nodes:
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            arg_list = _named_children(args)
            operand = _text(fn.child_by_field_name("operand")) if fn and fn.type == "selector_expression" else ""
            field = _text(fn.child_by_field_name("field")) if fn and fn.type == "selector_expression" else ""

            if "go_command_exec" in checks and operand == "exec" and field in {"Command", "CommandContext"}:
                cmd_args = arg_list[1:] if field == "CommandContext" else arg_list
                if cmd_args:
                    shell = _strip_quotes(_text(cmd_args[0])).lower().rsplit("/", 1)[-1]
                    if shell in _SHELL_NAMES:
                        signals.append(_emit_dict("go_command_exec", f"exec.{field}({shell})", node))

            if "go_sql_concat" in checks and field in {"Query", "QueryRow", "Exec", "QueryContext", "ExecContext"}:
                sql_arg = arg_list[1] if field.endswith("Context") and len(arg_list) >= 2 else (
                    arg_list[0] if arg_list else None
                )
                if _is_dynamic_sql_expr(sql_arg, "go"):
                    signals.append(_emit_dict("go_sql_concat", f"sql.{field}", node))

            if "go_weak_crypto_tls" in checks and operand in {"md5", "sha1"} and field in {"New", "Sum"}:
                signals.append(_emit_dict("go_weak_crypto_tls", f"{operand}.{field}", node))

        elif node.type == "keyed_element" and "go_weak_crypto_tls" in checks:
            children = _named_children(node)
            if len(children) == 2 and _text(children[0]) == "InsecureSkipVerify" and _text(children[1]) == "true":
                signals.append(_emit_dict("go_weak_crypto_tls", "tls.InsecureSkipVerify=true", node))
    return signals


def _inspect_java(nodes: list[ts.Node], checks: set[str]) -> list[dict]:
    signals: list[dict] = []
    for node in nodes:
        if node.type == "method_invocation":
            obj = _text(node.child_by_field_name("object"))
            name = _text(node.child_by_field_name("name"))
            args = node.child_by_field_name("arguments")
            arg_list = _named_children(args)

            if "java_command_exec" in checks and name == "exec" and "Runtime" in obj:
                signals.append(_emit_dict("java_command_exec", "Runtime.exec", node))

            if "java_unsafe_deserialization" in checks and name == "readObject":
                signals.append(_emit_dict("java_unsafe_deserialization", "ObjectInputStream.readObject", node))

            if (
                "java_sql_concat" in checks
                and name in {"executeQuery", "executeUpdate", "execute"}
                and arg_list
                and _is_dynamic_sql_expr(arg_list[0], "java")
            ):
                signals.append(_emit_dict("java_sql_concat", f"jdbc.{name}", node))

            if "java_weak_crypto" in checks and name == "getInstance" and "MessageDigest" in obj and arg_list:
                algo = _strip_quotes(_text(arg_list[0])).lower()
                if algo in _WEAK_HASH_LITERALS:
                    signals.append(_emit_dict("java_weak_crypto", f"MessageDigest.{algo}", node))

        elif node.type == "object_creation_expression":
            type_name = _text(node.child_by_field_name("type"))
            args = node.child_by_field_name("arguments")
            if "java_command_exec" in checks and type_name == "ProcessBuilder":
                shell = _first_arg_shell_name(args)
                if shell is not None:
                    signals.append(_emit_dict("java_command_exec", f"ProcessBuilder({shell})", node))
            elif "java_unsafe_deserialization" in checks and type_name == "XMLDecoder":
                signals.append(_emit_dict("java_unsafe_deserialization", "XMLDecoder", node))
    return signals


def _inspect_csharp(nodes: list[ts.Node], checks: set[str]) -> list[dict]:
    signals: list[dict] = []
    for node in nodes:
        if node.type == "invocation_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            fn_text = _text(fn)
            if "cs_command_exec" in checks and fn_text.endswith("Process.Start"):
                shell = _first_arg_shell_name(args)
                if shell is not None:
                    signals.append(_emit_dict("cs_command_exec", f"Process.Start({shell})", node))
            if "cs_weak_crypto" in checks and fn_text in {"MD5.Create", "SHA1.Create", "System.Security.Cryptography.MD5.Create", "System.Security.Cryptography.SHA1.Create"}:
                signals.append(_emit_dict("cs_weak_crypto", fn_text.rsplit(".", 2)[-2] + ".Create", node))

        elif node.type == "object_creation_expression":
            type_name = _text(node.child_by_field_name("type")).rsplit(".", 1)[-1]
            args = node.child_by_field_name("arguments")
            arg_list = _named_children(args)
            if "cs_unsafe_deserialization" in checks and type_name in _CS_UNSAFE_DESER:
                signals.append(_emit_dict("cs_unsafe_deserialization", f"new {type_name}", node))
            elif "cs_sql_concat" in checks and type_name in {"SqlCommand", "OdbcCommand", "NpgsqlCommand"} and arg_list:
                if _is_dynamic_sql_expr(arg_list[0], "csharp"):
                    signals.append(_emit_dict("cs_sql_concat", f"new {type_name}", node))
            elif "cs_weak_crypto" in checks and type_name in {"MD5CryptoServiceProvider", "SHA1Managed", "SHA1CryptoServiceProvider"}:
                signals.append(_emit_dict("cs_weak_crypto", f"new {type_name}", node))

        elif node.type == "assignment_expression":
            left = _text(node.child_by_field_name("left"))
            right = node.child_by_field_name("right")
            right_txt = _text(right)
            if "cs_command_exec" in checks and left.endswith("UseShellExecute") and right_txt == "true":
                signals.append(_emit_dict("cs_command_exec", "UseShellExecute=true", node))
            elif "cs_unsafe_deserialization" in checks and left.endswith("TypeNameHandling") and right_txt.endswith((".All", ".Auto", ".Objects")):
                signals.append(_emit_dict("cs_unsafe_deserialization", f"TypeNameHandling={right_txt}", node))
            elif "cs_sql_concat" in checks and left.endswith("CommandText") and _is_dynamic_sql_expr(right, "csharp"):
                signals.append(_emit_dict("cs_sql_concat", "SqlCommand.CommandText", node))
    return signals


def _inspect_php(nodes: list[ts.Node], checks: set[str]) -> list[dict]:
    signals: list[dict] = []
    for node in nodes:
        if node.type == "function_call_expression":
            fn = _text(node.child_by_field_name("function")).lstrip("\\").lower()
            args = node.child_by_field_name("arguments")
            arg_list = _named_children(args)
            if "php_command_exec" in checks and fn in _PHP_CMD_FUNCS:
                signals.append(_emit_dict("php_command_exec", f"php.{fn}", node))
            elif "php_dynamic_exec" in checks and fn in {"eval", "create_function"}:
                signals.append(_emit_dict("php_dynamic_exec", f"php.{fn}", node))
            elif "php_unsafe_deserialization" in checks and fn == "unserialize":
                if len(arg_list) < 2 or "allowed_classes" not in _text(arg_list[1]).lower() or "false" not in _text(arg_list[1]).lower():
                    signals.append(_emit_dict("php_unsafe_deserialization", "php.unserialize", node))
            elif "php_sql_concat" in checks and fn in {"mysqli_query", "mysql_query", "pg_query"}:
                target = arg_list[1] if fn == "mysqli_query" and len(arg_list) >= 2 else (arg_list[0] if arg_list else None)
                if _is_dynamic_sql_expr(target, "php"):
                    signals.append(_emit_dict("php_sql_concat", f"php.{fn}", node))
            elif "php_weak_crypto" in checks and fn in {"md5", "sha1"}:
                signals.append(_emit_dict("php_weak_crypto", f"php.{fn}", node))

        elif node.type == "eval_expression" and "php_dynamic_exec" in checks:
            signals.append(_emit_dict("php_dynamic_exec", "php.eval", node))

        elif node.type == "member_call_expression" and "php_sql_concat" in checks:
            name = _text(node.child_by_field_name("name")).lower()
            args = _named_children(node.child_by_field_name("arguments"))
            if name in {"query", "exec"} and args and _is_dynamic_sql_expr(args[0], "php"):
                signals.append(_emit_dict("php_sql_concat", f"pdo.{name}", node))
    return signals


def _inspect_ruby(nodes: list[ts.Node], checks: set[str]) -> list[dict]:
    signals: list[dict] = []
    for node in nodes:
        if node.type == "call":
            recv = _text(node.child_by_field_name("receiver"))
            method = _text(node.child_by_field_name("method"))
            args = _named_children(node.child_by_field_name("arguments"))
            if (
                "rb_command_exec" in checks
                and not recv
                and method in {"system", "exec"}
                and len(args) == 1
                and (args[0].type != "string" or _has_descendant_type(args[0], {"interpolation"}))
            ):
                signals.append(_emit_dict("rb_command_exec", f"ruby.{method}", node))
            if "rb_dynamic_exec" in checks and method in {"eval", "instance_eval", "class_eval", "module_eval"}:
                signals.append(_emit_dict("rb_dynamic_exec", f"ruby.{method}", node))
            if "rb_unsafe_deserialization" in checks:
                if recv == "Marshal" and method in {"load", "restore"}:
                    signals.append(_emit_dict("rb_unsafe_deserialization", f"Marshal.{method}", node))
                elif recv == "YAML" and method == "load":
                    signals.append(_emit_dict("rb_unsafe_deserialization", "YAML.load", node))
            if "rb_weak_crypto" in checks and recv in {"Digest::MD5", "Digest::SHA1"}:
                signals.append(_emit_dict("rb_weak_crypto", f"{recv}.{method}", node))

        elif (
            node.type == "subshell"
            and "rb_command_exec" in checks
            and _has_descendant_type(node, {"interpolation"})
        ):
            signals.append(_emit_dict("rb_command_exec", "ruby.backtick_interpolation", node))
    return signals


def _inspect_rust(nodes: list[ts.Node], checks: set[str]) -> list[dict]:
    signals: list[dict] = []
    for node in nodes:
        if node.type == "call_expression":
            fn_text = _text(node.child_by_field_name("function"))
            args = node.child_by_field_name("arguments")
            if "rs_command_exec" in checks and (fn_text == "Command::new" or fn_text.endswith("::Command::new")):
                shell = _first_arg_shell_name(args)
                if shell is not None:
                    signals.append(_emit_dict("rs_command_exec", f"Command::new({shell})", node))
            elif "rs_unsafe_block" in checks and (fn_text == "transmute" or fn_text.endswith("::transmute")):
                signals.append(_emit_dict("rs_unsafe_block", "mem::transmute", node))
        elif node.type == "unsafe_block" and "rs_unsafe_block" in checks:
            signals.append(_emit_dict("rs_unsafe_block", "rust.unsafe_block", node))
    return signals


def _inspect_c_cpp(nodes: list[ts.Node], checks: set[str]) -> list[dict]:
    signals: list[dict] = []
    for node in nodes:
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        fn_name = _text(fn).rsplit("::", 1)[-1]
        if "cpp_command_exec" in checks and fn_name in {"system", "popen", "_popen"}:
            signals.append(_emit_dict("cpp_command_exec", f"c.{fn_name}", node))
        elif "cpp_unsafe_memory" in checks and fn_name in _C_UNSAFE_MEM:
            signals.append(_emit_dict("cpp_unsafe_memory", f"c.{fn_name}", node))
    return signals


def scan_source(raw: bytes, grammar_key: str, enabled_checks: set[str]) -> dict:
    if len(raw) > MAX_SOURCE_BYTES:
        return {"signals": [], "error": "source_too_large"}
    if b"\x00" in raw:
        return {"signals": [], "error": "invalid_encoding"}
    try:
        raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return {"signals": [], "error": "invalid_encoding"}
    try:
        language = _load_language(grammar_key)
        parser = ts.Parser(language)
        tree = parser.parse(raw)
    except (ImportError, ValueError, RuntimeError, MemoryError):
        return {"signals": [], "error": "parser_failed"}

    # Iterative pre-order walk bounded by MAX_AST_NODES (immune to deep-nesting RecursionError).
    nodes: list[ts.Node] = []
    stack: list[ts.Node] = [tree.root_node]
    while stack:
        current = stack.pop()
        nodes.append(current)
        if len(nodes) > MAX_AST_NODES:
            return {"signals": [], "error": "source_too_complex"}
        children = current.children
        if children:
            stack.extend(reversed(children))

    if grammar_key in {"javascript", "typescript", "tsx"}:
        lang_family = "javascript" if grammar_key == "javascript" else "typescript"
        signals = _inspect_js_ts(nodes, enabled_checks, lang_family)
    elif grammar_key == "go":
        signals = _inspect_go(nodes, enabled_checks)
    elif grammar_key == "java":
        signals = _inspect_java(nodes, enabled_checks)
    elif grammar_key == "csharp":
        signals = _inspect_csharp(nodes, enabled_checks)
    elif grammar_key == "php":
        signals = _inspect_php(nodes, enabled_checks)
    elif grammar_key == "ruby":
        signals = _inspect_ruby(nodes, enabled_checks)
    elif grammar_key == "rust":
        signals = _inspect_rust(nodes, enabled_checks)
    elif grammar_key in {"c", "cpp"}:
        signals = _inspect_c_cpp(nodes, enabled_checks)
    else:
        return {"signals": [], "error": "parser_failed"}

    if len(signals) > MAX_SIGNALS:
        return {"signals": [], "error": "too_many_findings"}

    # Deduplicate exact same (check, line, col, call) and sort deterministically.
    seen: set[tuple[str, int, int, str]] = set()
    unique: list[dict] = []
    for item in signals:
        key = (item["check"], item["line"], item["column"], item["call"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda item: (item["line"], item["column"], item["check"]))
    return {"signals": unique, "error": None}


if __name__ == "__main__":
    g_key = sys.argv[1] if len(sys.argv) > 1 else ""
    raw_checks = sys.argv[2] if len(sys.argv) > 2 else ""
    checks = {item.strip() for item in raw_checks.split(",") if item.strip()}
    output = scan_source(sys.stdin.buffer.read(MAX_SOURCE_BYTES + 1), g_key, checks)
    sys.stdout.write(json.dumps(output, ensure_ascii=True, separators=(",", ":")))
