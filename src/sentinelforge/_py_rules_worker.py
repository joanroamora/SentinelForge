"""Bounded, standalone Python AST worker for multi-family rulepack checks (F1-F5).

Run with ``python -I -S path/to/_py_rules_worker.py <comma-checks>``.
Only stdlib imports belong here. Input bytes are pure data and never executed.
"""

import ast
import json
import re
import sys

MAX_SOURCE_BYTES = 65_536
MAX_AST_NODES = 20_000
MAX_SIGNALS = 100

_SQL_START_RE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|MERGE)\b",
    re.IGNORECASE,
)
_SQL_CLAUSE_RE = re.compile(
    r"\b(?:FROM|INTO|SET|WHERE|VALUES|TABLE|JOIN|DATABASE)\b",
    re.IGNORECASE,
)
_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "request"})
_WEAK_HASHES = frozenset({"md5", "sha1"})
_SQL_METHODS = frozenset({"execute", "executemany", "raw"})


def _looks_like_sql(text: str) -> bool:
    return bool(_SQL_START_RE.search(text) and _SQL_CLAUSE_RE.search(text))


def _contains_sql_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _looks_like_sql(node.value)
    if isinstance(node, ast.JoinedStr):
        joined = " ".join(
            part.value
            for part in node.values
            if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        return _looks_like_sql(joined)
    if isinstance(node, ast.BinOp):
        return _contains_sql_literal(node.left) or _contains_sql_literal(node.right)
    return False


def _is_pure_constant_str(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_pure_constant_str(node.left) and _is_pure_constant_str(node.right)
    return False


def _is_dynamic_sql(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        has_dynamic = any(isinstance(part, ast.FormattedValue) for part in node.values)
        return has_dynamic and _contains_sql_literal(node)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if _is_pure_constant_str(node):
            return False
        return _contains_sql_literal(node)
    return bool(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _contains_sql_literal(node.func.value)
    )


def _kw_bool(call: ast.Call, name: str) -> bool | None:
    for kw in call.keywords:
        if kw.arg == name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
            return kw.value.value
    return None


def _loader_is_safe(call: ast.Call) -> bool:
    loader_node: ast.AST | None = None
    for kw in call.keywords:
        if kw.arg == "Loader":
            loader_node = kw.value
            break
    if loader_node is None and len(call.args) >= 2:
        loader_node = call.args[1]
    if loader_node is None:
        return False
    if isinstance(loader_node, ast.Name):
        return loader_node.id in _SAFE_YAML_LOADERS
    if isinstance(loader_node, ast.Attribute):
        return loader_node.attr in _SAFE_YAML_LOADERS
    return False


def _collect_imports(nodes: list[ast.AST]) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """Collect imported module aliases and direct symbol imports across the AST."""
    mod_aliases: dict[str, str] = {}
    sym_aliases: dict[str, tuple[str, str]] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                mod_aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                sym_aliases[local] = (node.module, alias.name)
    return mod_aliases, sym_aliases


def _collect_defined_names(nodes: list[ast.AST]) -> set[str]:
    defined: set[str] = set()
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
    return defined


def _resolve_call_target(
    call: ast.Call,
    mod_aliases: dict[str, str],
    sym_aliases: dict[str, tuple[str, str]],
) -> tuple[str | None, str | None]:
    """Return (module, symbol) if resolved from imports, else (None, func_name)."""
    if isinstance(call.func, ast.Name):
        name = call.func.id
        if name in sym_aliases:
            return sym_aliases[name]
        return None, name
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        root = call.func.value.id
        if root in mod_aliases:
            return mod_aliases[root], call.func.attr
        return root, call.func.attr
    return None, None


def scan_source(raw: bytes, enabled_checks: set[str]) -> dict:
    if len(raw) > MAX_SOURCE_BYTES:
        return {"signals": [], "error": "source_too_large"}
    try:
        source = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return {"signals": [], "error": "invalid_encoding"}
    try:
        tree = ast.parse(source, filename="<local-source>")
        nodes: list[ast.AST] = []
        for node in ast.walk(tree):
            nodes.append(node)
            if len(nodes) > MAX_AST_NODES:
                return {"signals": [], "error": "source_too_complex"}

        mod_aliases, sym_aliases = _collect_imports(nodes)
        defined_names = _collect_defined_names(nodes)
        signals: list[dict] = []

        def emit(check: str, call_name: str, node: ast.Call) -> None:
            signals.append({
                "check": check,
                "call": call_name,
                "line": node.lineno,
                "column": node.col_offset + 1,
                "end_line": node.end_lineno or node.lineno,
                "end_column": (node.end_col_offset or node.col_offset) + 1,
            })

        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            mod, sym = _resolve_call_target(node, mod_aliases, sym_aliases)

            if "py_os_command_exec" in enabled_checks and mod == "os" and sym in {"system", "popen"}:
                emit("py_os_command_exec", f"os.{sym}", node)

            if "py_dynamic_exec" in enabled_checks:
                if (
                    mod is None
                    and sym in {"eval", "exec", "__import__"}
                    and sym not in defined_names
                    and sym not in sym_aliases
                ):
                    emit("py_dynamic_exec", sym, node)
                elif mod == "builtins" and sym in {"eval", "exec", "__import__"}:
                    emit("py_dynamic_exec", f"builtins.{sym}", node)

            if "py_unsafe_deserialization" in enabled_checks:
                if mod in {"pickle", "_pickle", "cPickle"} and sym in {"load", "loads"}:
                    emit("py_unsafe_deserialization", f"{mod}.{sym}", node)
                elif mod == "marshal" and sym in {"load", "loads"}:
                    emit("py_unsafe_deserialization", f"marshal.{sym}", node)
                elif mod == "shelve" and sym == "open":
                    emit("py_unsafe_deserialization", "shelve.open", node)
                elif mod == "yaml" and sym == "unsafe_load":
                    emit("py_unsafe_deserialization", "yaml.unsafe_load", node)
                elif mod == "yaml" and sym == "load" and not _loader_is_safe(node):
                    emit("py_unsafe_deserialization", "yaml.load", node)

            if (
                "py_sql_string_format" in enabled_checks
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in _SQL_METHODS
            ):
                query_arg: ast.AST | None = node.args[0] if node.args else None
                if query_arg is None:
                    for kw in node.keywords:
                        if kw.arg in {"sql", "query", "statement"}:
                            query_arg = kw.value
                            break
                if query_arg is not None and _is_dynamic_sql(query_arg):
                    emit("py_sql_string_format", f"sql.{node.func.attr}", node)

            if "py_weak_crypto_tls" in enabled_checks:
                if mod == "hashlib" and sym in _WEAK_HASHES:
                    if _kw_bool(node, "usedforsecurity") is not False:
                        emit("py_weak_crypto_tls", f"hashlib.{sym}", node)
                elif mod == "hashlib" and sym == "new" and node.args:
                    first = node.args[0]
                    if (
                        isinstance(first, ast.Constant)
                        and isinstance(first.value, str)
                        and first.value.lower() in _WEAK_HASHES
                        and _kw_bool(node, "usedforsecurity") is not False
                    ):
                        emit("py_weak_crypto_tls", f"hashlib.new({first.value.lower()})", node)
                elif mod in {"requests", "httpx"} and sym in _HTTP_METHODS:
                    if _kw_bool(node, "verify") is False:
                        emit("py_weak_crypto_tls", f"{mod}.{sym}(verify=False)", node)
                elif mod == "httpx" and sym in {"Client", "AsyncClient"}:
                    if _kw_bool(node, "verify") is False:
                        emit("py_weak_crypto_tls", f"httpx.{sym}(verify=False)", node)
                elif mod == "ssl" and sym == "_create_unverified_context":
                    emit("py_weak_crypto_tls", "ssl._create_unverified_context", node)

            if len(signals) > MAX_SIGNALS:
                return {"signals": [], "error": "too_many_findings"}

        signals.sort(key=lambda item: (item["line"], item["column"], item["check"]))
        return {"signals": signals, "error": None}
    except (SyntaxError, ValueError):
        return {"signals": [], "error": "invalid_python"}
    except (MemoryError, RecursionError):
        return {"signals": [], "error": "source_too_complex"}


if __name__ == "__main__":
    raw_checks = sys.argv[1] if len(sys.argv) > 1 else ""
    checks = {item.strip() for item in raw_checks.split(",") if item.strip()}
    result = scan_source(sys.stdin.buffer.read(MAX_SOURCE_BYTES + 1), checks)
    sys.stdout.write(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
