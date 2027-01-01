"""Isolated syntax observation. The proposed answer is never an input."""

import ast
import hashlib
import json
import sys


def span(node):
    return {"line": node.lineno, "column": node.col_offset + 1,
            "end_line": node.end_lineno, "end_column": node.end_col_offset + 1}


def assigns(statement, name):
    return (isinstance(statement, ast.Assign) and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name) and statement.targets[0].id == name)


def observe(call, nodes):
    if len(call.args) != 1 or isinstance(call.args[0], ast.Starred):
        return "unknown", call
    if any(kw.arg is None or kw.arg == "args" for kw in call.keywords):
        return "unknown", call
    shell_kws = [kw for kw in call.keywords if kw.arg == "shell"]
    if (
        len(shell_kws) != 1
        or not isinstance(shell_kws[0].value, ast.Constant)
        or shell_kws[0].value.value is not True
    ):
        return "unknown", call
    argument = call.args[0]
    if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
        return "literal", argument
    if isinstance(argument, ast.BinOp):
        return "compound_expression", argument
    if isinstance(argument, ast.Call):
        return "call_result", argument
    if isinstance(argument, ast.Name):
        # Only a direct preceding statement in the same body, never a nested or older write.
        for owner in nodes:
            if not isinstance(owner, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for previous, statement in zip(owner.body, owner.body[1:]):
                if not isinstance(statement, (ast.Return, ast.Expr)) or statement.value is not call:
                    continue
                if assigns(previous, argument.id) and isinstance(previous.value, ast.Call):
                    return "call_result", previous.value
                if (isinstance(previous, ast.If) and not previous.orelse
                        and len(previous.body) == 1 and assigns(previous.body[0], argument.id)):
                    return "conditional_assignment", previous.body[0]
    return "unknown", argument


def main():
    content = sys.stdin.buffer.read(65_537)
    if len(content) > 65_536:
        return 1
    target = json.loads(sys.argv[1])
    tree = ast.parse(content.decode("utf-8-sig"), filename="<premise>")
    nodes = list(ast.walk(tree))
    if len(nodes) > 20_000:
        return 1
    matches = [node for node in nodes if isinstance(node, ast.Call) and span(node) == target]
    if len(matches) != 1:
        return 1
    form, evidence = observe(matches[0], nodes)
    print(json.dumps({"source_sha256": hashlib.sha256(content).hexdigest(),
                      "call": span(matches[0]), "location": span(evidence), "form": form}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        sys.exit(1)
