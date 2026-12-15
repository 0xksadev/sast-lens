"""Python AST scanner.

AST-based checks produce fewer false positives than regex for Python because
they inspect call targets, keywords and expression structure rather than text.
"""

from __future__ import annotations

import ast
import re

from ..models import Finding
from ..rules import PY_RULES, is_placeholder
from ..suppression import is_suppressed

SECRET_NAME_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api_?key|apikey|access_?key|private_?key|secret_?key)"
)
STRING_LITERAL_RE = re.compile(r"""(?P<q>["'])(?:\\.|(?!\1).)*\1""")

SUBPROCESS_FUNCS = {"run", "call", "Popen", "check_output", "check_call"}
SQL_METHODS = {"execute", "executemany", "raw"}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _call_names(call: ast.Call) -> tuple[str, str]:
    """Return (bare/last name, full dotted name) for a call target."""
    dotted = _dotted(call.func)
    if isinstance(call.func, ast.Name):
        return call.func.id, dotted
    if isinstance(call.func, ast.Attribute):
        return call.func.attr, dotted
    return "", dotted


def _is_str_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _is_constant_string_expr(node: ast.AST) -> bool:
    if _is_str_constant(node):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_constant_string_expr(node.left) and _is_constant_string_expr(node.right)
    return False


def _sql_arg_kind(arg: ast.AST) -> str | None:
    """Return how a SQL argument is built when it is dynamic, else None."""
    if isinstance(arg, ast.JoinedStr):
        return "an f-string"
    if isinstance(arg, ast.BinOp):
        if isinstance(arg.op, ast.Mod):
            return "% formatting"
        if isinstance(arg.op, ast.Add) and not _is_constant_string_expr(arg):
            return "string concatenation"
    if isinstance(arg, ast.Call):
        func = arg.func
        if isinstance(func, ast.Attribute) and func.attr == "format":
            return ".format()"
    return None


def _keyword(call: ast.Call, name: str) -> ast.keyword | None:
    return next((kw for kw in call.keywords if kw.arg == name), None)


def _is_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


class _PythonVisitor(ast.NodeVisitor):
    def __init__(self, path: str, source_lines: list[str]):
        self.path = path
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, int, int]] = set()

    def _snippet(self, node: ast.AST, *, redact: bool = False) -> str:
        lineno = getattr(node, "lineno", 1)
        line = ""
        if 1 <= lineno <= len(self.source_lines):
            line = self.source_lines[lineno - 1].strip()
        if redact:
            line = STRING_LITERAL_RE.sub('"***"', line)
        return line[:240]

    def _add(self, rule_id: str, node: ast.AST, message: str | None = None, *, redact: bool = False) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        key = (rule_id, lineno, col)
        if key in self._seen:
            return
        self._seen.add(key)
        end_line = getattr(node, "end_lineno", None) or lineno
        if is_suppressed(self.source_lines, rule_id, lineno, end_line, include_previous=True):
            return
        rule = PY_RULES[rule_id]
        self.findings.append(
            Finding(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                confidence=rule.confidence,
                path=self.path,
                line=lineno,
                column=col + 1,
                snippet=self._snippet(node, redact=redact),
                message=message or rule.description,
                cwe=rule.cwe,
                owasp=rule.owasp,
                remediation=rule.remediation,
            )
        )

    # -- calls -----------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        name, dotted = _call_names(node)

        if dotted in ("eval", "exec"):
            self._add("SL-PY-001", node)
        if dotted in ("os.system", "os.popen"):
            self._add("SL-PY-002", node)
        if name in SUBPROCESS_FUNCS and dotted.startswith("subprocess."):
            shell_kw = _keyword(node, "shell")
            if shell_kw is not None and _is_true(shell_kw.value):
                self._add("SL-PY-002", node)
        if dotted in ("pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "dill.load", "dill.loads"):
            self._add("SL-PY-003", node)
        if dotted in ("yaml.load", "yaml.unsafe_load"):
            safe = False
            if dotted == "yaml.load":
                loader_kw = _keyword(node, "Loader")
                if loader_kw is not None:
                    loader_name = _dotted(loader_kw.value).split(".")[-1]
                    safe = loader_name in SAFE_YAML_LOADERS
            if not safe:
                self._add("SL-PY-004", node)
        if name in SQL_METHODS and node.args:
            kind = _sql_arg_kind(node.args[0])
            if kind:
                self._add("SL-PY-005", node, f"SQL statement passed to {name}() is built with {kind}.")
        verify_kw = _keyword(node, "verify")
        if verify_kw is not None and _is_false(verify_kw.value):
            self._add("SL-PY-007", node, "TLS certificate verification is disabled with verify=False.")
        if dotted == "ssl._create_unverified_context":
            self._add("SL-PY-007", node)
        if name in ("md5", "sha1") and dotted.startswith("hashlib."):
            self._add("SL-PY-009", node)
        if dotted == "os.chmod" and len(node.args) >= 2:
            mode = _const_int(node.args[1])
            if mode is not None and mode & 0o002:
                self._add("SL-PY-010", node, f"os.chmod() grants world-writable permissions ({oct(mode)}).")
        if name == "run":
            debug_kw = _keyword(node, "debug")
            if debug_kw is not None and _is_true(debug_kw.value):
                self._add("SL-PY-008", node)

        self.generic_visit(node)

    # -- assignments -----------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_assignment(node.targets, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_assignment([node.target], node.value, node)
        self.generic_visit(node)

    def _check_assignment(self, targets: list[ast.expr], value: ast.expr, node: ast.AST) -> None:
        for target in targets:
            target_name = ""
            if isinstance(target, ast.Name):
                target_name = target.id
            elif isinstance(target, ast.Attribute):
                target_name = target.attr
                if target.attr == "debug" and _is_true(value):
                    self._add("SL-PY-008", node, "Debug mode is enabled by assigning debug = True.")
            if not target_name:
                continue
            if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                continue
            secret_value = value.value
            if (
                SECRET_NAME_RE.search(target_name)
                and len(secret_value) >= 8
                and not is_placeholder(secret_value)
            ):
                self._add(
                    "SL-PY-006",
                    node,
                    f"Hardcoded value assigned to '{target_name}'.",
                    redact=True,
                )

    # -- attributes ------------------------------------------------------
    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "CERT_NONE":
            self._add("SL-PY-007", node, "ssl.CERT_NONE disables certificate verification.")
        self.generic_visit(node)


def scan_python(source: str, path: str) -> list[Finding]:
    """Scan Python *source*. Raises SyntaxError when the file cannot be parsed."""
    source_lines = source.splitlines()
    tree = ast.parse(source, filename=path)
    visitor = _PythonVisitor(path, source_lines)
    visitor.visit(tree)
    return visitor.findings
