"""Rule catalog: metadata plus compiled regex rules.

Python-specific rules are implemented with an AST visitor (see
scanners/python_ast.py) and reference metadata from PY_RULES below.
Regex rules cover secrets and JS/TS/Go/PHP patterns.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "change-me",
    "change_me",
    "your_",
    "your-",
    "dummy",
    "not-a-real",
    "not_a_real",
    "replace-me",
    "replace_me",
    "sample",
    "redacted",
    "xxxx",
)


def is_placeholder(value: str) -> bool:
    """Heuristic to avoid flagging documentation/dummy secrets."""
    lowered = value.lower()
    if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
        return True
    return len(set(value)) < 3


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    confidence: str
    languages: tuple[str, ...]
    cwe: str
    owasp: str
    description: str
    remediation: str


@dataclass(frozen=True)
class RegexRule:
    rule: Rule
    pattern: re.Pattern[str]
    extensions: tuple[str, ...] | None = None  # None = every text file
    context_pattern: re.Pattern[str] | None = None


def _r(
    rule_id: str,
    title: str,
    severity: str,
    confidence: str,
    languages: tuple[str, ...],
    cwe: str,
    owasp: str,
    description: str,
    remediation: str,
) -> Rule:
    return Rule(rule_id, title, severity, confidence, languages, cwe, owasp, description, remediation)


INJECTION = "A03:2021 - Injection"
CRYPTO = "A02:2021 - Cryptographic Failures"
DESIGN = "A04:2021 - Insecure Design"
MISCONFIG = "A05:2021 - Security Misconfiguration"
INTEGRITY = "A08:2021 - Software and Data Integrity Failures"
AUTHN = "A07:2021 - Identification and Authentication Failures"

PY_RULES: dict[str, Rule] = {
    "SL-PY-001": _r(
        "SL-PY-001",
        "Code injection via eval()/exec()",
        "critical",
        "high",
        ("python",),
        "CWE-95",
        INJECTION,
        "eval() or exec() executes a string as Python code; untrusted input becomes arbitrary code execution.",
        "Replace eval()/exec() with explicit parsing (ast.literal_eval for data, argparse/enum mapping for dispatch).",
    ),
    "SL-PY-002": _r(
        "SL-PY-002",
        "OS command injection",
        "high",
        "high",
        ("python",),
        "CWE-78",
        INJECTION,
        "os.system/os.popen or subprocess with shell=True passes a command string to a shell, enabling command injection.",
        "Use subprocess.run([...], shell=False) with an argument list; validate inputs against an allowlist and avoid shells.",
    ),
    "SL-PY-003": _r(
        "SL-PY-003",
        "Insecure deserialization (pickle/marshal/dill)",
        "high",
        "high",
        ("python",),
        "CWE-502",
        INTEGRITY,
        "Deserializing pickle/marshal/dill data can execute arbitrary code when the input is attacker-controlled.",
        "Use a safe data format such as JSON, or signed messages (HMAC) if binary serialization is required.",
    ),
    "SL-PY-004": _r(
        "SL-PY-004",
        "Unsafe YAML load",
        "high",
        "high",
        ("python",),
        "CWE-502",
        INTEGRITY,
        "yaml.load()/yaml.unsafe_load() without a safe loader can construct arbitrary Python objects.",
        "Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
    ),
    "SL-PY-005": _r(
        "SL-PY-005",
        "SQL injection (dynamically built query)",
        "high",
        "high",
        ("python",),
        "CWE-89",
        INJECTION,
        "A SQL statement passed to execute() is built with f-strings, % formatting, .format() or concatenation.",
        "Use parameterised queries with placeholders (e.g. cursor.execute(sql, params)) and never interpolate values.",
    ),
    "SL-PY-006": _r(
        "SL-PY-006",
        "Hardcoded secret in Python source",
        "high",
        "medium",
        ("python",),
        "CWE-798",
        AUTHN,
        "A password, token, API key or secret is assigned a string literal in source code.",
        "Load secrets from environment variables or a secret manager; rotate any exposed credential.",
    ),
    "SL-PY-007": _r(
        "SL-PY-007",
        "TLS certificate verification disabled",
        "high",
        "high",
        ("python",),
        "CWE-295",
        CRYPTO,
        "Requests verify=False, ssl._create_unverified_context() or ssl.CERT_NONE disables certificate validation.",
        "Keep certificate verification enabled; configure a CA bundle or truststore instead of disabling checks.",
    ),
    "SL-PY-008": _r(
        "SL-PY-008",
        "Debug mode enabled",
        "medium",
        "medium",
        ("python",),
        "CWE-489",
        MISCONFIG,
        "Running a web application with debug=True enables the interactive debugger and verbose error disclosure.",
        "Disable debug mode in non-development environments and control it via configuration.",
    ),
    "SL-PY-009": _r(
        "SL-PY-009",
        "Weak hash algorithm (MD5/SHA-1)",
        "low",
        "medium",
        ("python",),
        "CWE-327",
        CRYPTO,
        "MD5 and SHA-1 are broken for collision resistance and unsuitable for passwords or signatures.",
        "Use SHA-256+ for integrity, and Argon2id/bcrypt/scrypt for password hashing.",
    ),
    "SL-PY-010": _r(
        "SL-PY-010",
        "World-writable file permissions",
        "medium",
        "high",
        ("python",),
        "CWE-732",
        MISCONFIG,
        "os.chmod() with mode bits that allow writes by other users (0o002) weakens file access control.",
        "Grant the minimum required permissions (e.g. 0o600 for secrets, 0o644 for public files); never use 0o777.",
    ),
}

SECRET_RULE_IDS = frozenset(
    {
        "SL-PY-006",
        "SL-SEC-001",
        "SL-SEC-002",
        "SL-SEC-003",
        "SL-SEC-004",
        "SL-SEC-005",
    }
)

JS_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
PHP_EXTENSIONS = (".php",)

REGEX_RULES: tuple[RegexRule, ...] = (
    RegexRule(
        _r(
            "SL-SEC-001",
            "Hardcoded private key",
            "critical",
            "high",
            ("any",),
            "CWE-321",
            CRYPTO,
            "A PEM private key block is embedded in the repository.",
            "Remove the key, rotate it, and load private keys from a secret manager or mounted file outside version control.",
        ),
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    RegexRule(
        _r(
            "SL-SEC-002",
            "Hardcoded AWS access key ID",
            "high",
            "high",
            ("any",),
            "CWE-798",
            AUTHN,
            "An AWS access key ID pattern (AKIA...) appears in source.",
            "Remove the key, rotate it in IAM, and use workload roles or environment-injected credentials.",
        ),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    RegexRule(
        _r(
            "SL-SEC-003",
            "Hardcoded GitHub token",
            "high",
            "high",
            ("any",),
            "CWE-798",
            AUTHN,
            "A GitHub personal access token pattern (ghp_/gho_/ghu_/ghs_/ghr_) appears in source.",
            "Revoke the token in GitHub settings and use GitHub Actions secrets or a short-lived installation token.",
        ),
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ),
    RegexRule(
        _r(
            "SL-SEC-004",
            "Hardcoded Slack token",
            "high",
            "high",
            ("any",),
            "CWE-798",
            AUTHN,
            "A Slack API token pattern (xox...) appears in source.",
            "Revoke the token in Slack and inject it from a secret manager at runtime.",
        ),
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    RegexRule(
        _r(
            "SL-SEC-005",
            "Generic hardcoded credential assignment",
            "medium",
            "medium",
            ("any",),
            "CWE-798",
            AUTHN,
            "A key/secret/token/password field is assigned a long string literal.",
            "Move credentials to environment variables or a secret manager and rotate the exposed value.",
        ),
        re.compile(
            r"""\b(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*["'][A-Za-z0-9_\-]{20,}["']""",
            re.IGNORECASE,
        ),
    ),
    RegexRule(
        _r(
            "SL-JS-001",
            "DOM XSS sink",
            "high",
            "medium",
            ("javascript", "typescript"),
            "CWE-79",
            INJECTION,
            "Assigning to innerHTML/outerHTML, document.write(), insertAdjacentHTML or dangerouslySetInnerHTML can render untrusted content as HTML.",
            "Use textContent or framework auto-escaping; sanitize HTML with a vetted library (e.g. DOMPurify) when HTML is required.",
        ),
        re.compile(
            r"(?:\.(?:innerHTML|outerHTML)\s*=|document\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|\.insertAdjacentHTML\s*\()"
        ),
        extensions=JS_EXTENSIONS,
    ),
    RegexRule(
        _r(
            "SL-JS-002",
            "Dynamic code execution (eval/new Function)",
            "critical",
            "high",
            ("javascript", "typescript"),
            "CWE-95",
            INJECTION,
            "eval() or new Function() executes a string as JavaScript code.",
            "Avoid dynamic code execution; use JSON.parse for data and explicit dispatch tables for behaviour.",
        ),
        re.compile(r"\b(?:eval|new\s+Function)\s*\("),
        extensions=JS_EXTENSIONS,
    ),
    RegexRule(
        _r(
            "SL-JS-003",
            "child_process exec/execSync call",
            "high",
            "medium",
            ("javascript", "typescript"),
            "CWE-78",
            INJECTION,
            "child_process.exec/execSync spawns a shell, which enables command injection if input is interpolated.",
            "Use execFile/spawn with an argument array and shell: false; validate inputs against an allowlist.",
        ),
        re.compile(r"\b(?:exec|execSync)\s*\("),
        extensions=JS_EXTENSIONS,
        context_pattern=re.compile(
            r"""(?:require\(\s*['"]child_process['"]\s*\)|from\s+['"]child_process['"]|require\(\s*['"]node:child_process['"]\s*\)|from\s+['"]node:child_process['"])"""
        ),
    ),
    RegexRule(
        _r(
            "SL-GO-001",
            "Shell command execution via exec.Command",
            "high",
            "medium",
            ("go",),
            "CWE-78",
            INJECTION,
            "exec.Command invokes a shell (sh/bash/cmd/powershell); interpolated input enables command injection.",
            "Call the target binary directly with separate arguments: exec.CommandContext(ctx, \"tool\", args...).",
        ),
        re.compile(r'exec\.Command\(\s*"(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|cmd|powershell)"'),
        extensions=(".go",),
    ),
    RegexRule(
        _r(
            "SL-GO-002",
            "SQL injection (formatted query string)",
            "high",
            "high",
            ("go",),
            "CWE-89",
            INJECTION,
            "A SQL query is built with fmt.Sprintf or string concatenation before Query/Exec.",
            "Use parameter placeholders ($1, ?) and pass values as separate arguments to Query/Exec.",
        ),
        re.compile(
            r"""\.(?:Query|QueryRow|Exec)(?:Context)?\(\s*(?:fmt\.Sprintf\(|["`][^"`\n]*["`]\s*\+)"""
        ),
        extensions=(".go",),
    ),
    RegexRule(
        _r(
            "SL-GO-003",
            "TLS certificate verification disabled",
            "high",
            "high",
            ("go",),
            "CWE-295",
            CRYPTO,
            "tls.Config{InsecureSkipVerify: true} disables server certificate validation.",
            "Remove InsecureSkipVerify; use a custom RootCAs pool or ServerName for private PKI.",
        ),
        re.compile(r"InsecureSkipVerify\s*:\s*true"),
        extensions=(".go",),
    ),
    RegexRule(
        _r(
            "SL-PHP-001",
            "PHP code/command execution with dynamic input",
            "critical",
            "high",
            ("php",),
            "CWE-95",
            INJECTION,
            "eval/system/shell_exec/passthru/exec/popen is called with a variable or concatenated input.",
            "Remove dynamic execution; use escapeshellarg/escapeshellcmd with allowlisted binaries if a command is unavoidable.",
        ),
        re.compile(
            r"""\b(?:eval|system|shell_exec|passthru|exec|popen)\s*\(\s*(?:\$|["'][^"']*["']\s*\.\s*\$|\$_(?:GET|POST|REQUEST|COOKIE))""",
            re.IGNORECASE,
        ),
        extensions=PHP_EXTENSIONS,
    ),
    RegexRule(
        _r(
            "SL-PHP-002",
            "Unsafe PHP deserialization",
            "high",
            "medium",
            ("php",),
            "CWE-502",
            INTEGRITY,
            "unserialize() is called on a variable / request input, enabling PHP object injection.",
            "Use json_decode() instead; if PHP serialization is mandatory, sign and validate the payload.",
        ),
        re.compile(r"\bunserialize\s*\(\s*\$", re.IGNORECASE),
        extensions=PHP_EXTENSIONS,
    ),
    RegexRule(
        _r(
            "SL-PHP-003",
            "SQL injection via superglobal input",
            "high",
            "high",
            ("php",),
            "CWE-89",
            INJECTION,
            "A query is built directly with $_GET/$_POST/$_REQUEST/$_COOKIE data.",
            "Use prepared statements with bound parameters (PDO or mysqli) and never concatenate request data into SQL.",
        ),
        re.compile(
            r"(?:mysqli?_query|->\s*(?:query|exec))\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)",
            re.IGNORECASE,
        ),
        extensions=PHP_EXTENSIONS,
    ),
    RegexRule(
        _r(
            "SL-PHP-004",
            "Reflected XSS via superglobal output",
            "medium",
            "medium",
            ("php",),
            "CWE-79",
            INJECTION,
            "Request data is printed directly into a response without output encoding.",
            "Encode output according to context with htmlspecialchars($value, ENT_QUOTES, 'UTF-8').",
        ),
        re.compile(
            r"\b(?:echo|print|printf)\s+[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)",
            re.IGNORECASE,
        ),
        extensions=PHP_EXTENSIONS,
    ),
    RegexRule(
        _r(
            "SL-PHP-005",
            "Local/remote file inclusion via superglobal",
            "high",
            "high",
            ("php",),
            "CWE-98",
            INJECTION,
            "include/require uses request data, allowing file inclusion attacks.",
            "Map user input to a fixed allowlist of templates/files; never pass request values directly to include.",
        ),
        re.compile(
            r"\b(?:include|require)(?:_once)?\s*\(?\s*[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)",
            re.IGNORECASE,
        ),
        extensions=PHP_EXTENSIONS,
    ),
)


def all_rules() -> list[Rule]:
    """Return every known rule ordered by id."""
    rules = list(PY_RULES.values()) + [regex_rule.rule for regex_rule in REGEX_RULES]
    return sorted(rules, key=lambda rule: rule.id)


def rule_by_id() -> dict[str, Rule]:
    return {rule.id: rule for rule in all_rules()}
