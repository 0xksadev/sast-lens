# Rule catalog

sast-lens ships **26 rules**: 10 Python AST rules, 5 secret rules that scan every text file, and 11 rules for JavaScript/TypeScript, Go and PHP.

Every rule has a stable ID, severity, confidence, CWE and OWASP Top 10 (2021) mapping. All examples below are proof-of-concept **vulnerable** snippets paired with a secure fix; run `python3 -m sast_lens scan tests/fixtures/vulnerable` to reproduce the detections against the bundled fixtures.

Severity ordering: `low < medium < high < critical`.

## Summary table

| Rule | Severity | Confidence | Languages | CWE | OWASP | Detects |
| --- | --- | --- | --- | --- | --- | --- |
| SL-PY-001 | critical | high | Python | CWE-95 | A03 | `eval()` / `exec()` |
| SL-PY-002 | high | high | Python | CWE-78 | A03 | `os.system`, `os.popen`, `subprocess(..., shell=True)` |
| SL-PY-003 | high | high | Python | CWE-502 | A08 | `pickle` / `marshal` / `dill` loads |
| SL-PY-004 | high | high | Python | CWE-502 | A08 | `yaml.load` / `yaml.unsafe_load` without safe loader |
| SL-PY-005 | high | high | Python | CWE-89 | A03 | SQL built with f-string, `%`, `.format()`, concat |
| SL-PY-006 | high | medium | Python | CWE-798 | A07 | hardcoded secret assignment |
| SL-PY-007 | high | high | Python | CWE-295 | A02 | `verify=False`, `ssl.CERT_NONE`, unverified context |
| SL-PY-008 | medium | medium | Python | CWE-489 | A05 | `debug=True` / `app.debug = True` |
| SL-PY-009 | low | medium | Python | CWE-327 | A02 | `hashlib.md5` / `hashlib.sha1` |
| SL-PY-010 | medium | high | Python | CWE-732 | A05 | `os.chmod` with world-writable bits |
| SL-SEC-001 | critical | high | any text | CWE-321 | A02 | PEM private key block |
| SL-SEC-002 | high | high | any text | CWE-798 | A07 | AWS access key ID (`AKIA...`) |
| SL-SEC-003 | high | high | any text | CWE-798 | A07 | GitHub token (`ghp_`, `gho_`, ...) |
| SL-SEC-004 | high | high | any text | CWE-798 | A07 | Slack token (`xox[baprs]-`) |
| SL-SEC-005 | medium | medium | any text | CWE-798 | A07 | generic API key/secret/token/password literal |
| SL-JS-001 | high | medium | JS/TS | CWE-79 | A03 | DOM XSS sinks (`innerHTML`, `document.write`, ...) |
| SL-JS-002 | critical | high | JS/TS | CWE-95 | A03 | `eval()` / `new Function()` |
| SL-JS-003 | high | medium | JS/TS | CWE-78 | A03 | `child_process.exec` / `execSync` |
| SL-GO-001 | high | medium | Go | CWE-78 | A03 | `exec.Command("sh", ...)` |
| SL-GO-002 | high | high | Go | CWE-89 | A03 | `fmt.Sprintf` / concatenated SQL in `Query`/`Exec` |
| SL-GO-003 | high | high | Go | CWE-295 | A02 | `InsecureSkipVerify: true` |
| SL-PHP-001 | critical | high | PHP | CWE-95 | A03 | `eval`/`system`/`exec` with dynamic input |
| SL-PHP-002 | high | medium | PHP | CWE-502 | A08 | `unserialize($var)` |
| SL-PHP-003 | high | high | PHP | CWE-89 | A03 | query built with superglobal data |
| SL-PHP-004 | medium | medium | PHP | CWE-79 | A03 | `echo`/`print` of superglobal data |
| SL-PHP-005 | high | high | PHP | CWE-98 | A03 | `include`/`require` of superglobal data |

---

## Python rules (AST-based)

Python files are parsed with `ast`. Detections are based on call targets, keywords and expression shape, so comments and unrelated strings do not trigger rules. SQL injection detection is intentionally limited to dynamically built first arguments of `execute()`/`executemany()`/`raw()`; it does not perform cross-function taint tracking.

### SL-PY-001 — Code injection via eval()/exec()

**Vulnerable (PoC)**
```python
def run_code(user_input):
    return eval(user_input)  # attacker controls a Python expression
```
**Detection:** call to built-in `eval` or `exec`.
**Fix**
```python
import ast

def run_code(text):
    return ast.literal_eval(text)  # data only, no code execution
```

### SL-PY-002 — OS command injection

**Vulnerable (PoC)**
```python
import os, subprocess

def ping(host):
    os.system("ping -c 1 " + host)
    return subprocess.run(host, shell=True)
```
**Detection:** `os.system`, `os.popen`, or `subprocess.run/call/Popen/check_output/check_call` with `shell=True`.
**Fix**
```python
import subprocess

def ping(host):
    return subprocess.run(["ping", "-c", "1", host], shell=False, timeout=5)
```

### SL-PY-003 — Insecure deserialization (pickle/marshal/dill)

**Vulnerable (PoC)**
```python
import pickle

def load_session(blob):
    return pickle.loads(blob)  # arbitrary code execution via __reduce__
```
**Detection:** `pickle.load/loads`, `marshal.load/loads`, `dill.load/loads`.
**Fix**
```python
import json

def load_session(blob):
    return json.loads(blob)
```

### SL-PY-004 — Unsafe YAML load

**Vulnerable (PoC)**
```python
import yaml

def load_config(raw):
    return yaml.load(raw)  # can instantiate arbitrary Python objects
```
**Detection:** `yaml.load` without a safe loader, or `yaml.unsafe_load`. `yaml.safe_load()` and `Loader=yaml.SafeLoader` are not flagged.
**Fix**
```python
import yaml

def load_config(raw):
    return yaml.safe_load(raw)
```

### SL-PY-005 — SQL injection (dynamically built query)

**Vulnerable (PoC)**
```python
def find_user(cursor, name):
    return cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")

def find_user_fmt(cursor, name):
    return cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
```
**Detection:** first argument of `execute` / `executemany` / `raw` built with an f-string, `%` formatting, `"…".format(...)`, or string concatenation that includes a non-constant operand.
**Fix**
```python
def find_user(cursor, name):
    return cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
```

### SL-PY-006 — Hardcoded secret in Python source

**Vulnerable (PoC)**
```python
DB_PASSWORD = "lab-only-password"   # stored in source control
```
**Detection:** assignment to a name matching password/secret/token/api_key/access_key/private_key with a string literal of at least 8 characters. Documentation placeholders (e.g. containing `example`, `placeholder`, `changeme`, `your_`) are skipped. The literal is replaced with `"***"` in reports.
**Fix**
```python
import os

DB_PASSWORD = os.environ["DB_PASSWORD"]
```

### SL-PY-007 — TLS certificate verification disabled

**Vulnerable (PoC)**
```python
import requests, ssl

requests.get("https://internal.example", verify=False)
ctx = ssl._create_unverified_context()
```
**Detection:** keyword `verify=False` on any call, `ssl._create_unverified_context()`, or `ssl.CERT_NONE`.
**Fix**
```python
import requests

requests.get("https://internal.example", timeout=5)  # verification stays on
```

### SL-PY-008 — Debug mode enabled

**Vulnerable (PoC)**
```python
from flask import Flask

app = Flask(__name__)
app.run(debug=True)
```
**Detection:** `run(..., debug=True)` or assignment `*.debug = True`.
**Fix**
```python
import os
from flask import Flask

app = Flask(__name__)
app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
```

### SL-PY-009 — Weak hash algorithm (MD5/SHA-1)

**Vulnerable (PoC)**
```python
import hashlib

digest = hashlib.md5(password.encode()).hexdigest()
```
**Detection:** calls to `hashlib.md5` and `hashlib.sha1`.
**Fix**
```python
import hashlib

digest = hashlib.sha256(data).hexdigest()  # for integrity; use Argon2id/bcrypt for passwords
```

### SL-PY-010 — World-writable file permissions

**Vulnerable (PoC)**
```python
import os

os.chmod("/srv/app/secret.txt", 0o777)
```
**Detection:** `os.chmod` second positional argument is an integer constant with the world-writable bit (`0o002`) set.
**Fix**
```python
import os

os.chmod("/srv/app/secret.txt", 0o600)
```

---

## Secret rules (all text files)

These rules run on every non-binary text file and skip lines starting with `#`, `//`, `/*` or `*`. Matched credential text is replaced with `***` in snippets before it reaches any report. Common placeholder values (`example`, `placeholder`, `your_`, `changeme`, ...) are ignored.

### SL-SEC-001 — Hardcoded private key

**Vulnerable (PoC):** a PEM block starting with `-----BEGIN <type> PRIVATE KEY-----` committed to the repository.
**Fix:** delete the key from history, rotate it, and load it from a secret manager or a mounted file outside version control.

### SL-SEC-002 — Hardcoded AWS access key ID

**Vulnerable (PoC):** an `AKIA` + 16 uppercase alphanumeric characters literal in config or source.
**Fix:** revoke the key in IAM and use IAM roles / environment-injected credentials.

### SL-SEC-003 — Hardcoded GitHub token

**Vulnerable (PoC):** a `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` token literal.
**Fix:** revoke the token and store it as a GitHub Actions secret or use a short-lived installation token.

### SL-SEC-004 — Hardcoded Slack token

**Vulnerable (PoC):** a `xoxb-` / `xoxp-` / `xoxa-` / `xoxr-` / `xoxs-` token literal.
**Fix:** revoke in Slack and inject from a secret manager at runtime.

### SL-SEC-005 — Generic hardcoded credential assignment

**Vulnerable (PoC):** `api_key = "<a 20+ character quoted literal>"`.
**Fix:** move the value to an environment variable or secret manager and rotate it.

---

## JavaScript / TypeScript rules

### SL-JS-001 — DOM XSS sink

**Vulnerable (PoC)**
```javascript
function render(userHtml) {
  document.getElementById('app').innerHTML = userHtml;
}
```
**Detection:** assignment to `.innerHTML`/`.outerHTML`, `document.write()`/`writeln()`, `dangerouslySetInnerHTML`, `insertAdjacentHTML()`.
**Fix**
```javascript
function render(element, text) {
  element.textContent = text;  // or sanitize with DOMPurify before HTML insertion
}
```

### SL-JS-002 — Dynamic code execution (eval/new Function)

**Vulnerable (PoC)**
```javascript
return eval(expr);
```
**Detection:** `eval(` or `new Function(`.
**Fix:** use `JSON.parse` for data and an explicit dispatch object for behaviour.

### SL-JS-003 — child_process exec/execSync call

**Vulnerable (PoC)**
```javascript
const { exec } = require('child_process');
exec(`ls ${userDir}`, (err, out) => console.log(out));
```
**Detection:** `exec(`/`execSync(` in a file that imports `child_process` or `node:child_process`.
**Fix**
```javascript
const { execFile } = require('child_process');
execFile('ls', [userDir], { shell: false }, () => {});
```

---

## Go rules

### SL-GO-001 — Shell command execution via exec.Command

**Vulnerable (PoC)**
```go
exec.Command("sh", "-c", "echo "+input)
```
**Detection:** `exec.Command` whose first argument is a shell binary (`sh`, `bash`, `zsh`, `cmd`, `powershell`, optionally with `/bin/` or `/usr/bin/`).
**Fix**
```go
exec.CommandContext(ctx, "echo", input)  // direct binary, separate args
```

### SL-GO-002 — SQL injection (formatted query string)

**Vulnerable (PoC)**
```go
db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
```
**Detection:** `Query`, `QueryRow` or `Exec` (and `*Context` variants) whose first argument starts with `fmt.Sprintf(` or a string concatenation.
**Fix**
```go
db.QueryContext(ctx, "SELECT * FROM users WHERE name = $1", name)
```

### SL-GO-003 — TLS certificate verification disabled

**Vulnerable (PoC)**
```go
&tls.Config{InsecureSkipVerify: true}
```
**Detection:** `InsecureSkipVerify: true`.
**Fix:** remove the field and configure `RootCAs`/`ServerName` for private PKI.

---

## PHP rules

### SL-PHP-001 — PHP code/command execution with dynamic input

**Vulnerable (PoC)**
```php
system("ping -c 1 " . $input);
```
**Detection:** `eval`, `system`, `shell_exec`, `passthru`, `exec` or `popen` called with a variable, a concatenated string/variable, or a superglobal.
**Fix:** avoid shells; if unavoidable, call a fixed binary with `escapeshellarg()` on every argument and allowlist inputs.

### SL-PHP-002 — Unsafe PHP deserialization

**Vulnerable (PoC)**
```php
unserialize($payload);
```
**Detection:** `unserialize(` followed by a variable.
**Fix:** use `json_decode()`; sign serialized payloads if PHP serialization is unavoidable.

### SL-PHP-003 — SQL injection via superglobal input

**Vulnerable (PoC)**
```php
mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);
```
**Detection:** `mysqli_query`/`mysql_query`/`->query`/`->exec` call containing `$_GET`, `$_POST`, `$_REQUEST` or `$_COOKIE`.
**Fix:** use a PDO/mysqli prepared statement with bound parameters.

### SL-PHP-004 — Reflected XSS via superglobal output

**Vulnerable (PoC)**
```php
echo $_GET['name'];
```
**Detection:** `echo`/`print`/`printf` of a superglobal on the same line.
**Fix**
```php
echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
```

### SL-PHP-005 — Local/remote file inclusion via superglobal

**Vulnerable (PoC)**
```php
include $_GET['page'];
```
**Detection:** `include`/`include_once`/`require`/`require_once` containing a superglobal on the same line.
**Fix:** map request input to a fixed allowlist:
```php
$allowed = ['home' => __DIR__ . '/home.php'];
if (isset($allowed[$name])) {
    include $allowed[$name];
}
```

---

## Suppression

Suppress a finding inline with `sast-lens: ignore` (all rules) or `sast-lens: ignore[RULE-ID,RULE-ID]`:

```python
eval(user_input)  # sast-lens: ignore[SL-PY-001]
```

- The directive applies to the same line.
- A directive on a standalone comment line also applies to the statement on the next line.
- Inline comments trailing code only affect their own line.

Use suppressions sparingly — they are visible in review and should include a reason in a nearby comment.
