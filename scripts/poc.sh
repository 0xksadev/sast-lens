#!/usr/bin/env bash
# End-to-end sast-lens demonstration against bundled fixtures.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT="${OUT_DIR:-reports}"
mkdir -p "$OUT"

echo "== 1. scan vulnerable fixtures (text, threshold high) =="
set +e
python3 -m sast_lens scan tests/fixtures/vulnerable --fail-on high --no-color > "$OUT/vulnerable.txt"
CODE=$?
set -e
echo "exit code: $CODE (expected 1)"
grep -E "^[A-Za-z0-9_./-]+:[0-9]+:[0-9]+ \[|finding\(s\)" "$OUT/vulnerable.txt" | head -n 12
if [ "$CODE" -ne 1 ]; then
  echo "expected exit code 1 from vulnerable fixtures" >&2
  exit 1
fi

echo
echo "== 2. export JSON, SARIF and Markdown reports =="
python3 -m sast_lens scan tests/fixtures/vulnerable --format json --fail-on none -o "$OUT/vulnerable.json"
python3 -m sast_lens scan tests/fixtures/vulnerable --format sarif --fail-on none -o "$OUT/vulnerable.sarif"
python3 -m sast_lens scan tests/fixtures/vulnerable --format markdown --fail-on none -o "$OUT/vulnerable.md"

echo
echo "== 3. scan clean fixtures (must exit 0) =="
python3 -m sast_lens scan tests/fixtures/clean --fail-on high --no-color

echo
echo "== 4. verify secret redaction =="
python3 - "$OUT/vulnerable.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
raw_values = [
    "AKIA" + "7Q2X9LM4R8TZ3W5V",
    "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "xoxb-" + "123456789012-abcdefghijkl",
    "a8f5f167" + "f44f4964e6c998dee827110c",
]
blob = json.dumps(data)
for value in raw_values:
    assert value not in blob, "raw secret leaked into report"
secret_findings = [f for f in data["findings"] if f["rule_id"].startswith("SL-SEC-")]
assert secret_findings, "expected secret findings"
assert all("***" in f["snippet"] for f in secret_findings)
print("redaction OK:", len(secret_findings), "secret findings contain only ***")
PY

echo
echo "== 5. baseline round-trip =="
python3 -m sast_lens scan tests/fixtures/vulnerable --format json --fail-on none -o "$OUT/baseline.json"
python3 -m sast_lens scan tests/fixtures/vulnerable --format json --fail-on high --baseline "$OUT/baseline.json" -o "$OUT/after-baseline.json"
python3 - "$OUT/after-baseline.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data["findings"] == [], data["findings"]
assert data["summary"]["baseline_suppressed"] == 27, data["summary"]
print("baseline suppressed:", data["summary"]["baseline_suppressed"], "| remaining findings: 0")
PY

echo
echo "== 6. self-scan repository (must exit 0) =="
python3 -m sast_lens scan . --config examples/sast-lens.toml --fail-on high --no-color

echo
echo "PoC completed successfully. Reports written to $OUT/"
