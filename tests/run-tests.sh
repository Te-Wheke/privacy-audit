#!/usr/bin/env bash
# Fixture tests: the scanner must flag dangerous model files WITHOUT
# executing them, and stay quiet on benign lookalikes.
# Fixtures are generated in a temp HOME at runtime, never committed.
set -u
SCRIPT="$(cd "$(dirname "$0")/.." && pwd)/privacy-audit.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HOME="$TMP/home"
mkdir -p "$HOME/models" "$HOME/.ollama/models/manifests/example"
fail=0
check() { # name, pattern, should_match(1/0)
  if grep -q "$2" "$TMP/report.txt"; then got=1; else got=0; fi
  if [ "$got" = "$3" ]; then echo "PASS: $1"; else echo "FAIL: $1"; fail=1; fi
}

python3 - "$HOME" <<'PYEOF'
import pickle, os, sys, struct, json
home = sys.argv[1]
# Dangerous pickle: references os.system. Written as raw opcodes via
# pickletools-compatible bytes; never loaded by the test or scanner.
payload = b"\x80\x04\x95\x15\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x94\x8c\x06system\x94\x93\x94."
open(os.path.join(home, "models", "evil.pkl"), "wb").write(payload)
# Mislabelled GGUF (actually text)
open(os.path.join(home, "models", "fake.gguf"), "wb").write(b"not a model at all")
# Benign GGUF header
open(os.path.join(home, "models", "ok.gguf"), "wb").write(b"GGUF" + b"\x00" * 64)
# Benign safetensors
header = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
open(os.path.join(home, "models", "ok.safetensors"), "wb").write(
    struct.pack("<Q", len(header)) + header + b"\x00" * 4)
# Benign lookalikes that must NOT warn: .pth path config, ollama manifest
open(os.path.join(home, "models", "distutils-precedence.pth"), "w").write("import _distutils_hack\n")
open(os.path.join(home, ".ollama/models/manifests/example/model.gguf"), "w").write('{"schemaVersion": 2}')
PYEOF

bash "$SCRIPT" > "$TMP/report.txt" 2>&1 || true
check "dangerous pickle flagged" "PICKLE MODEL WITH DANGEROUS IMPORTS.*evil.pkl" 1
check "mislabelled gguf flagged" "fake.gguf claims .gguf" 1
check "benign gguf ok" "GGUF (data-only format).*ok.gguf" 1
check "benign safetensors ok" "safetensors (data-only).*ok.safetensors" 1
check "pth config not flagged" "distutils-precedence" 0
check "ollama manifest not flagged" "manifests/example" 0
check "payload never executed" "PWNED" 0
exit $fail
