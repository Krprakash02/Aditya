#!/usr/bin/env bash
# Prepare an offline installation bundle on a connected staging machine, then
# carry it across the air gap (e.g. on write-once media) and install with:
#
#   pip install --no-index --find-links wheelhouse/ pqtrace[office]
#
# Nothing at runtime contacts any external service: PQC runs in the OpenSSL
# library bundled inside the `cryptography` wheel.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf wheelhouse && mkdir wheelhouse
python3 -m pip download --dest wheelhouse "cryptography>=46" "numpy>=1.26" "Pillow>=10" "python-docx>=1.1" "pypdf>=4"
python3 -m pip wheel --no-deps --wheel-dir wheelhouse .
( cd wheelhouse && sha3sum -a 256 * > SHA3SUMS 2>/dev/null || python3 - <<'EOF'
import hashlib, pathlib
lines = [f"{hashlib.sha3_256(p.read_bytes()).hexdigest()}  {p.name}" for p in sorted(pathlib.Path('.').iterdir()) if p.is_file()]
pathlib.Path('SHA3SUMS').write_text("\n".join(lines) + "\n")
EOF
)
echo "wheelhouse/ ready ($(ls wheelhouse | wc -l) files, SHA3-256 manifest in wheelhouse/SHA3SUMS)"
