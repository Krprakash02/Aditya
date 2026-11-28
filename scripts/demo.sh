#!/usr/bin/env bash
# End-to-end demonstration on a single air-gapped machine: 4 validator
# processes on localhost, one sender, five recipients, four leaks, two rogue
# administrators. No network access beyond 127.0.0.1 is used.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
RUN=${1:-demo-run}
rm -rf "$RUN"; mkdir -p "$RUN"/{dist,leaks,evidence}
export PQTRACE_PASSPHRASE=${PQTRACE_PASSPHRASE:-correct-horse-battery-staple}
export PQTRACE_FAST_KDF=${PQTRACE_FAST_KDF:-1}   # demo speed-up for keystore KDF; unset for production cost
PQ="python3 -m pqtrace"
ORG="$RUN/org"
step() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }

step "0. Post-quantum power-on self-test (ML-KEM / ML-DSA via local OpenSSL)"
$PQ selftest

step "1. Provision the organisation offline: root CA (ML-DSA-87), 4 validators, sender, 5 recipients, investigator"
$PQ init --dir "$ORG" --base-port "${BASE_PORT:-7101}"
ROOT_FP=$(python3 -c "import json;print(json.load(open('$ORG/org.json'))['root_fp'])")

step "2. Start the permissioned PQ-BFT ledger (4 independent validator processes, f=1)"
$PQ up --dir "$ORG"
trap '$PQ down --dir "$ORG" >/dev/null 2>&1 || true' EXIT

python3 scripts/make_samples.py "$RUN/samples" >/dev/null
DOCS="kestrel-memo.txt kestrel-briefing.docx kestrel-survey.png kestrel-annex.pdf"

step "3. Sender encrypts each document ONCE for all five recipients (ML-KEM-1024 + AES-256-GCM, escrow split 3-of-4)"
for f in $DOCS; do
  $PQ encrypt --dir "$ORG" --as hq-sender --to alice,bob,carol,dave,erin \
      --in "$RUN/samples/$f" --out "$RUN/dist/$f.pqt" --label "Kestrel ${f%%.*}"
done

step "4. Recipients decrypt: signed ML-DSA record committed BEFORE keys are released, then a unique watermark"
for who in alice bob carol erin; do
  mkdir -p "$RUN/copies/$who"
  for f in $DOCS; do
    $PQ decrypt --dir "$ORG" --as "$who" --in "$RUN/dist/$f.pqt" --out "$RUN/copies/$who/$f"
  done
done

step "4b. A non-recipient cannot decrypt (and nothing is released)"
$PQ decrypt --dir "$ORG" --as investigator --in "$RUN/dist/kestrel-memo.txt.pqt" --out /dev/null || true

step "5. Every copy is visually identical yet forensically distinct"
for f in $DOCS; do
  python3 scripts/compare_copies.py "$RUN/samples/$f" "$RUN/copies/alice/$f" "$RUN/copies/bob/$f" "$RUN/copies/carol/$f"
done

step "6. Leaks: each insider launders their copy differently"
python3 scripts/leak.py text-excerpt "$RUN/copies/bob/kestrel-memo.txt"       "$RUN/leaks/pastebin-excerpt.txt"
python3 scripts/leak.py docx-to-text "$RUN/copies/alice/kestrel-briefing.docx" "$RUN/leaks/briefing-pasted.txt"
python3 scripts/leak.py screenshot   "$RUN/copies/carol/kestrel-survey.png"    "$RUN/leaks/survey-screenshot.jpg"
python3 scripts/leak.py pdf-page     "$RUN/copies/erin/kestrel-annex.pdf"      "$RUN/leaks/annex-page1.pdf"

step "7. Forensic trace: extract watermark -> match signed ledger record -> signed evidence bundle"
for l in pastebin-excerpt.txt briefing-pasted.txt survey-screenshot.jpg annex-page1.pdf; do
  echo "--- leaked file: $l"
  $PQ trace --dir "$ORG" --as investigator --leaked "$RUN/leaks/$l" --out "$RUN/evidence/$l.json"
done

step "8. Independent offline verification (needs only the pinned root-CA fingerprint)"
$PQ verify --evidence "$RUN/evidence/pastebin-excerpt.txt.json" --root-fp "$ROOT_FP" \
    --leaked "$RUN/leaks/pastebin-excerpt.txt" --watermark-key "$ORG/secrets/watermark.key"

step "9. Rogue administrator of validator-2 rewrites history to frame carol instead of bob"
python3 scripts/rogue_admin.py "$ORG" validator-2 reassign bob carol
$PQ audit --dir "$ORG" || echo "(audit flagged the tampered validator, as expected)"

step "10. Attribution is unaffected: the investigator re-verifies the chain and needs only a quorum"
$PQ trace --dir "$ORG" --leaked "$RUN/leaks/pastebin-excerpt.txt"

step "11. Rogue administrator of validator-3 erases the newest blocks"
python3 scripts/rogue_admin.py "$ORG" validator-3 erase
$PQ audit --dir "$ORG" || echo "(audit flagged the erased validator, as expected)"

step "12. Tampered validators quarantine their bad data and heal from the quorum"
$PQ repair --dir "$ORG" --id validator-2 | python3 -c "import json,sys;d=json.load(sys.stdin);print('validator-2 healed: height',d['height'],'resynced',d['resynced_blocks'])"
$PQ repair --dir "$ORG" --id validator-3 | python3 -c "import json,sys;d=json.load(sys.stdin);print('validator-3 healed: height',d['height'],'resynced',d['resynced_blocks'])"
$PQ audit --dir "$ORG"

step "13. Forged evidence is rejected (attribution edited from bob to carol)"
python3 - "$RUN/evidence/pastebin-excerpt.txt.json" "$RUN/evidence/forged.json" <<'EOF'
import json, sys
e = json.load(open(sys.argv[1]))
e["ledger"]["decryption_record"]["tx"]["signer"] = "carol"
e["attribution"]["recipient"] = "carol"
json.dump(e, open(sys.argv[2], "w"))
EOF
$PQ verify --evidence "$RUN/evidence/forged.json" --root-fp "$ROOT_FP" || echo "(forgery rejected, as expected)"

step "14. The immutable ledger (re-verified locally)"
$PQ ledger --dir "$ORG" | head -40
printf '\nDemo complete. Artefacts in %s/\n' "$RUN"
