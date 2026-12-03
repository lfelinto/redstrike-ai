#!/bin/sh
# Inspection / re-drive loop for the three engagements.
# Runs each run_*_bypass.sh, waits for it to exit, then reports coverage + report presence.
# Re-run this script (or the per-engagement launcher) until coverage has no 'pending'/'attempted'
# classes outstanding. Idempotent: redstrike resumes from its ledgers.
cd /home/intra.dataverso.net/lucas.felinto/code/pentest-arsenal/redstrike-ai || exit 1

status() {
  python3 - "$1" <<'PY'
import json,collections,sys,os
e=sys.argv[1]; p=f'engagements/{e}/coverage_ledger.json'
if not os.path.exists(p): print(e,'(sem ledger)'); sys.exit()
l=json.load(open(p)); cats=l['categories'] if isinstance(l,dict) and 'categories' in l else l
c=collections.Counter(x.get('status') for x in cats)
rep='report/report.md' if os.path.exists(f'engagements/{e}/report/report.md') else ('report/assessment_report.md' if os.path.exists(f'engagements/{e}/report/assessment_report.md') else 'SEM report')
print(f"{e}: {dict(c)}  report={rep}")
PY
}

for e in "$@"; do
  echo "=========== $e ==========="
  status "$e"
  echo ">>> rodando (bypass)..."
  sh "engagements/$e/run_${e%%-*}_bypass.sh" 2>/dev/null || true
done
echo "=========== ESTADO FINAL ==========="
for e in "$@"; do status "$e"; done
