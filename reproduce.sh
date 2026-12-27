#!/bin/bash
# Regenerates every derived table of the paper from the delivered inputs and checks the result.
# Usage, from the root of the archive:   bash reproduce.sh            tables, registers, checks, unit tests (Python 3.9 or later, no package)
#                                        bash reproduce.sh figures    also the figures (needs matplotlib; PYTHON=<interpreter> selects one that has it)
#                                        bash reproduce.sh pdf        also the PDF of the paper, with the figures of the archive (needs latexmk and a TeX distribution)
#                                        bash reproduce.sh all        figures, then the PDF
# It needs no network and no container. It does not rerun the experiments on the port: their logs are inputs (see README.md, section 6).
cd "$(dirname "$0")" || exit 2
PY="${PYTHON:-python3}"; fail=0
run() { echo "== $*"; "$PY" -I "$@" > .last_output.txt 2>&1; rc=$?; tail -2 .last_output.txt | cut -c1-200; [ $rc -ne 0 ] && { echo "   FAILED (exit $rc)"; fail=1; }; }
# 1. labels: merge of the labelling outputs, then the canonical current labels
run scripts/merge_full.py
run scripts/current_labels.py
# 2. corpus filter and the 30 excluded candidates; the two samples, regenerated from the frozen list and compared with the delivered ones
run scripts/excluded_check.py
run scripts/excluded30.py
run scripts/pilot_sample.py
run scripts/presence.py
# 3. inspection of the 65, reconciliation of the 117, scenarios, tipping points, subsets, coverage, extended set, sensitivity
for s in build_inspection strict_count reconcile_117 scenarios tipping subsets coverage scenarios_254 readings_sensitivity; do run scripts/$s.py; done
# 4. experiments: registers and cost table from the logs
run scripts/cost_pairs.py
run scripts/tests_register.py
run scripts/traffic_register.py
# 5. numbers behind the figures
run draft/figures/src/make_data.py
# 6. audit material: blank sheets, key, packages; unit tests of the scoring on fictitious data
for s in make_audit_sheets audit_sample audit_key build_audit_packages test_score_audit; do run scripts/$s.py; done
# 7. every numeric cell of the tables of the paper against the regenerated data
run scripts/verify_tables.py
# 8. nothing that was delivered has changed
echo "== comparison with MANIFEST.sha256 (data, audit, figure data)"; "$PY" -I scripts/check_manifest.py data/ audit/ audit_packages/ draft/figures/src/data.json || fail=1
if [ "$1" = figures ] || [ "$1" = all ]; then echo "== figures"; "$PY" draft/figures/src/make_figures.py && ls -la draft/fig_*.pdf || fail=1; fi
if [ "$1" = pdf ] || [ "$1" = all ]; then echo "== paper"; ( cd draft && latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex > ../.latex_output.txt 2>&1; rc=$?; grep -a "Output written" main.log; exit $rc ) || fail=1; fi
rm -f .last_output.txt
[ $fail -eq 0 ] && echo "REPRODUCTION OK ($(cat VERSION.txt))" || echo "REPRODUCTION FAILED"
exit $fail
