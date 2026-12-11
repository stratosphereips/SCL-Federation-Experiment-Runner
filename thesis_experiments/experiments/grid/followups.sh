#!/bin/bash
# Grid follow-ups (user's go 2026-11-16, launched by hand after the grid ended
# 2026-11-14 06:47). Same image (9a478c17e, no rebuild) and settings as
# full_chain2.sh; 13 runs, ~28 h, small first, then the large rerun:
#   F1  small RLH (lr 0.05) trust x us/nb x fine-tune on/off, r1        4 runs
#   F2  small LLH (lr 0.01) trust x us/nb x fine-tune on/off, r1        4 runs
#   F3  small LLH (lr 0.01) prox us x fine-tune on/off, r2-r3           4 runs
#   F4  rerun grid-large-rlh-trust-us-lr0p05-hd-gd-fc-ac-r1 (same name)  1 run
# F4's old run was moved aside before launch (MANIFEST section 12): run folder
# and flip folder to experiments/grid/superseded/, the /opt/data2 copy likewise,
# its results.jsonl record set to superseded-deadpeer (backup
# results.jsonl.bak-2026-11-16).
cd "$(dirname "$0")/../.." || exit 1          # thesis_experiments/
L=experiments/grid/sweep.log
WANT=9a478c17e9fcb4cda5a9753ea5b5d1def4c948ad
COMMON=(SWEEP_PREFIX=grid ATTACK_MIN=90 SWEEP_MERGE_HEAD=1
        SWEEP_FINETUNE_FC=1 SWEEP_FINETUNE_ADAM=copy
        "SWEEP_SKIP=*-small-*-dist-*")

guard() {
    local label
    label=$(docker image inspect federation_network-slips:latest \
            --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}')
    if [ "$label" != "$WANT" ]; then
        echo "=== $(date '+%F %T') STOP: image $label, want $WANT; block $1 not started" >> "$L"
        exit 1
    fi
}

block() {   # block NAME NOTE ENV...
    local name=$1 note=$2; shift 2
    guard "$name"
    echo "=== $(date '+%F %T') block $name: $*" >> "$L"
    env "${COMMON[@]}" SWEEP_NOTE="$note" "$@" python3 -u sweep_core.py >> "$L" 2>&1
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo "=== $(date '+%F %T') STOP: block $name exited $rc" >> "$L"
        exit $rc
    fi
}

echo "=== $(date '+%F %T') grid follow-ups on image 9a478c17e (no rebuild), 13 runs" >> "$L"

TRUST="Follow-up (2026-11-16): small trust cells, r1. With one peer trust_weighted is not the same merge as avg (own weight 1/(1+w), w = 1 - score*confidence was 0.2-0.98 in every grid trust run, never 1), so the grid's *-small-*-trust-* skip rested on a wrong premise. Same image and settings as the grid."
block F1-small-rlh-trust "$TRUST" SWEEP_TOPOLOGIES=small SWEEP_MODELS=rlh SWEEP_LRS=0.05 \
      SWEEP_MERGES=trust SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off SWEEP_REPEATS=1
block F2-small-llh-trust "$TRUST" SWEEP_TOPOLOGIES=small SWEEP_MODELS=llh SWEEP_LRS=0.01 \
      SWEEP_MERGES=trust SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off SWEEP_REPEATS=1

block F3-small-llh-prox-r2r3 "Follow-up (2026-11-16): LLH variance anchor, small prox us x fine-tune on/off, r2-r3 (run_seed 2, 3), so every model has r1-r3 on these two cells. Same image and settings as the grid." \
      SWEEP_TOPOLOGIES=small SWEEP_MODELS=llh SWEEP_LRS=0.01 \
      SWEEP_MERGES=prox SWEEP_BALANCING=us SWEEP_FINETUNE=on,off SWEEP_REPEATS=2,3

N=grid-large-rlh-trust-us-lr0p05-hd-gd-fc-ac-r1
if grep -q "\"name\": \"$N\".*\"status\": \"finished\"" experiments/grid/results.jsonl \
   || [ -e "experiments/grid/runs/$N" ]; then
    echo "=== $(date '+%F %T') STOP: old $N not set aside (record still finished or folder in runs/); F4 not started" >> "$L"
    exit 1
fi
block F4-large-rerun "Follow-up (2026-11-16): rerun of $N under the same name; in the first run slips-strong-3 got no flows after window 1 (0 trains/merges). Old run in experiments/grid/superseded/, its results.jsonl record set to superseded-deadpeer. Same image and settings as the grid." \
      SWEEP_TOPOLOGIES=large SWEEP_MODELS=rlh SWEEP_LRS=0.05 \
      SWEEP_MERGES=trust SWEEP_BALANCING=us SWEEP_FINETUNE=on SWEEP_REPEATS=1

echo "=== $(date '+%F %T') grid follow-ups done" >> "$L"
