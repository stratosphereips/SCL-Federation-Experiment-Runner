#!/bin/bash
# The full grid, launched 2026-11-06 on the overnight image (no rebuild: every
# grid run uses the same SLIPS code, 9a478c17e). Blocks, all prefix `grid`:
#   early  2 real grid cells first, on paths no lab run has used yet
#          (llh with head sharing + fc fine-tune + datasets scaler, dist,
#          balancing none, medium + large with head sharing) -> problems
#          show within the first hours, not days in
#   A      small rlh prox us, fine-tune on/off, r4-r5 (with r1-r3 from the
#          overnight runs = 5 repeats each)
#   B      small rlh avg us fine-tune on, r1-r5 (the 1:1 weight noise set;
#          r1 is also its grid cell)
#   C      the grid: 3 topologies x rlh/llh x avg/prox/trust/dist x us/nb x
#          fine-tune on/off, r1 (run_seed 1); small trust/dist skipped (= avg
#          with one peer); cells already finished above are skipped by name
# A block that exits non-zero, or a changed image, stops the chain.
cd "$(dirname "$0")/../.." || exit 1          # thesis_experiments/
L=experiments/grid/sweep.log
WANT=9a478c17e9fcb4cda5a9753ea5b5d1def4c948ad
COMMON=(SWEEP_PREFIX=grid ATTACK_MIN=90 SWEEP_LRS=0.05 SWEEP_MERGE_HEAD=1
        SWEEP_FINETUNE_FC=1 SWEEP_FINETUNE_ADAM=copy)

guard() {
    local label
    label=$(docker image inspect federation_network-slips:latest \
            --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}')
    if [ "$label" != "$WANT" ]; then
        echo "=== $(date '+%F %T') STOP: image $label, want $WANT (the overnight image); block $1 not started" >> "$L"
        exit 1
    fi
}

block() {   # block NAME NOTE ENV...
    local name=$1 note=$2; shift 2
    guard "$name"
    echo "=== $(date '+%F %T') block $name" >> "$L"
    env "${COMMON[@]}" SWEEP_NOTE="$note" "$@" python3 -u sweep_core.py >> "$L" 2>&1
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo "=== $(date '+%F %T') STOP: block $name exited $rc" >> "$L"
        exit $rc
    fi
}

echo "=== $(date '+%F %T') full grid chain on image ${WANT:0:9} (no rebuild)" >> "$L"

block early1 "Full grid, block early (2026-11-06): first grid cell on new paths - llh with head sharing + fc1/fc2 + head fine-tune + datasets scaler, dist, balancing none, medium." \
    SWEEP_TOPOLOGIES=medium SWEEP_MODELS=llh SWEEP_MERGES=dist SWEEP_BALANCING=nb \
    SWEEP_FINETUNE=on SWEEP_REPEATS=1
block early2 "Full grid, block early: second new-path cell - large (7 peers) with head sharing, llh, trust, fine-tune off." \
    SWEEP_TOPOLOGIES=large SWEEP_MODELS=llh SWEEP_MERGES=trust SWEEP_BALANCING=us \
    SWEEP_FINETUNE=off SWEEP_REPEATS=1
block A "Full grid, block A: small rlh prox us fine-tune on/off r4-r5 -> 5 repeats each with the overnight r1-r3." \
    SWEEP_TOPOLOGIES=small SWEEP_MODELS=rlh SWEEP_MERGES=prox SWEEP_BALANCING=us \
    SWEEP_FINETUNE=on,off SWEEP_REPEATS=4-5
block B "Full grid, block B: small rlh avg us fine-tune on r1-r5 - the 1:1 weight noise set (r1 is also its grid cell)." \
    SWEEP_TOPOLOGIES=small SWEEP_MODELS=rlh SWEEP_MERGES=avg SWEEP_BALANCING=us \
    SWEEP_FINETUNE=on SWEEP_REPEATS=1-5
block C "Full grid, block C: 3 topologies x rlh/llh x avg/prox/trust/dist x us/nb x fine-tune on/off, r1; small trust/dist skipped (= avg with one peer); 80 cells, the ones finished above skip by name." \
    SWEEP_MERGES=avg,prox,trust,dist SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off \
    SWEEP_REPEATS=1 "SWEEP_SKIP=*-small-*-trust-*,*-small-*-dist-*"

echo "=== $(date '+%F %T') full grid chain done" >> "$L"
