#!/bin/bash
# rlhr grid runs, second attempt (user 2026-11-19). rlhr = RP -> /16 ->
# LeakyReLU(0.2) -> fc1 -> ReLU -> head (SLIPS 59bcdd470; 71a80d930 had the
# leaky after fc1, its 6 runs are superseded, see superseded/), lr 0.015
# (offline lr probes: experiments/rlhrprobe/replay/summary_lrprobe.md).
# Grid settings as full_chain2.sh / followups.sh, gt_baseline on. Only the
# activation and the learning rate differ from the RLH runs (+ the gt side
# model). 48 runs, small first:
#   R0  small prox us on r1 + the R0 gate (r0gate/rlhr_R0_criteria.md,
#       fixed before R0 ran); any failure stops the chain             1
#   R1  small avg/prox x us/nb x on/off r1 (dist skipped; trust       +7
#       skipped 2026-11-24: excluded from the stats anyway)
#   R2  small prox us x on/off r2-r3 (variance anchor, as RLH/LLH)       4
#   R3  medium, all 16 cells r1                                         16
#   R4  large, all 16 cells r1                                          16
# Small trust is not run for rlhr (user 2026-11-24; excluded from the stats,
# STATS_EXCLUDE, like RLH/LLH small trust).
cd "$(dirname "$0")/../.." || exit 1          # thesis_experiments/
L=experiments/grid/sweep.log
WANT=59bcdd470ecec3f8fc9b8b5b043a5125af3f7845
COMMON=(SWEEP_PREFIX=grid ATTACK_MIN=90 SWEEP_MERGE_HEAD=1
        SWEEP_FINETUNE_FC=1 SWEEP_FINETUNE_ADAM=copy SWEEP_GT_BASELINE=1
        SWEEP_MODELS=rlhr SWEEP_LRS=0.015 "SWEEP_SKIP=*-small-*-dist-*")
NOTE="rlhr (2026-11-19): RLH with LeakyReLU(0.2) on the projection (fc1 keeps its ReLU), lr 0.015, gt_baseline on, dead_units.jsonl; SLIPS image ${WANT:0:9}. Otherwise the grid's settings."

guard() {
    local label
    label=$(docker image inspect federation_network-slips:latest \
            --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}')
    if [ "$label" != "$WANT" ]; then
        echo "=== $(date '+%F %T') STOP: image $label, want $WANT; block $1 not started" >> "$L"
        exit 1
    fi
}

block() {   # block NAME ENV...
    local name=$1; shift
    guard "$name"
    echo "=== $(date '+%F %T') block $name: $*" >> "$L"
    env "${COMMON[@]}" SWEEP_NOTE="$NOTE" "$@" python3 -u sweep_core.py >> "$L" 2>&1
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo "=== $(date '+%F %T') STOP: block $name exited $rc" >> "$L"
        exit $rc
    fi
}

echo "=== $(date '+%F %T') rlhr grid runs (leaky on the projection, lr 0.015) on image ${WANT:0:9}, blocks: ${BLOCKS:-R0 R1 R2 R3 R4}" >> "$L"

# R0's gate (2026-11-19 15:49): failed only c-conn (copy share 0.291 > RLH
# bound 0.184; all flows 0.101 <= 0.107; dead units and single-class windows
# pass; local -> merged MCC changes inside RLH r1-r5's ranges; details
# r0gate/out_detail/). The user accepted R0 and continued (2026-11-19 23:15,
# "if its approximately similar, we can just continue" + "cont"), so a relaunch
# records that instead of re-running the gate.
R0=grid-small-rlhr-prox-us-lr0p015-hd-gd-fc-ac-r1
R0_ACCEPTED="user accepted R0 2026-11-19 23:15 despite gate c-conn 0.291 > 0.184"

# BLOCKS (env): which blocks run, in this order (default: all, small first).
# 2026-11-19: R4 (large) alone first, so rlhr's large cells are ready for the
# blocking experiment; R1-R3 later.
BLOCKS=${BLOCKS:-"R0 R1 R2 R3 R4"}
for b in $BLOCKS; do
    case $b in
    R0) block R0-small-rlhr SWEEP_TOPOLOGIES=small SWEEP_MERGES=prox \
              SWEEP_BALANCING=us SWEEP_FINETUNE=on SWEEP_REPEATS=1
        echo "=== $(date '+%F %T') R0 gate not re-run: $R0_ACCEPTED (see r0gate/)" >> "$L" ;;
    R1) block R1-small-rlhr SWEEP_TOPOLOGIES=small SWEEP_MERGES=avg,prox \
              SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off SWEEP_REPEATS=1 ;;
    R2) block R2-small-rlhr-prox-r2r3 SWEEP_TOPOLOGIES=small SWEEP_MERGES=prox \
              SWEEP_BALANCING=us SWEEP_FINETUNE=on,off SWEEP_REPEATS=2,3 ;;
    R3) block R3-medium-rlhr SWEEP_TOPOLOGIES=medium SWEEP_MERGES=avg,prox,trust,dist \
              SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off SWEEP_REPEATS=1 ;;
    R4) block R4-large-rlhr SWEEP_TOPOLOGIES=large SWEEP_MERGES=avg,prox,trust,dist \
              SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off SWEEP_REPEATS=1 ;;
    *) echo "=== $(date '+%F %T') STOP: unknown block $b" >> "$L"; exit 1 ;;
    esac
done

echo "=== $(date '+%F %T') rlhr grid blocks done: $BLOCKS" >> "$L"
