#!/bin/bash
# Blocking experiment (user 2026-11-22: "run the best models ... one with model
# and the same setting without. 3 reruns"). Large topology, SLIPS blocking on
# (slips.py -p), each peer whitelists only its own IP (user 2026-11-22, after
# the smoke run: with no whitelist each peer alerted on its own p2p traffic and
# those flows became FL labels; own IPs are never blocked anyway, other peers
# stay blockable), each grid cell run twice
# per repeat, back to back: FL module evidence on (-ev) and off (-noev).
# Everything else is the grid cell's setting (full_chain2.sh / rlhr.sh), incl.
# the SLIPS whitelist proto bug (not fixed, user 2026-11-22: same comparison).
# Repeats outermost (r1 of every cell first); the arm order alternates per
# repeat (odd: on,off; even: off,on).
#
#   CELLS (env): "model merge balancing lr gt_baseline" per line
#   SCOPE (env): emit_evidence_scope, all (default) or conn
#   REPS  (env): default "1 2 3"
cd "$(dirname "$0")/../.." || exit 1          # thesis_experiments/
L=experiments/blocking/blocking.log
WANT=bcb63ba430fdc6704c41c8c5545b10dae8e2a357
IMG=federation_network-slips:latest
SCOPE=${SCOPE:-all}
REPS=${REPS:-"1 2 3"}
CELLS=${CELLS:-"rlh trust nb 0.05 0
llh dist us 0.01 0
rlhr trust nb 0.015 1"}
COMMON=(SWEEP_PREFIX=blocking ATTACK_MIN=90 SWEEP_MERGE_HEAD=1
        SWEEP_FINETUNE_FC=1 SWEEP_FINETUNE_ADAM=copy SWEEP_TOPOLOGIES=large
        SWEEP_FINETUNE=on SWEEP_BLOCKING=1 SWEEP_PEER_WHITELIST=self
        SWEEP_EMIT_SCOPE=$SCOPE)

guard() {   # image = the pushed SLIPS commit + the plugin's blocking switch
    local label
    label=$(docker image inspect $IMG --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}')
    if [ "$label" != "$WANT" ]; then
        echo "=== $(date '+%F %T') STOP: image $label, want $WANT; $1 not started" >> "$L"; exit 1
    fi
    if ! docker run --rm --network none --entrypoint sh $IMG < /dev/null -c '
        grep -q "SLIPS_BLOCKING:-0" /usr/local/bin/slips-entrypoint.sh && grep -q "\. /opt/network-setup/run.conf" /usr/local/bin/slips-entrypoint.sh &&
        for v in strong middle weak; do
          python3 -c "import yaml,sys; d=yaml.safe_load(open(sys.argv[1]))[\"modules\"][\"disable\"]; sys.exit(0 if \"arp_poisoner\" in d and \"blocking\" not in d else 1)" \
            /opt/StratosphereLinuxIPS/config/slips_p2p_$v.yaml || exit 1
        done'; then
        echo "=== $(date '+%F %T') STOP: image lacks the blocking switch / variant lists; $1 not started" >> "$L"; exit 1
    fi
}

echo "=== $(date '+%F %T') blocking runs on image ${WANT:0:9}, scope $SCOPE, reps $REPS, cells: $(echo "$CELLS" | tr '\n' ';')" >> "$L"
for r in $REPS; do
    if [ $((r % 2)) -eq 1 ]; then EMIT=on,off; else EMIT=off,on; fi
    while read -r model merge bal lr gt; do
        [ -z "$model" ] && continue
        tag="r$r $model-$merge-$bal-lr$lr"
        guard "$tag"
        echo "=== $(date '+%F %T') $tag (emit $EMIT)" >> "$L"
        env "${COMMON[@]}" SWEEP_MODELS="$model" SWEEP_MERGES="$merge" SWEEP_BALANCING="$bal" \
            SWEEP_LRS="$lr" SWEEP_GT_BASELINE="$gt" SWEEP_REPEATS="$r" SWEEP_EMIT="$EMIT" \
            SWEEP_NOTE="blocking (2026-11-22): -p, own-IP-only peer whitelist, module evidence on/off ($SCOPE); grid cell settings; SLIPS ${WANT:0:9}" \
            python3 -u sweep_core.py >> "$L" 2>&1 < /dev/null
        rc=$?
        if [ $rc -ne 0 ]; then
            echo "=== $(date '+%F %T') STOP: $tag exited $rc" >> "$L"; exit $rc
        fi
    done <<< "$CELLS"
done
echo "=== $(date '+%F %T') blocking runs done" >> "$L"
