# Experiment Runner — Testing

How to test the plugin (its own code + the dockers it bakes) without modifying
SCL itself. Run these from either plugin repo.

## 0. Quick plugin test suites (no Docker, hermetic)

```bash
# Runner: in-process HTTP server vs throwaway dir, docker/topology mocked,
# plus the visualizer parser + chart smoke suite
cd SCL-Federation-Experiment-Runner
python3 -m pytest tests/ -q

# Topology: backend/server/UI unit tests, docker mocked
cd scl-network-topology-plugin
python3 -m pytest tests/test_backend.py tests/test_server.py tests/test_ui.py -q   # 43 tests
```

These never touch real Docker, `/app/data`, or the live topology API.

## 1. Validate all baked dockers are valid

The topology plugin bakes three images. Build (or rebuild) each to prove the
Dockerfiles parse and produce a working runtime.

```bash
# Static attacker (defined IN the topology repo — the new option)
cd scl-network-topology-plugin
docker build -f attacker/Dockerfile -t federation_network-attacker:latest attacker/

# Service + SLIPS: the topology plugin builds them from its own federation/
# sources; SLIPS from the head of its SLIPS_BRANCH (or a given sha)
./build-images.sh            # or: curl -X POST http://127.0.0.1:9002/api/images/build
docker images | grep federation_network-   # all three present
```

Smoke-test the static attacker image:

```bash
docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN \
  -e TARGET_SUBNET=10.77.1.0/24 federation_network-attacker:latest \
  sh -c 'sleep 2; head -3 /var/log/static_attacker/nmap_*.log'
# expect the "[static-attacker] ... scanning ..." header, then nmap output
```

## 2. Manual full experiment (with SCL, plugin-side)

1. Start SCL + both plugins (see READMEs). Build the images (`#1` above).
2. **Topology plugin** UI: author a topology with ≥1 SLIPS peer, the Aracne
   pivot (`attacker_pivot`), and one **Static attacker** node on a network. Save.
3. **Runner plugin** UI:
   - fields: name, baseline/attack/monitor minutes, `aracne` on, `action_limit`
   - **Create + start**.
4. Watch in real time:
   - **Metrics** table (CPU/mem per container) and **Status** badge/phases.
   - **Visuals** panel: 8 charts refresh every ~3 s; the timeline shows
     lifecycle events (device started, phase, Aracne start/restart).
   - **Lifecycle events** log.
   - **Logs** (Aracne) tail.
5. On the host, logs are being written live:
   `ls -l /var/lib/scl-experiments/<experiment>/<peer>/slips /var/lib/scl-experiments/<experiment>/<peer>/slips_output`
6. Finish: **Collect** writes the result dir; **Stop** aborts the run.

Expected: device states flip `deploying → running(baseline→attack→monitor) →
finished`; visuals populate as windows/merges appear; Aracne restarts (if they
happen) appear in the lifecycle log + timeline; the mounted host dirs fill in
real time.

## Real end-to-end run (Aug 2026) — what was verified & one blocker

Ran on the dev server with both plugins rebuilt from current code (topology
incl. `static-attacker` + `EXPERIMENTS_ROOT`; runner incl. 8-chart Visualizer):

- **Topology**: a `static-attacker` node normalized to `role=attacker` and
  deployed; its container scanned its subnet (`nmap -sS -A`, 5-min loop).
- **Log mounting**: the host dirs
  `/var/lib/scl-experiments/<experiment>/<peer>/{slips,slips_output}` were
  created by the topology deploy (bind-mounts work).
- **Orchestration**: create → start → `deploying → running(baseline/attack) →
  monitor → finished` ran end-to-end via the APIs.

**Blocker (why visuals/log were empty):** the SLIPS peer container crashed at
boot — its `go build p2p4slips` step needs the internet to fetch Go modules and
the container's DNS failed (`proxy.golang.org: Temporary failure in name
resolution`). Because SLIPS never booted, `slips_output/` stayed empty and the
Visualizer had no logs. Fix direction: bake the `p2p4slips` binary (and vendor
Go modules) into the slips image at build time instead of building on boot, or
give the slips containers working outbound DNS/NAT.
