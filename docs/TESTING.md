# Testing

## Test suites (no Docker)

```bash
pip install numpy matplotlib pytest

# runner: HTTP API, run lifecycle, scoring, FL presets, charts
python3 -m pytest tests -q

# thesis analysis code, on synthetic data; checks on the grid database are
# skipped when it is missing
python3 -m pytest thesis_experiments/tests -q
```

The runner tests start the HTTP server in-process with a throwaway data
directory. Docker and the topology plugin are mocked, and a test that would
reach the real Docker daemon or the host's experiment logs fails instead.

The topology plugin has its own suites; see its README.

## Images

The topology plugin builds the federation images; see the README's
[Slips version](../README.md#slips-version) for the Slips one. To check what
was built:

```bash
docker images | grep federation_network-     # slips, service, attacker
docker inspect -f '{{index .Config.Labels "org.stratosphere.slips.commit"}}' \
  federation_network-slips:latest            # the Slips commit inside
```

A quick check of the static attacker image:

```bash
docker run -d --name sa-test --cap-add NET_RAW --cap-add NET_ADMIN \
  -e TARGET_SUBNET=10.77.1.0/24 -e ATTACK_INTERVAL=10 federation_network-attacker:latest
docker exec sa-test touch /tmp/start_static_attacker
sleep 15; docker exec sa-test sh -c 'head -5 /var/log/static_attacker/nmap_*.log'
docker rm -f sa-test
```

The log starts with the `[static-attacker]` header, then the first host
discovery.

## A full experiment by hand

1. Start SCL with both plugins and build the images.
2. In the topology plugin, make and save a topology with at least one Slips
   peer, a pivot (`attacker_pivot`) and a static attacker.
3. In the runner, create an experiment with short phases (for example
   baseline 10, attack 15, monitor 5) and start it.
4. Watch:
   - the status go `deploying` → `running` (baseline → attack → monitor) →
     `finished`;
   - the events: `slips_image` with the expected commit, `attacker_ips`,
     `phase`, `attacker_start`, then the finish steps;
   - the charts fill as windows close and models merge: 12 joint charts and
     7 per peer;
   - the live logs grow on the host:
     `ls -l <EXPERIMENTS_ROOT>/<experiment>/<peer>/slips_output`.
5. When it finishes, check the result directory (see the README's
   [Results](../README.md#results)) and `<EXPERIMENTS_ROOT>/<experiment>/plots/`.

A clean FL run leaves `federated_network_module/module_errors.log` empty.

## After changing the visualizer

1. Run the test suites above.
2. Render every chart over a real experiment directory: every joint chart
   once and every per-peer chart for each peer must come back as a PNG.
3. On a running control plane, fetch
   `GET /api/envs/<id>/visuals/<chart>.png` for all charts and look at the
   titles and legends.
4. If what a log means has changed, update
   [federation.md](federation.md) and the FL module's own README in Slips.
