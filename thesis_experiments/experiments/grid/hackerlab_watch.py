"""Keep scl-hackerlab attached (at .2, as the topology plugin does on deploy) to
the network of every sweep topology whose run is in baseline / attack /
monitor, on either runner. The topology plugin detaches it from ALL topology
networks whenever any topology deploys, which in parallel lanes would pull it
out of the other lane's running experiment. Only re-attaches (never detaches);
acts only on runs still in progress, so teardown (after the run) is not
blocked. Exits when no rlhr.sh is running. Used while the small and medium
RLH+LReLU runs ran in parallel on two runners (2026-11-24/25); start it
detached next to the two rlhr.sh lanes."""
import json
import os
import subprocess
import time
import urllib.request

RUNNERS = ("http://127.0.0.1:9003", "http://127.0.0.1:9004")
NETS = {"small": ("scl-topology-small-network1", "10.77.1.2"),
        "medium": ("scl-topology-medium-fed", "172.20.1.2"),
        "large": ("scl-topology-large-network1", "10.77.1.2")}
LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hackerlab_watch.log")


def log(msg):
    with open(LOG, "a") as fh:
        fh.write(time.strftime("%F %T UTC ", time.gmtime()) + msg + "\n")


def active_topologies():
    out = set()
    for r in RUNNERS:
        try:
            envs = json.load(urllib.request.urlopen(r + "/api/envs", timeout=10)).get("envs", [])
        except Exception as exc:  # noqa: BLE001
            log("runner %s unreachable: %s" % (r, exc))
            continue
        for e in envs:
            if e.get("in_progress") and e.get("phase") in ("baseline", "attack", "monitor"):
                parts = e.get("name", "").split("-")
                if len(parts) > 1 and parts[1] in NETS:
                    out.add(parts[1])
    return out


def attached():
    res = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}",
                          "scl-hackerlab"], capture_output=True, text=True)
    return set(json.loads(res.stdout or "{}"))


def rlhr_running():
    return subprocess.run(["pgrep", "-f", "experiments/grid/rlhr.sh"],
                          capture_output=True).returncode == 0


log("watcher started")
while rlhr_running():
    try:
        have = attached()
        for t in sorted(active_topologies()):
            net, ip = NETS[t]
            if net not in have:
                res = subprocess.run(["docker", "network", "connect", "--ip", ip, net,
                                      "scl-hackerlab"], capture_output=True, text=True)
                log("re-attached to %s (%s): rc %d %s" % (net, t, res.returncode,
                                                         res.stderr.strip()[:120]))
    except Exception as exc:  # noqa: BLE001
        log("error: %s" % exc)
    time.sleep(5)
log("watcher exiting: no rlhr.sh running")
