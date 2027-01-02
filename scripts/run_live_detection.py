#!/usr/bin/env python3
"""Pre-registered live detection tests L1-L6 (protocol: docs/PREREG_LIVE_DETECTION.md).

python3 scripts/export_replay_profiles.py --data ~/ips_data/processed/tqh_c2_d_test.parquet
sudo env "PATH=$PATH" python3 scripts/run_live_detection.py                # full protocol
sudo env "PATH=$PATH" python3 scripts/run_live_detection.py --quick        # smoke check, not evidence
python3 scripts/run_live_detection.py --dry-run                            # print commands only
python3 scripts/analyze_live_detection.py results/live_detection/<UTC_TS>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PY = sys.executable
SRV_IP, ATTACKER_IP = "10.0.2.10", "10.0.1.4"
TLS_PORT, REPLAY_PORT, IPERF_PORT = 8883, 9443, 5201
FAMILIES = ("a1_flood", "a2_slowloris", "a3_c2_beacon", "a4_exfiltration", "a5_bruteforce")
PHASES = ("L1", "L2", "L3", "L4", "L5", "L6")

FULL = {"reps": 3, "fleet_s": 120, "attack_s": 45, "flood_s": 30, "beacon_s": 200, "iperf_s": 15, "l2_limit": 0}
QUICK = {"reps": 1, "fleet_s": 60, "attack_s": 25, "flood_s": 10, "beacon_s": 200, "iperf_s": 5, "l2_limit": 80}


class PhaseError(RuntimeError):
    pass


class Runner:
    def __init__(self, out: Path, params: dict, dry: bool):
        self.out, self.p, self.dry = out, params, dry
        self.procs: list[tuple[subprocess.Popen, object]] = []

    # -- process helpers ---------------------------------------------------
    def run(self, cmd: list[str], log: Path | None = None, timeout: float = 600, check: bool = True) -> str:
        if self.dry:
            print("[dry-run]", " ".join(cmd))
            return ""
        proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=timeout)
        if log:
            log.write_text(proc.stdout + proc.stderr, encoding="utf-8")
        if check and proc.returncode != 0:
            raise PhaseError(f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n{(proc.stdout + proc.stderr)[-2000:]}")
        return proc.stdout

    def spawn(self, cmd: list[str], log: Path) -> subprocess.Popen | None:
        if self.dry:
            print("[dry-run &]", " ".join(cmd))
            return None
        fh = log.open("w", encoding="utf-8")
        proc = subprocess.Popen(cmd, cwd=REPO, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
        self.procs.append((proc, fh))
        return proc

    def wait_for(self, path: Path, proc: subprocess.Popen | None, log: Path, timeout: float = 120) -> None:
        if self.dry:
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                return
            if proc is not None and proc.poll() is not None:
                break
            time.sleep(0.25)
        tail = log.read_text(encoding="utf-8", errors="replace")[-2000:] if log.exists() else ""
        raise PhaseError(f"not ready: {path.name}\n{tail}")

    def stop(self, proc: subprocess.Popen | None, grace: float = 30) -> None:
        if proc is None:
            return
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()

    def cleanup(self) -> None:
        for proc, fh in self.procs:
            self.stop(proc, grace=10)
            fh.close()
        self.procs.clear()
        for dev in ("v-lan-gw", "v-wan-gw"):
            for kind in ("xdpgeneric", "xdp"):
                self.run(["ip", "link", "set", "dev", dev, kind, "off"], check=False)
        self.run(["bash", "scripts/topology.sh", "teardown"], check=False)

    def nap(self, seconds: float) -> None:
        if not self.dry:
            time.sleep(seconds)

    # -- testbed -----------------------------------------------------------
    def devices(self) -> list[str]:
        if self.dry:
            return ["sensor-01", "plug-01"]
        return [line.split()[0] for line in self.run(["bash", "scripts/topology.sh", "list"]).splitlines() if line.strip()]

    def topology(self, d: Path) -> None:
        self.run(["bash", "scripts/topology.sh", "create"], d / "topology.log")
        off = ["gro", "off", "gso", "off", "tso", "off"]
        for dev in ("v-lan-gw", "v-lan-br", "v-wan-gw", "v-wan-br"):
            self.run(["ethtool", "-K", dev, *off], check=False)
        for ns in [*self.devices(), "attacker", "srv"]:
            self.run(["ip", "netns", "exec", ns, "ethtool", "-K", f"{ns}-eth0", *off], check=False)
            self.run(["ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.tcp_autocorking=0"], check=False)

    def in_ns(self, ns: str, *cmd: str) -> list[str]:
        return ["ip", "netns", "exec", ns, *cmd]

    def tls_server(self, d: Path) -> subprocess.Popen | None:
        proc = self.spawn(self.in_ns("srv", PY, "traffic/tls_server.py"), d / "tls_server.log")
        self.nap(2)
        return proc

    def engine(self, d: Path, name: str, mode: str, duration: float, extra: list[str] | None = None) -> subprocess.Popen | None:
        events, log = d / f"{name}_events.jsonl", d / f"{name}_engine.log"
        proc = self.spawn(
            [PY, "-m", "ips.engine", "--mode", mode, "--model-dir", str(self.p.get("model_dir", "artifacts/models_v1")),
             "--events-out", str(events), "--telemetry-out", str(d / f"{name}_telemetry.jsonl"),
             "--metrics", str(d / f"{name}_metrics.jsonl"), "--duration", str(int(duration)), *(extra or [])],
            log,
        )  # fmt: skip
        self.wait_for(events, proc, log, timeout=180)  # created once XDP, ring buffer and SIGTERM handler are ready
        self.nap(0.2)
        return proc

    def engine_done(self, proc: subprocess.Popen | None, d: Path, name: str) -> None:
        self.nap(0.5)  # the workload has exited; the engine drains what is left in the ring buffer before it stops
        # An engine that died, or reached --duration, has already detached: its capture is cut short.
        ended_early = proc is not None and proc.poll() is not None
        self.stop(proc)
        if self.dry:
            return
        log = d / f"{name}_engine.log"
        if ended_early or (proc is not None and proc.returncode != 0):
            code = None if proc is None else proc.returncode
            raise PhaseError(f"engine for {name} ended early or failed (exit {code}); see {log}")
        if not (d / f"{name}_metrics.jsonl").exists():
            raise PhaseError(f"engine wrote no metrics for {name}; see {log}")

    def require_flows(self, d: Path, name: str, attacker: bool, minimum: int) -> None:
        """Fail the phase if the traffic never reached the engine: the generators exit 0 when connections fail."""
        if self.dry:
            return
        flows = set()
        for line in (d / f"{name}_events.jsonl").read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            if (event.get("initiator_ip") == ATTACKER_IP) == attacker:
                flows.add((event.get("initiator_ip"), event.get("initiator_port"), event.get("first_ts_ns")))
        if len(flows) < minimum:
            who = "attacker" if attacker else "device"
            raise PhaseError(f"{name}: {len(flows)} {who} flows captured, expected at least {minimum}")

    def fleet(self, d: Path, seconds: int) -> None:
        procs = []
        for dev in self.devices():
            procs.append(
                self.spawn(
                    self.in_ns(dev, PY, "traffic/benign_iot_generator.py", "--device-from-config", dev, "--legacy-echo",
                               "--connection", "reconnect", "--max-msgs-per-conn", "8", "--time-scale", "0.02",
                               "--duration", str(seconds)),
                    d / f"gen_{dev}.log",
                )
            )  # fmt: skip
        for proc in procs:
            if proc is not None:
                try:
                    proc.wait(timeout=seconds + 60)
                except subprocess.TimeoutExpired:
                    self.stop(proc)

    # -- phases ------------------------------------------------------------
    def L1(self, d: Path) -> None:
        """Benign fleet, observe mode."""
        self.tls_server(d)
        for rep in range(1, self.p["reps"] + 1):
            engine = self.engine(d, f"rep{rep}", "observe", self.p["fleet_s"] + 120)
            self.fleet(d, self.p["fleet_s"])
            self.engine_done(engine, d, f"rep{rep}")
            self.require_flows(d, f"rep{rep}", attacker=False, minimum=len(self.devices()))

    def L2(self, d: Path) -> None:
        """Replay of held-out TQH-C2 flows: observe x reps, then enforce x 1."""
        profiles = str(self.p["profiles"])
        runs = [(f"rep{r}", "observe", 20000 + 2000 * (r - 1)) for r in range(1, self.p["reps"] + 1)]
        runs.append(("enforce", "enforce", 28000))
        for name, mode, base in runs:
            ready, log = d / f"{name}_server.ready", d / f"{name}_server.log"
            server = self.spawn(
                self.in_ns("srv", PY, "traffic/replay_flows.py", "server", "--profiles", profiles, "--port",
                           str(REPLAY_PORT), "--base-port", str(base), "--ready-file", str(ready)),
                log,
            )  # fmt: skip
            self.wait_for(ready, server, log, timeout=30)
            engine = self.engine(d, name, mode, 3600)
            self.run(
                self.in_ns("attacker", PY, "traffic/replay_flows.py", "client", "--profiles", profiles, "--port",
                           str(REPLAY_PORT), "--base-port", str(base), "--out", str(d / f"{name}_client.json"),
                           "--limit", str(self.p["l2_limit"]),
                           "--concurrency", str(self.p.get("concurrency", 4))),
                d / f"{name}_client.log",
                timeout=3500,
            )  # fmt: skip
            self.engine_done(engine, d, name)
            self.stop(server)

    def L3(self, d: Path) -> None:
        """Attack scripts A1-A5, observe mode."""
        self.tls_server(d)
        for rep in range(1, self.p["reps"] + 1):
            for fam in FAMILIES:
                name = f"rep{rep}_{fam}"
                extra = ["--mode", "reconnect", "--interval", "2", "--jitter", "0.3"] if fam == "a3_c2_beacon" else []
                engine = self.engine(d, name, "observe", self.p["attack_s"] + 180)
                self.run(
                    self.in_ns("attacker", PY, f"traffic/attacks/{fam}.py", "--target", SRV_IP, "--port", str(TLS_PORT),
                               "--duration", str(self.p["attack_s"]), "--manifest", str(d / f"{name}_manifest.csv"),
                               "--run-id", name, *extra),
                    d / f"{name}_attack.log",
                    timeout=self.p["attack_s"] + 150,
                )  # fmt: skip
                self.engine_done(engine, d, name)
                self.require_flows(d, name, attacker=True, minimum=1)

    def L4(self, d: Path) -> None:
        """Tier-0: SYN flood above the per-source rate; a bystander device must still connect."""
        self.tls_server(d)
        bystander = self.devices()[0]
        for rep in range(1, self.p["reps"] + 1):
            name = f"rep{rep}"
            engine = self.engine(d, name, "observe", self.p["flood_s"] + 120)
            flood = self.spawn(
                self.in_ns("attacker", PY, "traffic/attacks/a1_flood.py", "--target", SRV_IP, "--port", str(TLS_PORT),
                           "--duration", str(self.p["flood_s"]), "--workers", "32",
                           "--manifest", str(d / f"{name}_manifest.csv"), "--run-id", name),
                d / f"{name}_attack.log",
            )  # fmt: skip
            self.nap(5)
            self.run(
                self.in_ns(bystander, PY, "traffic/replay_flows.py", "probe", "--port", str(TLS_PORT), "--count", "20",
                           "--out", str(d / f"{name}_probe.json")),
                d / f"{name}_probe.log",
                timeout=120,
            )  # fmt: skip
            if flood is not None:
                flood.wait(timeout=self.p["flood_s"] + 120)
            self.engine_done(engine, d, name)

    def L5(self, d: Path) -> None:
        """Tier-2: one TLS connection every 15 s (10 % jitter); expect one alert for the host pair."""
        self.tls_server(d)
        for rep in range(1, self.p["reps"] + 1):
            name = f"rep{rep}"
            engine = self.engine(d, name, "observe", self.p["beacon_s"] + 120)
            self.run(
                self.in_ns("attacker", PY, "traffic/attacks/a3_c2_beacon.py", "--target", SRV_IP, "--port",
                           str(TLS_PORT), "--mode", "reconnect", "--interval", "15", "--jitter", "0.1", "--duration",
                           str(self.p["beacon_s"]), "--manifest", str(d / f"{name}_manifest.csv"), "--run-id", name),
                d / f"{name}_attack.log",
                timeout=self.p["beacon_s"] + 120,
            )  # fmt: skip
            self.engine_done(engine, d, name)

    def L6(self, d: Path) -> None:
        """Throughput and RTT: XDP detached, do-nothing XDP, IPS engine; interleaved."""
        self.spawn(self.in_ns("srv", "iperf3", "-s", "-p", str(IPERF_PORT)), d / "iperf3_server.log")
        self.nap(1)
        for rep in range(1, self.p["reps"] + 1):
            for cond in ("detached", "xdp_pass", "engine"):
                name = f"rep{rep}_{cond}"
                helper = None
                if cond == "xdp_pass":
                    ready, log = d / f"{name}.ready", d / f"{name}_xdp.log"
                    helper = self.spawn([PY, "scripts/xdp_pass.py", "--ready-file", str(ready)], log)
                    self.wait_for(ready, helper, log)
                elif cond == "engine":
                    helper = self.engine(d, name, "observe", 3 * self.p["iperf_s"] + 120)
                out = self.run(
                    self.in_ns("attacker", "iperf3", "-c", SRV_IP, "-p", str(IPERF_PORT), "-t", str(self.p["iperf_s"]), "-J"),
                    timeout=self.p["iperf_s"] + 60,
                )
                (d / f"{name}_iperf3.json").write_text(out, encoding="utf-8")
                out = self.run(self.in_ns("attacker", "ping", "-c", "50", "-i", "0.1", "-q", SRV_IP), timeout=60)
                (d / f"{name}_ping.txt").write_text(out, encoding="utf-8")
                if cond == "engine":
                    self.engine_done(helper, d, name)
                else:
                    self.stop(helper)
                for dev in ("v-lan-gw", "v-wan-gw"):
                    for kind in ("xdpgeneric", "xdp"):
                        self.run(["ip", "link", "set", "dev", dev, kind, "off"], check=False)


def estimate(profiles_path: Path, concurrency: int = 4) -> int:
    """Print how long L2's recorded gaps take, before and after cutting packets no model sees. Needs no root."""
    sys.path.insert(0, str(REPO))
    from traffic.replay_flows import load_profiles, longest_first, scheduled_seconds, select_profiles, to_send

    profiles = load_profiles(str(profiles_path))

    def minutes(flows: list[dict]) -> float:
        return scheduled_seconds([sum(p["gaps_ms"]) / 1000.0 for p in flows], concurrency) / 60.0

    quick = select_profiles(profiles, QUICK["l2_limit"])
    print(f"L2 recorded gaps, {concurrency} flows at a time, per replay pass ({len(profiles)} flows):")
    print(f"  before (whole profiles):          {minutes(profiles):.1f} min")
    print(f"  now (up to the last checkpoint):  {minutes([to_send(p) for p in longest_first(profiles)]):.1f} min")
    print(f"  --quick ({len(quick)} flows):              {minutes([to_send(p) for p in longest_first(quick)]):.1f} min")
    print("A full run has 4 passes, --quick has 2. Connection setup and VM delays are extra.")
    return 0


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args: str) -> str:
    proc = subprocess.run(["git", "-c", f"safe.directory={REPO}", "-C", str(REPO), *args], capture_output=True, text=True)
    return proc.stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quick", action="store_true", help="shortened smoke run; not evidence")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--concurrency", type=int, default=4, choices=range(1, 17), metavar="1..16",
                    help="L2 flows replayed at once; 16 is faster but failed the size/direction gate on 2026-12-26")  # fmt: skip
    ap.add_argument("--estimate", action="store_true", help="print the expected L2 replay time and exit")
    ap.add_argument("--only", nargs="+", choices=PHASES, help="run a subset of phases")
    ap.add_argument("--profiles", default=str(REPO / "results" / "replay" / "profiles.json"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--model-dir", default=str(REPO / "artifacts" / "models_v1"), help="e.g. results/models_site")
    args = ap.parse_args()

    phases = args.only or list(PHASES)
    profiles = Path(args.profiles).resolve()
    if args.estimate:
        return estimate(profiles, args.concurrency)
    if not args.dry_run:
        if not sys.platform.startswith("linux") or os.geteuid() != 0:
            print('ERROR: run on Linux as root: sudo env "PATH=$PATH" python3 scripts/run_live_detection.py', file=sys.stderr)
            return 1
        missing = [t for t in ("ip", "ethtool", "iperf3", "ping") if shutil.which(t) is None]
        if missing:
            print(f"ERROR: missing tools {missing}; install: sudo apt install -y iproute2 ethtool iperf3 iputils-ping", file=sys.stderr)
            return 1
        if "L2" in phases and not profiles.is_file():
            print(f"ERROR: {profiles} not found. Run scripts/export_replay_profiles.py first.", file=sys.stderr)
            return 1
        dry_cmd = [PY, "-m", "ips.engine", "--dry-run", "--model-dir", args.model_dir]
        check = subprocess.run(dry_cmd, cwd=REPO, capture_output=True, text=True)
        if check.returncode != 0 or '"ckpt_sessions_loaded": [4, 8, 16]' not in check.stdout:
            print(f"ERROR: the engine cannot load the three models:\n{check.stdout}{check.stderr}", file=sys.stderr)
            return 1

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.out or REPO / "results" / "live_detection" / ts).resolve()
    out.mkdir(parents=True, exist_ok=True)
    params = dict(QUICK if args.quick else FULL, profiles=profiles, model_dir=Path(args.model_dir).resolve(), concurrency=args.concurrency)
    model_dir = Path(args.model_dir).resolve()
    manifest = {
        "schema": "ips_live_detection_v1",
        "timestamp_utc": ts,
        "quick": args.quick,
        "dry_run": args.dry_run,
        "git_sha": git("rev-parse", "HEAD"),
        "git_dirty_files": len([x for x in git("status", "--porcelain", "--untracked-files=no").splitlines() if x]),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "params": {k: str(v) if isinstance(v, Path) else v for k, v in params.items()},
        "model_dir": str(model_dir),
        "model_sha256": {p.name: sha256(p) for p in sorted(model_dir.glob("*int8.onnx"))},
        "model_manifest_sha256": sha256(model_dir / "manifest.json"),
        "profiles_sha256": sha256(profiles) if profiles.is_file() else None,
        "phases": {},
    }
    runner = Runner(out, params, args.dry_run)
    failed = False
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    print(f"[*] live detection run -> {out}")
    try:
        for phase in phases:
            d = out / phase
            d.mkdir(exist_ok=True)
            print(f"[*] {phase}: {getattr(runner, phase).__doc__}", flush=True)
            started = time.monotonic()
            status = "PASS"
            try:
                runner.topology(d)
                getattr(runner, phase)(d)
            except (PhaseError, subprocess.TimeoutExpired, OSError) as exc:
                status, failed = "FAIL", True
                (d / "ERROR.txt").write_text(str(exc), encoding="utf-8")
                print(f"    ERROR: {str(exc)[:600]}", file=sys.stderr)
            finally:
                runner.cleanup()
            manifest["phases"][phase] = {"status": status, "elapsed_s": int(time.monotonic() - started)}
            print(f"    -> {phase}: {status}")
            (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    finally:
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid and not args.dry_run:
            subprocess.run(["chown", "-R", f"{uid}:{gid}", str(out)], check=False)
    print(f"[*] done. Analyse with: python3 scripts/analyze_live_detection.py {out}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
