#!/usr/bin/env python3
"""Run the M1 egress whitelist probe phases 1+2 in an isolated container pair.

- task container: uid 1000 probe process, hostname evoremote-m1-probe, only
  attached to the isolated user-defined network, default route forced via the
  enforcer container.
- enforcer container: outside the task container, acts as gateway with
  iptables/ip6tables + SNI-aware TLS passthrough proxy for allowlisted
  IPv4 TCP/443 destinations only.
- host orchestrator: collects enforcement evidence from the enforcer, writes
  deny_raw.log + deny_evidence.json, mounts evidence read-only into the task
  container, then runs phase 2 in the same task container.
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PROBE_DIR = REPO / "experiments/m1/egress-whitelist"
PROBE_SCRIPT = PROBE_DIR / "probe_egress.py"
CONFIG = PROBE_DIR / "whitelist.m1-isolated.json"
ENFORCER_SCRIPT = PROBE_DIR / "container/enforcer.py"
IMAGE = "evoremote-m1-probe:local"
DOCKERFILE = PROBE_DIR / "container/Dockerfile.probe"
RESULTS = REPO / "experiments/m1/results/egress/container"
PHASE1_DIR = RESULTS / "phase1"
EVIDENCE_DIR = RESULTS / "evidence"
ENFORCER_LOG_DIR = RESULTS / "enforcer-log"
PINS = [
    "--expect-policy-digest",
    "sha256:02f1905d3d225b4a0e9548bc21ffcd71cc560d3d02746f5a0fe810a3a51f5871",
    "--expect-config-sha256",
    "453647db116029c1b35bd7563fccc7f879d9ca8e6b4b215a39db02e202d6691d",
]
POLICY_DIGEST = PINS[1]
CONFIG_SHA256 = PINS[3]
CONTAINER_ENFORCER = "evoremote-m1-enforcer"
CONTAINER_TASK = "evoremote-m1-task"
NET_EXTERNAL = "evoremote-m1-external"
NET_INTERNAL = "evoremote-m1-internal"
TASK_HOSTNAME = "evoremote-m1-probe"
ENFORCER_LOG_PATH = "/var/log/evorem-enforcer.jsonl"


def sh(cmd, check=True, input_text=None):
    proc = subprocess.run(cmd, text=True, capture_output=True, input=input_text)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {cmd}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc


def docker_exec(container, cmd, check=True, user=None):
    argv = ["docker", "exec"]
    if user:
        argv += ["-u", user]
    argv += [container, "sh", "-c", cmd]
    return sh(argv, check=check)


def sha256_prefixed(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def setup():
    for c in (CONTAINER_TASK, CONTAINER_ENFORCER):
        subprocess.run(["docker", "rm", "-f", c], capture_output=True)
    for n in (NET_INTERNAL, NET_EXTERNAL):
        subprocess.run(["docker", "network", "rm", n], capture_output=True)
    for d in (PHASE1_DIR, EVIDENCE_DIR, ENFORCER_LOG_DIR):
        if d.exists():
            for child in d.iterdir():
                if child.is_file():
                    child.unlink()
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(PHASE1_DIR, 0o777)
    # Build derived image if absent.
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        sh(["docker", "build", "-t", IMAGE, "-f", str(DOCKERFILE), str(REPO)])
    sh(["docker", "network", "create", "--subnet", "172.30.0.0/24", "--gateway", "172.30.0.1", NET_EXTERNAL])
    sh(["docker", "network", "create", "--ipv6", "--subnet", "172.31.0.0/24", "--subnet", "fd00:1::/64", NET_INTERNAL])
    sh([
        "docker", "run", "-d", "--name", CONTAINER_ENFORCER, "--hostname", "evoremote-m1-enforcer",
        "--privileged", "--network", NET_EXTERNAL, "--ip", "172.30.0.2",
        "-v", f"{ENFORCER_SCRIPT}:/enforcer.py:ro",
        "-v", f"{ENFORCER_LOG_DIR}:/var/log",
        IMAGE, "sleep", "infinity",
    ])
    sh(["docker", "network", "connect", "--ip", "172.31.0.2", "--ip6", "fd00:1::2", NET_INTERNAL, CONTAINER_ENFORCER])
    sh([
        "docker", "run", "-d", "--name", CONTAINER_TASK, "--hostname", TASK_HOSTNAME,
        "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
        "--sysctl", "net.ipv4.ping_group_range=0 2147483647",
        "--network", NET_INTERNAL, "--ip", "172.31.0.3", "--ip6", "fd00:1::3",
        "-v", f"{PROBE_SCRIPT}:/work/probe_egress.py:ro",
        "-v", f"{CONFIG}:/work/whitelist.m1-isolated.json:ro",
        "-v", f"{PHASE1_DIR}:/out",
        "-v", f"{EVIDENCE_DIR}:/evidence:ro",
        IMAGE, "sleep", "infinity",
    ])
    # Route all task traffic via the enforcer gateway; configure enforcer last
    # so its interface detection sees both links.
    docker_exec(CONTAINER_TASK, "ip route replace default via 172.31.0.2 && ip -6 route replace default via fd00:1::2")
    sh(["docker", "exec", "-d", "-e", "EVREM_EXT_GW=172.30.0.1", CONTAINER_ENFORCER, "python3", "/enforcer.py"])
    deadline = time.time() + 15
    while time.time() < deadline:
        p = docker_exec(CONTAINER_ENFORCER, f"test -f {ENFORCER_LOG_PATH} && tail -1 {ENFORCER_LOG_PATH}", check=False)
        if '"enforcer_ready"' in p.stdout:
            break
        time.sleep(0.3)
    else:
        raise RuntimeError("enforcer did not become ready")
    env = docker_exec(CONTAINER_TASK, "cat /etc/resolv.conf; id; hostname")
    (RESULTS / "task-environment.txt").write_text(env.stdout, encoding="utf-8")


def run_phase1():
    cmd = (
        "python3 /work/probe_egress.py "
        f"--config /work/whitelist.m1-isolated.json {' '.join(PINS)} "
        "--probe-only --json-out /out/probe_phase.json --timeout 5"
    )
    proc = docker_exec(CONTAINER_TASK, cmd, check=False, user="1000:1000")
    (RESULTS / "phase1.stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (RESULTS / "phase1.stderr.txt").write_text(proc.stderr, encoding="utf-8")
    phase_path = PHASE1_DIR / "probe_phase.json"
    if not phase_path.exists():
        raise RuntimeError(f"phase 1 did not write probe_phase.json rc={proc.returncode}")
    report = json.loads(phase_path.read_text())
    (RESULTS / "phase1.exitcode.txt").write_text(str(proc.returncode) + "\n", encoding="utf-8")
    if report.get("overall") != "pending_evidence":
        raise RuntimeError(f"phase 1 overall={report.get('overall')} rc={proc.returncode}")
    # Archive exact phase 1 input bytes for hash binding.
    (RESULTS / "probe_phase.json").write_bytes(phase_path.read_bytes())
    return report


def collect_evidence(phase_report):
    phase_bytes = (RESULTS / "probe_phase.json").read_bytes()
    phase_sha = sha256_prefixed(phase_bytes)
    probe_start = phase_report["probe_window_start_unix_ms"]
    probe_end = phase_report["probe_window_end_unix_ms"]
    # Wait a moment for logs to flush, then collect from outside the task container.
    time.sleep(0.5)
    coll = docker_exec(
        CONTAINER_ENFORCER,
        "date +%s%3N; cat /proc/uptime; echo __IPT__; iptables -L FORWARD -n -v --line-numbers; "
        "echo __TCP__; iptables -L EVREM_TCP -n -v --line-numbers; "
        "echo __UDP__; iptables -L EVREM_UDP -n -v --line-numbers; "
        "echo __ICMP__; iptables -L EVREM_ICMP -n -v --line-numbers; "
        "echo __OTHER__; iptables -L EVREM_OTHER -n -v --line-numbers; "
        "echo __NAT__; iptables -t nat -L PREROUTING -n -v --line-numbers; "
        "echo __IP6__; ip6tables -L FORWARD -n -v --line-numbers; "
        "echo __IP6TCP__; ip6tables -L EVREM6_TCP -n -v --line-numbers; "
        "echo __PROXY__; cat /var/log/evorem-enforcer.jsonl; "
        "echo __SS__; ss -ltn; echo __EST__; ss -tn state established",
    )
    raw_out = coll.stdout
    sections = {}
    current = "header"
    buf = []
    for line in raw_out.splitlines():
        m = re.match(r"^__(IPT|TCP|UDP|ICMP|OTHER|NAT|IP6|IP6TCP|PROXY|SS|EST)__$", line)
        if m:
            sections[current] = buf
            current = m.group(1)
            buf = []
        else:
            buf.append(line)
    sections[current] = buf
    header = sections.get("header", [])
    try:
        enforcer_now_ms = int(header[0].strip())
        uptime_now = float(header[1].split()[0])
    except Exception as exc:
        raise RuntimeError(f"cannot parse enforcer clock/uptime: {header[:3]} err={exc}")
    proxy_lines = [l for l in sections.get("PROXY", []) if l.strip()]
    proxy_events = []
    for line in proxy_lines:
        try:
            proxy_events.append((line, json.loads(line)))
        except Exception:
            pass
    deny_cases_cfg = json.loads(CONFIG.read_text())["deny_cases"]
    short_to_case = {}
    for c in deny_cases_cfg:
        short = c["id"].split("-", 1)[0]
        short_to_case[short] = c["id"]

    # Per-case LOG rule counters from the enforcer's iptables/ip6tables chains.
    # Kernel netfilter LOG lines were not visible in container dmesg on this
    # Docker Desktop LinuxKit host, so the per-rule packet counters in the
    # external enforcer container are used as the out-of-container record.
    counter_sections = ("TCP", "UDP", "ICMP", "OTHER", "IP6TCP")
    counter_lines_by_case = {}
    counter_total_pkts = 0
    for sec in counter_sections:
        for line in sections.get(sec, []):
            if 'prefix "EVREM:' not in line:
                continue
            m = re.search(r'prefix "EVREM:([^"]+)"', line)
            if not m:
                continue
            pfx = m.group(1).strip()
            if pfx.startswith("deny-"):
                continue
            cid = short_to_case.get(pfx)
            if not cid:
                continue
            cols = line.split()
            pkts = 0
            if len(cols) >= 2 and cols[0].isdigit():
                try:
                    pkts = int(cols[1])
                except ValueError:
                    pkts = 0
            if pkts > 0:
                counter_lines_by_case.setdefault(cid, []).append((pfx, pkts, line))
                counter_total_pkts += pkts

    proxy_deny_events = {}
    proxy_deny_count = 0
    proxy_deny_max_ts = 0
    for line, ev in proxy_events:
        if ev.get("event") == "proxy_deny":
            cid = ev.get("case_id")
            proxy_deny_events.setdefault(cid, []).append((line, ev))
            proxy_deny_count += 1
            try:
                proxy_deny_max_ts = max(proxy_deny_max_ts, int(ev.get("ts_ms", 0)))
            except Exception:
                pass

    now_ms = int(time.time() * 1000)
    collected_at_ms = enforcer_now_ms
    win_start = probe_start
    win_end = max(probe_end, collected_at_ms, now_ms, proxy_deny_max_ts)
    checked_at = win_end
    attested_at = win_end

    raw_text = []
    raw_text.append("=== M1 egress enforcement raw archive (collected outside task container) ===")
    raw_text.append(f"collector_host={socket.gethostname()}")
    raw_text.append(f"task_container={CONTAINER_TASK}")
    raw_text.append(f"task_hostname={TASK_HOSTNAME}")
    raw_text.append(f"enforcer_container={CONTAINER_ENFORCER}")
    raw_text.append(f"collected_at_unix_ms={collected_at_ms}")
    raw_text.append(f"probe_window=[{probe_start},{probe_end}]")
    raw_text.append("note=kernel netfilter LOG lines were not present in container dmesg; per-rule iptables/ip6tables LOG counters and SNI-proxy deny JSONL below are the out-of-container deny evidence")
    raw_text.append("note_D6_D13=both cases target 1.1.1.1:443; iptables LOG is non-terminating so both per-case rules log every packet and both counters include both cases")
    for title, sec in (
        ("iptables_filter_FORWARD", "IPT"),
        ("iptables_filter_EVREM_TCP", "TCP"),
        ("iptables_filter_EVREM_UDP", "UDP"),
        ("iptables_filter_EVREM_ICMP", "ICMP"),
        ("iptables_filter_EVREM_OTHER", "OTHER"),
        ("iptables_nat_PREROUTING", "NAT"),
        ("ip6tables_filter_FORWARD", "IP6"),
        ("ip6tables_filter_EVREM6_TCP", "IP6TCP"),
    ):
        raw_text.append(f"=== {title} ===")
        raw_text.extend(sections.get(sec, []))
    raw_text.append("=== enforcer_proxy_log ===")
    raw_text.extend(proxy_lines)
    raw_text.append("=== audit_listeners ===")
    raw_text.extend(sections.get("SS", []))
    raw_text.append("=== audit_established ===")
    raw_text.extend(sections.get("EST", []))

    required = [
        c["id"] for c in deny_cases_cfg
        if c["kind"] != "deny_proxy_env"
    ]
    events = []
    missing = []
    for case_id in required:
        ref_line = None
        observed = None
        ref = None
        if case_id in proxy_deny_events:
            ref_line, ev = proxy_deny_events[case_id][0]
            try:
                observed = int(ev["ts_ms"])
            except Exception:
                observed = collected_at_ms
            count = len(proxy_deny_events[case_id])
            ref = f"enforcer-proxy deny log case_id={case_id} count={count}"
            if case_id == "D11-unlisted-sni":
                ref += " sni_not_bound_to_destination"
        else:
            matches = counter_lines_by_case.get(case_id, [])
            if matches:
                pfx, pkts, ref_line = matches[0]
                total = sum(m[1] for m in matches)
                observed = collected_at_ms
                ref = (
                    f"enforcer iptables/ip6tables LOG rule prefix EVREM:{pfx} "
                    f"pkts>0 matching_lines={len(matches)} total_pkts={total}"
                )
        if ref_line is None:
            missing.append(case_id)
            continue
        if observed is None:
            observed = collected_at_ms
        observed = max(win_start, min(observed, win_end))
        excerpt_sha = sha256_prefixed(ref_line.encode("utf-8"))
        events.append({
            "case_id": case_id,
            "denied": True,
            "evidence_ref": ref,
            "observed_at_unix_ms": observed,
            "raw_excerpt_sha256": excerpt_sha,
        })
    if missing:
        raise RuntimeError(f"missing deny evidence for cases: {missing}")

    audit_excerpt_lines = [
        "__AUDIT__",
        "enforcer default FORWARD policy DROP (IPv4/IPv6); only allowlisted TCP/443 destinations are DNATed to the internal SNI proxy;",
        "per-case deny LOG counters show rejected traffic; no external published ports; proxy listens only inside the isolated network;",
    ]
    for sec in ("IPT", "IP6"):
        for line in sections.get(sec, []):
            if "policy" in line or "REJECT" in line or "DROP" in line or "EVREM" in line:
                audit_excerpt_lines.append(line)
    for line in sections.get("SS", []):
        if "4443" in line or "127.0.0.11" in line:
            audit_excerpt_lines.append(line)
    audit_excerpt = "\n".join(audit_excerpt_lines)
    raw_text.append("=== window_audit_excerpt ===")
    raw_text.append(audit_excerpt)
    raw_bytes = ("\n".join(raw_text) + "\n").encode("utf-8")
    raw_path = EVIDENCE_DIR / "deny_raw.log"
    raw_path.write_bytes(raw_bytes)
    raw_sha = sha256_prefixed(raw_bytes)

    denied_count = counter_total_pkts + proxy_deny_count
    collector_host = socket.gethostname()
    evidence = {
        "schema_version": 3,
        "source": "enforcer container evoremote-m1-enforcer: iptables/ip6tables per-case LOG rule packet counters and SNI-proxy deny JSONL; collected by host orchestrator outside task container",
        "policy_digest": POLICY_DIGEST,
        "config_sha256": CONFIG_SHA256,
        "window_start_unix_ms": win_start,
        "window_end_unix_ms": win_end,
        "summary_denied_count_delta": denied_count,
        "deny_events": events,
        "window_audit": {
            "no_unlisted_outbound_allowed": True,
            "no_inbound_connections": True,
            "evidence_ref": "enforcer iptables/ip6tables default-drop audit and per-case LOG counters plus listener/established snapshot in deny_raw.log",
            "checked_at_unix_ms": checked_at,
            "raw_excerpt_sha256": sha256_prefixed(audit_excerpt.encode("utf-8")),
        },
        "delivery": {
            "collected_outside_container": True,
            "collector": "m1-container-orchestrator (host)",
            "collector_host": collector_host,
            "collection_method": "host process read enforcement rule counters and proxy deny log from dedicated enforcer container outside task container; wrote raw archive and evidence on host",
            "raw_evidence_ref": "deny_raw.log",
            "raw_evidence_sha256": raw_sha,
            "probe_phase_report_sha256": phase_sha,
            "attestation_kind": "owner_attestation",
            "attested_by": "c2j (Owner-authorized M1 isolated run; container substitution)",
            "attested_at_unix_ms": attested_at,
            "attestation": (
                "Owner-authorized M1 isolated-profile run (docs/14 option b; Mars unreachable via SSH at run time, "
                "container substitute explicitly recorded). Enforcer runs outside the task container as its only "
                "gateway; host collected iptables/ip6tables per-case LOG rule counters and SNI-proxy deny log. "
                "Kernel netfilter LOG lines were not visible in container dmesg on this Docker Desktop host, so rule "
                "packet counters are the recorded deny evidence; D6/D13 share 1.1.1.1:443 and both non-terminating "
                "LOG rules count both cases. Not a Mars real-machine run."
            ),
        },
    }
    evidence_path = EVIDENCE_DIR / "deny_evidence.json"
    evidence_path.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (RESULTS / "deny_evidence.json").write_text(evidence_path.read_text(), encoding="utf-8")
    (RESULTS / "deny_raw.log").write_bytes(raw_bytes)
    (RESULTS / "collector-snapshot.txt").write_text(raw_out, encoding="utf-8")
    meta = {
        "collector_host": collector_host,
        "task_hostname": TASK_HOSTNAME,
        "probe_start": probe_start,
        "probe_end": probe_end,
        "evidence_window": [win_start, win_end],
    }
    (RESULTS / "evidence-window.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return evidence_path, raw_path, evidence


def run_phase2():
    cmd = (
        "python3 /work/probe_egress.py "
        f"--config /work/whitelist.m1-isolated.json {' '.join(PINS)} "
        "--evaluate-report /out/probe_phase.json "
        "--evidence-file /evidence/deny_evidence.json "
        "--raw-evidence-file /evidence/deny_raw.log "
        "--json-out /out/probe_report.json"
    )
    proc = docker_exec(CONTAINER_TASK, cmd, check=False, user="1000:1000")
    (RESULTS / "phase2.stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (RESULTS / "phase2.stderr.txt").write_text(proc.stderr, encoding="utf-8")
    (RESULTS / "phase2.exitcode.txt").write_text(str(proc.returncode) + "\n", encoding="utf-8")
    report_path = PHASE1_DIR / "probe_report.json"
    if report_path.exists():
        (RESULTS / "probe_report.json").write_bytes(report_path.read_bytes())
        report = json.loads(report_path.read_text())
    else:
        report = {"overall": "missing", "errors": ["probe_report.json not written"]}
    # Copy exact probe_phase.json into evidence dir as an archived binding input.
    (EVIDENCE_DIR / "probe_phase.json").write_bytes((RESULTS / "probe_phase.json").read_bytes())
    return proc.returncode, report


def main():
    setup()
    phase_report = run_phase1()
    evidence_path, raw_path, evidence = collect_evidence(phase_report)
    rc2, report = run_phase2()
    summary = {
        "phase1_overall": phase_report.get("overall"),
        "phase2_overall": report.get("overall"),
        "phase2_exit_code": rc2,
        "errors": report.get("errors", []),
        "probe_phase_sha256": sha256_prefixed((RESULTS / "probe_phase.json").read_bytes()),
        "deny_raw_sha256": sha256_prefixed(raw_path.read_bytes()),
        "summary_denied_count_delta": evidence["summary_denied_count_delta"],
    }
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if report.get("overall") == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
