#!/usr/bin/env python3
"""Summarise the gap 5 writer-stop / external-effect artifacts.

Usage: analyze_gap5.py <out-dir>
"""
import json
import os
import sys


def read(path):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""


def load(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def shells(path):
    doc = load(path)
    if not doc:
        return []
    data = doc.get("data", doc)
    return data if isinstance(data, list) else []


def main():
    out = sys.argv[1]
    print("=" * 72)
    print("gap5 analysis — writer stop, subprocess exit, unknown external effects")
    print("=" * 72)

    print("\n--- phase A: graceful DELETE /api/shell/{id} ---")
    print(read(os.path.join(out, "phaseA-shell.txt")).strip())
    print("registry before:")
    for s in shells(os.path.join(out, "phaseA-shell-registry-before.json")):
        print("  " + json.dumps({k: s.get(k) for k in ("id", "status", "pid", "cwd", "command")})[:220])
    print("remove response: " + (read(os.path.join(out, "phaseA-remove-response.json")).strip()[:200] or "(empty)"))
    print("registry after:")
    for s in shells(os.path.join(out, "phaseA-shell-registry-after.json")):
        print("  " + json.dumps({k: s.get(k) for k in ("id", "status", "pid", "command")})[:220])
    print(read(os.path.join(out, "phaseA-process-state.txt")).strip())
    msgs = load(os.path.join(out, "phaseA-messages-after.json"))
    if msgs:
        for m in msgs.get("data", []):
            if m.get("type") == "shell":
                print("  message: " + json.dumps({k: m.get(k) for k in ("id", "status", "exit", "command")})[:220])

    print("\n--- phase B: SIGKILL of the agent while a tool subprocess writes ---")
    print(read(os.path.join(out, "phaseB-process-state.txt")).strip())
    print("registry before kill:")
    for s in shells(os.path.join(out, "phaseB-shell-registry-before.json")):
        print("  " + json.dumps({k: s.get(k) for k in ("id", "status", "pid", "cwd", "command")})[:220])
    print("registry after restart:")
    for s in shells(os.path.join(out, "phaseB-shell-registry-after-restart.json")):
        print("  " + json.dumps({k: s.get(k) for k in ("id", "status", "pid", "command")})[:220])
    msgs = load(os.path.join(out, "phaseB-messages-after-restart.json"))
    if msgs:
        for m in msgs.get("data", []):
            if m.get("type") == "shell":
                outp = m.get("output", {}) or {}
                print("  message after restart: " + json.dumps({
                    "id": m.get("id"), "status": m.get("status"), "exit": m.get("exit"),
                    "command": (m.get("command") or "")[:70],
                    "output_size": outp.get("size"), "truncated": outp.get("truncated"),
                })[:260])

    print("\n--- export consistency (in-flight export vs after-kill export) ---")
    for label, f in (("during write", "export-during-write.json"), ("after kill", "export-after-kill.json")):
        doc = load(os.path.join(out, f))
        if not doc:
            print(f"{label}: missing")
            continue
        data = doc.get("data", doc)
        msgs = data.get("messages", [])
        print(f"{label}: {len(msgs)} messages")
        for m in msgs:
            if m.get("type") == "shell":
                print("   " + json.dumps({
                    "id": m.get("id"), "status": m.get("status"), "exit": m.get("exit"),
                    "command": (m.get("command") or "")[:60],
                    "has_completed_time": "completed" in (m.get("time") or {}),
                })[:240])

    print("\n--- phase C: external effect delivered before the agent died ---")
    print("effects before kill: " + (read(os.path.join(out, "phaseC-effects-before-kill.log")).strip() or "(none)"))
    print("effects after kill : " + (read(os.path.join(out, "phaseC-effects-after-kill.log")).strip() or "(none)"))
    print(read(os.path.join(out, "phaseC-state.txt")).strip())
    msgs = load(os.path.join(out, "phaseC-messages-after-restart.json"))
    if msgs:
        for m in msgs.get("data", []):
            if m.get("type") == "shell" and "curl" in (m.get("command") or ""):
                print("  message: " + json.dumps({
                    "id": m.get("id"), "status": m.get("status"), "exit": m.get("exit"),
                    "command": (m.get("command") or "")[:90],
                    "output": (m.get("output", {}) or {}).get("output"),
                })[:300])
    doc = load(os.path.join(out, "export-after-effect-kill.json"))
    if doc:
        data = doc.get("data", doc)
        blob = json.dumps(data)
        print("  export mentions the effect URL: " + str("127.0.0.1" in blob))
        keys = set()

        def collect(node):
            if isinstance(node, dict):
                keys.update(node.keys())
                for v in node.values():
                    collect(v)
            elif isinstance(node, list):
                for v in node:
                    collect(v)

        collect(data)
        effect_keys = sorted(k for k in keys
                             if any(t in k.lower() for t in ("effect", "ledger", "external", "sideeffect", "applied")))
        print("  structural effect/ledger keys in export: " + (", ".join(effect_keys) or "(none)"))
        print("  all message-level keys: " + ", ".join(sorted(keys)))

    print("\n--- does the exposed API offer a quiesce/suspend primitive? ---")
    spec = load(os.path.join(out, "openapi.json"))
    if spec:
        hits = []
        for p, ops in spec.get("paths", {}).items():
            for m, o in ops.items():
                oid = o.get("operationId") or ""
                text = f"{p} {oid}".lower()
                if any(k in text for k in ("suspend", "quiesce", "freeze", "pause", "checkpoint", "handoff")):
                    hits.append(f"{m.upper()} {p} -> {oid}")
        print("\n".join(hits) if hits else "(none found)")
    else:
        print("(openapi.json missing)")

    print("\n--- workspace at end ---")
    print(read(os.path.join(out, "workspace-final.txt")).strip())


if __name__ == "__main__":
    main()
