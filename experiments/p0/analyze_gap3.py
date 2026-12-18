#!/usr/bin/env python3
"""Summarise the gap 3 dependency / secret-governance artifacts.

Usage: analyze_gap3.py <out-dir> <fake-key> <fake-env-secret> <fake-session-secret> <workspace>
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


def main():
    out, fake_key, fake_env, fake_session, ws = sys.argv[1:6]

    print("=" * 72)
    print("gap3 analysis — implicit dependencies and secret governance")
    print("=" * 72)

    print("\n--- state files ---")
    print(read(os.path.join(out, "state-files.txt")).strip() or "(missing)")

    print("\n--- sqlite tables / row counts ---")
    print(read(os.path.join(out, "db-tables.txt")).strip() or "(missing)")

    print("\n--- secret-bearing rows (values redacted) ---")
    print(read(os.path.join(out, "db-secret-rows.txt")).strip() or "(missing)")

    print("\n--- where the fake secrets physically live ---")
    print(read(os.path.join(out, "secret-locations.txt")).strip() or "(missing)")

    print("\n--- do exports carry the secrets? ---")
    print(read(os.path.join(out, "export-secret-scan.txt")).strip() or "(missing)")

    print("\n--- tool subprocess secret visibility ---")
    p = os.path.join(out, "shell-secret-visibility.json")
    if os.path.exists(p) and os.path.getsize(p):
        try:
            msg = json.load(open(p))
            print(f"command : {msg.get('command')!r}")
            print(f"status  : {msg.get('status')} exit={msg.get('exit')}")
            print(f"output  : {msg.get('output', {}).get('output')!r}")
        except json.JSONDecodeError:
            print(read(p)[:400])
    else:
        print("(missing)")

    print("\n--- paths the server watched during the isolated run ---")
    print(read(os.path.join(out, "watched-paths.txt")).strip() or "(missing)")

    print("\n--- native dependencies / runtime downloads ---")
    print(read(os.path.join(out, "native-deps.txt")).strip() or "(missing)")

    print("\n--- config surface (selected keys) ---")
    cfg_path = os.path.join(out, "config.json")
    if os.path.exists(cfg_path):
        try:
            cfg = json.load(open(cfg_path))
            data = cfg.get("data", cfg) if isinstance(cfg, dict) else cfg
            if isinstance(data, dict):
                print("top-level keys: " + ", ".join(sorted(data.keys())))
                for k in ("$schema", "model", "provider", "mcp", "plugin", "permission", "instructions"):
                    if k in data:
                        print(f"  {k}: {json.dumps(data[k])[:300]}")
            elif isinstance(data, list):
                print(f"config is a list of {len(data)} entries")
                for item in data[:10]:
                    if isinstance(item, dict):
                        keys = sorted(item.keys())
                        print("  " + json.dumps({k: item[k] for k in keys[:8]})[:300])
                    else:
                        print("  " + json.dumps(item)[:200])
        except json.JSONDecodeError:
            print(read(cfg_path)[:400])
    else:
        print("(missing)")

    for name in ("mcp-list.json", "plugin-list.json", "skill-list.json"):
        p = os.path.join(out, name)
        if os.path.exists(p):
            try:
                data = json.load(open(p)).get("data")
                n = len(data) if isinstance(data, list) else "n/a"
                print(f"\n{name}: {n} entries")
                if isinstance(data, list):
                    for item in data[:8]:
                        if isinstance(item, dict):
                            print("  " + json.dumps({k: item[k] for k in list(item)[:6]})[:220])
            except json.JSONDecodeError:
                print(f"\n{name}: not JSON")

    print("\n--- shell registry (live shells with pid/cwd) ---")
    p = os.path.join(out, "shell-registry.json")
    if os.path.exists(p):
        try:
            data = json.load(open(p)).get("data", [])
            print(f"{len(data)} entries")
            for s in data[:5]:
                print("  " + json.dumps({k: s.get(k) for k in ("id", "status", "command", "cwd", "pid", "shell")})[:260])
        except json.JSONDecodeError:
            print(read(p)[:300])

    print("\n--- sanitized vs raw export ---")
    for f in ("export-raw.json", "export-sanitized.json"):
        p = os.path.join(out, f)
        if not os.path.exists(p):
            print(f"{f}: missing")
            continue
        raw = read(p)
        try:
            doc = json.loads(raw)
            data = doc.get("data", doc)
            info = data.get("info", {})
            msgs = data.get("messages", [])
            print(f"{f}: {len(raw)} bytes, {len(msgs)} messages, "
                  f"title={info.get('title')!r}, location={json.dumps(info.get('location'))}")
            texts = json.dumps(msgs)
            print(f"   contains workspace path: {ws in texts}")
            print(f"   contains fake key      : {fake_key in raw}")
            print(f"   contains fake env secret: {fake_env in raw}")
            print(f"   contains fake session secret: {fake_session in raw}")
        except json.JSONDecodeError:
            print(f"{f}: not JSON ({len(raw)} bytes)")


if __name__ == "__main__":
    main()
