#!/usr/bin/env python3
"""Deterministic comparison of source/target session exports for gap 2.

Usage: analyze_gap2.py <out-dir> <source-dir> <target-dir> <collision-dir>

Reports, per export file, where the source/target/collision directory strings occur in
the JSON tree, so that structured remapping can be told apart from global text
replacement (or from no migration at all).
"""
import json
import os
import sys


def walk(node, path, hits, needles):
    if isinstance(node, dict):
        for k, v in node.items():
            walk(v, f"{path}.{k}", hits, needles)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", hits, needles)
    elif isinstance(node, str):
        for name, needle in needles.items():
            if needle and needle in node:
                hits.setdefault(name, []).append((path, node.count(needle)))


def summarize(path, needles):
    if not os.path.exists(path):
        return None
    with open(path) as fh:
        doc = json.load(fh)
    data = doc.get("data", doc)
    info = data.get("info", {})
    messages = data.get("messages", [])
    hits = {}
    walk(messages, "messages", hits, needles)
    return {
        "file": os.path.basename(path),
        "session_id": info.get("id"),
        "location": info.get("location"),
        "message_count": len(messages),
        "message_ids": [m.get("id") for m in messages],
        "message_types": [m.get("type") for m in messages],
        "hits": {k: v for k, v in hits.items()},
    }


def main():
    out, a, b, a2 = sys.argv[1:5]
    needles = {"source": a, "target": b, "collision": a2}

    print("=" * 72)
    print("gap2 analysis")
    print(f"source dir    : {a}")
    print(f"target dir    : {b}")
    print(f"collision dir : {a2}  (source dir is a string prefix of this path)")
    print("=" * 72)

    reports = {}
    for label, fname in [
        ("source export", "export-source.json"),
        ("target export (API import)", "export-target.json"),
        ("target export (crafted import)", "export-crafted-target.json"),
        ("source export after session.move", "export-after-move.json"),
    ]:
        rep = summarize(os.path.join(out, fname), needles)
        reports[label] = rep
        print(f"\n--- {label} ({fname}) ---")
        if rep is None:
            print("  MISSING (step did not produce this artifact)")
            continue
        print(f"  session id   : {rep['session_id']}")
        print(f"  location     : {json.dumps(rep['location'])}")
        print(f"  messages     : {rep['message_count']} types={rep['message_types']}")
        print(f"  message ids  : {rep['message_ids']}")
        for name in ("source", "target", "collision"):
            entries = rep["hits"].get(name, [])
            total = sum(c for _, c in entries)
            print(f"  occurrences of {name:9s}: {total}")
            for p, c in entries:
                print(f"      {p}  x{c}")

    print("\n" + "=" * 72)
    print("verdict inputs")
    print("=" * 72)
    src = reports["source export"]
    tgt = reports["target export (API import)"]
    if src and tgt:
        src_loc = (src["location"] or {}).get("directory")
        tgt_loc = (tgt["location"] or {}).get("directory")
        print(f"location remapped            : {src_loc} -> {tgt_loc}")
        print(f"message ids preserved        : {src['message_ids'] == tgt['message_ids']}")
        print(f"session id preserved         : {src['session_id'] == tgt['session_id']}")
        src_target_hits = len(src["hits"].get("target", []))
        tgt_target_hits = len(tgt["hits"].get("target", []))
        print(f"target-dir strings in source : {src_target_hits}")
        print(f"target-dir strings in target : {tgt_target_hits}")
        print(f"source-dir strings remaining in target export : "
              f"{sum(c for _, c in tgt['hits'].get('source', []))}")
        print(f"collision-dir strings in target export        : "
              f"{sum(c for _, c in tgt['hits'].get('collision', []))}")
    crafted = reports["target export (crafted import)"]
    if crafted:
        print("\ncrafted import (structured tool input/metadata + free text):")
        for name in ("source", "target", "collision"):
            entries = crafted["hits"].get(name, [])
            print(f"  {name:9s} occurrences: {sum(c for _, c in entries)}")
            for p, c in entries:
                print(f"      {p}  x{c}")

    # inbox / pending items
    inbox_path = os.path.join(out, "source-inbox.json")
    if os.path.exists(inbox_path):
        with open(inbox_path) as fh:
            inbox = json.load(fh).get("data", [])
        print(f"\nsource pending inbox items: {len(inbox)}")
        exported = json.load(open(os.path.join(out, "export-source.json")))["data"]["messages"]
        exported_ids = {m.get("id") for m in exported}
        for item in inbox:
            present = item.get("id") in exported_ids
            print(f"  inbox {item.get('id')} type={item.get('type')} "
                  f"present_in_export={present}")

    for extra in ("target-new-shell-pwd.json", "target-new-shell-stale-path.json"):
        p = os.path.join(out, extra)
        if os.path.exists(p) and os.path.getsize(p) > 0:
            try:
                msg = json.load(open(p))
            except json.JSONDecodeError:
                print(f"\n{extra}: not JSON: {open(p).read()[:200]!r}")
                continue
            print(f"\n{extra}: command={msg.get('command')!r} status={msg.get('status')} "
                  f"exit={msg.get('exit')} output={json.dumps(msg.get('output', {}).get('output'))[:160]}")


if __name__ == "__main__":
    main()
