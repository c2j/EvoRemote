#!/usr/bin/env python3
"""Summarise the gap 4 container artifacts.

Usage: analyze_gap4.py <out-dir> <source-dir> <source-session-id>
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


def parse_lenient(path):
    """The inner script appends an exit-code line after the JSON body."""
    text = read(path)
    if not text.strip():
        return None, text
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{") or line.startswith("["):
            try:
                return json.loads(line), text
            except json.JSONDecodeError:
                continue
    try:
        return json.loads(text), text
    except json.JSONDecodeError:
        return None, text


def exit_line(text):
    for line in text.splitlines():
        if "exit=" in line:
            return line.strip()
    return "(no exit line)"


def shell_summary(path):
    doc, text = parse_lenient(path)
    if doc is None:
        return f"unparsed ({exit_line(text)}): {text.strip()[:200]}"
    data = doc.get("data", doc)
    if isinstance(data, dict):
        outp = (data.get("output") or {}).get("output")
        return (f"status={data.get('status')} exit={data.get('exit')} "
                f"command={(data.get('command') or '')[:60]!r} output={outp!r}")
    return json.dumps(data)[:200]


def main():
    out, src_dir, sid = sys.argv[1:4]

    print("=" * 72)
    print("gap4 analysis — target import and continued work in a pinned Linux image")
    print("=" * 72)

    print("\n--- docker preflight ---")
    print(read(os.path.join(out, "docker-preflight.txt")).strip() or "(missing)")
    print("\n--- network modes (what each phase could reach) ---")
    print(read(os.path.join(out, "network-modes.txt")).strip() or "(missing)")

    print("\n--- image pin ---")
    print(read(os.path.join(out, "image-pin.txt")).strip() or "(missing)")
    print("\n--- agent tarball integrity ---")
    print(read(os.path.join(out, "tarball-integrity.txt")).strip() or "(missing)")

    blocked = os.path.join(out, "BLOCKED.md")
    if os.path.exists(blocked):
        print("\n--- BLOCKED ---")
        print(read(blocked))

    src_export, _ = parse_lenient(os.path.join(out, "export-source.json"))
    src_ids = []
    if src_export:
        src_ids = [m.get("id") for m in src_export.get("data", src_export).get("messages", [])]

    for phase in ("phase1", "phase2"):
        pdir = os.path.join(out, phase)
        print("\n" + "=" * 72)
        print(f"--- {phase} ---")
        if not os.path.isdir(pdir):
            print("(missing)")
            continue

        print("\n[agent extraction]")
        print(read(os.path.join(pdir, f"{phase}-extract.txt")).strip()[:900] or "(missing)")

        print("\n[platform]")
        print(read(os.path.join(pdir, f"{phase}-platform.txt")).strip()[:1800] or "(missing)")

        print("\n[docker run]")
        print(read(os.path.join(pdir, "docker-run.txt")).strip()[:600] or "(missing)")

        print("\n[CLI import + service session list]")
        print(read(os.path.join(pdir, f"{phase}-cli-import.txt")).strip()[:1200] or "(missing)")

        doc, text = parse_lenient(os.path.join(pdir, f"{phase}-api-session-list.json"))
        print("\n[API session list]")
        if doc:
            data = doc.get("data", doc)
            if isinstance(data, list):
                print(f"{len(data)} sessions")
                for s in data[:5]:
                    print("  " + json.dumps({k: s.get(k) for k in ("id", "title", "location", "subpath")})[:260])
            else:
                print(json.dumps(data)[:300])
        else:
            print(f"unparsed ({exit_line(text)}): {text.strip()[:300]}")

        doc, text = parse_lenient(os.path.join(pdir, f"{phase}-api-export.json"))
        print("\n[API export of imported session]")
        if doc:
            data = doc.get("data", doc)
            info = data.get("info", {})
            msgs = data.get("messages", [])
            print(f"session id : {info.get('id')} (source {sid})")
            print(f"location   : {json.dumps(info.get('location'))}")
            print(f"messages   : {len(msgs)}")
            print(f"message ids match source: {src_ids == [m.get('id') for m in msgs] if src_ids else 'unknown'}")
            blob = json.dumps(msgs)
            print(f"source-dir strings still present: {blob.count(src_dir)}")
            print(f"target /workspace strings present: {blob.count('/workspace')}")
            for m in msgs:
                if m.get("type") == "shell":
                    print("   " + json.dumps({k: m.get(k) for k in ("id", "status", "command")})[:200])
        else:
            print(f"unparsed ({exit_line(text)}): {text.strip()[:300]}")

        print("\n[CLI export shape of the imported session]")
        cli_text = read(os.path.join(pdir, f"{phase}-cli-export.json"))
        first = cli_text.strip().splitlines()[0] if cli_text.strip() else ""
        print(f"  first 160 chars: {first[:160]!r}")
        envelope = '{"data"'
        print("  wrapped in data envelope: " + str(first.lstrip().startswith(envelope)))

        doc, text = parse_lenient(os.path.join(pdir, f"{phase}-api-messages.json"))
        print("\n[messages after continued work (imported first, then new)]")
        if doc:
            for m in doc.get("data", doc if isinstance(doc, list) else []):
                if m.get("type") != "shell":
                    continue
                outp = (m.get("output") or {}).get("output")
                print("  " + json.dumps({
                    "command": m.get("command"), "status": m.get("status"),
                    "exit": m.get("exit"), "output": outp,
                })[:300])
        else:
            print(f"unparsed: {text.strip()[:200]}")

        print("\n[POST /api/session/{id}/shell responses]")
        print("  session.shell answers 204 with an empty body; the outcomes are read from")
        print("  the message list above. Raw responses:")
        for label, fname in (("pwd", f"{phase}-shell-pwd.json"),
                             ("relative file", f"{phase}-shell-relative.json"),
                             ("stale source path", f"{phase}-shell-stale-path.json")):
            print(f"  {label:18s}: {read(os.path.join(pdir, fname)).strip()[:120]!r}")

        print("\n[state tree / permissions]")
        print(read(os.path.join(pdir, f"{phase}-state-tree.txt")).strip()[:1500] or "(missing)")

        print("\n[agent log tail]")
        print("\n".join(read(os.path.join(pdir, f"{phase}-agent-log.txt")).splitlines()[-25:]) or "(missing)")

        print("\n[native helper / downloads]")
        print(read(os.path.join(pdir, f"{phase}-native.txt")).strip()[:900] or "(missing)")


if __name__ == "__main__":
    main()
