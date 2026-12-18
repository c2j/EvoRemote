#!/usr/bin/env python3
"""Path-reference inventory for the gap 1 rich-session exports.

Usage: analyze_gap1c_paths.py <out-dir> <source-dir> <target-dir>

Reads export-source.json and export-target.json from <out-dir> and inventories every
path-like token that appears in any string leaf of the export:

  abs-source  absolute path under the source working directory
  abs-target  absolute path under the target working directory
  abs-other   any other absolute path
  rel         relative path with a directory component (e.g. notes/alpha.md)
  bare-file   bare file name with a known extension (e.g. gamma.txt)

Each reference is also labelled with the export field it lives in (tool state input,
tool output, tool metadata, assistant/user text, reasoning, session location, ...), so
"which kinds of references exist" and "what import did to each kind" can be read off
directly instead of inferred from a total count.
"""
import json
import os
import re
import sys
from collections import Counter, defaultdict

ABS_RE = re.compile(r"(?:/[\w.\-]+){2,}")
REL_RE = re.compile(r"(?<![\w/])(?:[\w.\-]+/)+[\w.\-]+\.(?:md|json|txt|log|sh|py|yaml|yml)\b")
BARE_RE = re.compile(r"(?<![\w/.\-])[\w\-]+\.(?:md|json|txt|log|sh|py|yaml|yml)\b")


def forms(path):
    out = {path}
    if path.startswith("/tmp/"):
        out.add("/private" + path)
    return out


def field_of(json_path, part_type):
    p = re.sub(r"\[\d+\]", "[]", json_path)
    if p.startswith("info.location.directory"):
        return "info.location.directory"
    if p.startswith("info.subpath"):
        return "info.subpath"
    if p.startswith("info."):
        return "info.other"
    m = re.match(r"messages\[\]\.content\[\]\.state\.input\.(\w+)", p)
    if m:
        return "tool.state.input." + m.group(1)
    if re.match(r"messages\[\]\.content\[\]\.state\.content\[\]\.text", p):
        return "tool.state.content.text"
    if re.match(r"messages\[\]\.content\[\]\.state\.output", p):
        return "tool.state.output"
    if re.match(r"messages\[\]\.content\[\]\.state\.metadata\.", p):
        return "tool.state.metadata.*"
    if re.match(r"messages\[\]\.content\[\]\.state\.title", p):
        return "tool.state.title"
    if re.match(r"messages\[\]\.content\[\]\.state\.", p):
        return "tool.state.other"
    if re.match(r"messages\[\]\.content\[\]\.text", p):
        return "reasoning.text" if part_type == "reasoning" else "message.text"
    return p


def classify(token, src_forms, dst_forms):
    if token.startswith("/"):
        if any(f in token for f in src_forms):
            return "abs-source"
        if any(f in token for f in dst_forms):
            return "abs-target"
        return "abs-other"
    if "/" in token:
        return "rel"
    return "bare-file"


def walk(node, path, part_type, refs, src_forms, dst_forms):
    if isinstance(node, dict):
        pt = node.get("type", part_type) if isinstance(node.get("type"), str) else part_type
        for k, v in node.items():
            walk(v, f"{path}.{k}", pt, refs, src_forms, dst_forms)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", part_type, refs, src_forms, dst_forms)
    elif isinstance(node, str):
        rest = node
        for regex, mask in ((ABS_RE, " "), (REL_RE, " "), (BARE_RE, " ")):
            for m in regex.finditer(rest):
                token = m.group(0)
                refs.append((classify(token, src_forms, dst_forms), field_of(path, part_type), token))
            rest = regex.sub(mask, rest)


def load(path):
    with open(path) as fh:
        doc = json.load(fh)
    data = doc.get("data", doc)
    return data


def inventory(path, src_forms, dst_forms):
    data = load(path)
    refs = []
    walk(data.get("messages", []), "messages", None, refs, src_forms, dst_forms)
    walk(data.get("info", {}), "info", None, refs, src_forms, dst_forms)
    return data, refs


def report(label, data, refs):
    print(f"\n--- {label} ---")
    info = data.get("info", {})
    print(f"  session id : {info.get('id')}")
    print(f"  location   : {json.dumps(info.get('location'))}")
    print(f"  subpath    : {info.get('subpath')}")
    print(f"  messages   : {len(data.get('messages', []))}")
    tools = Counter()
    for msg in data.get("messages", []):
        for part in msg.get("content", []) or []:
            if part.get("type") == "tool":
                tools[part.get("name") or "?"] += 1
    print(f"  tool calls : {dict(sorted(tools.items()))}")

    by_class = Counter(c for c, _, _ in refs)
    print(f"  references : {len(refs)} total  {dict(sorted(by_class.items()))}")
    for cls in ("abs-source", "abs-target", "abs-other", "rel", "bare-file"):
        sub = [(f, t) for c, f, t in refs if c == cls]
        if not sub:
            continue
        print(f"    {cls} ({len(sub)}):")
        for field, count in sorted(Counter(f for f, _ in sub).items()):
            print(f"        {field:32s} x{count}")
    return refs


def main():
    out, src_dir, dst_dir = sys.argv[1:4]
    src_forms, dst_forms = forms(src_dir), forms(dst_dir)

    print("=" * 72)
    print("gap1c path-reference inventory")
    print(f"source dir : {src_dir}  (forms: {sorted(src_forms)})")
    print(f"target dir : {dst_dir}  (forms: {sorted(dst_forms)})")
    print("=" * 72)

    src_path = os.path.join(out, "export-source.json")
    dst_path = os.path.join(out, "export-target.json")
    if not (os.path.exists(src_path) and os.path.exists(dst_path)):
        print("MISSING export file(s); nothing to compare")
        return

    src_data, src_refs = inventory(src_path, src_forms, dst_forms)
    dst_data, dst_refs = inventory(dst_path, src_forms, dst_forms)
    report("source export", src_data, src_refs)
    report("target export", dst_data, dst_refs)

    print("\n" + "=" * 72)
    print("import behaviour per reference class")
    print("=" * 72)

    src_ids = [m.get("id") for m in src_data.get("messages", [])]
    dst_ids = [m.get("id") for m in dst_data.get("messages", [])]
    preserved = [i for i in src_ids if i in dst_ids]
    print(f"source messages            : {len(src_ids)}")
    print(f"target messages            : {len(dst_ids)}")
    print(f"source ids kept in target  : {len(preserved)}/{len(src_ids)}")

    src_pairs = Counter((c, f, t) for c, f, t in src_refs)
    dst_pairs = Counter((c, f, t) for c, f, t in dst_refs)
    kept = sum(min(n, dst_pairs.get(k, 0)) for k, n in src_pairs.items())
    dropped = sum(max(0, n - dst_pairs.get(k, 0)) for k, n in src_pairs.items())
    print(f"source references surviving verbatim in target : {kept}/{sum(src_pairs.values())}")
    print(f"source references not found verbatim in target : {dropped}")
    if dropped:
        for k, n in src_pairs.items():
            if n > dst_pairs.get(k, 0):
                print(f"    lost {k}  (source x{n}, target x{dst_pairs.get(k, 0)})")

    src_tool = {t for c, f, t in src_refs if f.startswith("tool.")}
    dst_tool = {t for c, f, t in dst_refs if f.startswith("tool.")}
    lost_tool = sorted(src_tool - dst_tool)
    new_tool = sorted(dst_tool - src_tool)
    print(f"source tool-state tokens missing in target           : {len(lost_tool)}")
    for t in lost_tool:
        print(f"    lost {t}")
    print(f"new target-side tool-state tokens (target runs)      : {len(new_tool)}")
    for t in new_tool[:20]:
        print(f"    new  {t}")

    loc_src = (src_data.get("info", {}).get("location") or {}).get("directory")
    loc_dst = (dst_data.get("info", {}).get("location") or {}).get("directory")
    print(f"info.location.directory   : {loc_src} -> {loc_dst}")
    print(f"info.projectID            : {src_data.get('info', {}).get('projectID')} -> "
          f"{dst_data.get('info', {}).get('projectID')}")

    rel_tokens = sorted({t for c, f, t in src_refs if c == "rel"})
    print(f"\nrelative references carried in tool state/text: {len(rel_tokens)}")
    for t in rel_tokens:
        fields = sorted({f for c, f, tt in src_refs if c == "rel" and tt == t})
        print(f"    {t:24s} in {', '.join(fields)}")


if __name__ == "__main__":
    main()
