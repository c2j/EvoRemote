#!/usr/bin/env python3
"""Full path-reference inventory for the gap 1d exports.

Usage:
  analyze_gap1d_paths.py --out-dir DIR --source-dir A --target-dir B
                         [--source-moved-dir A2] [--tsv FILE]

Reads export-source.json and export-target.json from --out-dir and inventories EVERY
path-like token in every string leaf of both exports (not a sample). Each occurrence is
written to a TSV row:

    side  class  role  field  token  abs_now  rel_in_target  rel_in_source  rel_in_source_moved

class
    abs-source / abs-target / abs-other   absolute paths (classified by which workspace)
    rel                                  relative path with a directory component
    rel-traversal                        relative path containing a `..` segment
    bare-file                            bare file name with a known extension
    url                                  http(s)/file URL (recorded, not treated as a path)

role
    location         info.location.directory, info.subpath
    tool-param       a tool input field (input.path, input.command, input.pattern, ...)
    embedded-content a path that is part of file content handed to a tool (input.content)
    tool-output      tool result text / metadata / title
    narrative        user or assistant message text
    reasoning        model reasoning text

The report then states what import did to each class: how many source occurrences survive
verbatim in the target export, which ones were rewritten, and which are gone. Resolution is
measured on the filesystem, so a reference that still resolves only because the source
workspace happens to be reachable on this host is visible as such.
"""
import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

EXTS = "md|json|txt|log|sh|py|yaml|yml|toml|cfg|csv|ts|js|ini"
URL_RE = re.compile(r"\b(?:https?|file)://[^\s\"'<>)]+")
# A segment may contain dots (hidden dirs, versioned names) but must not be `.` or `..`,
# otherwise a `../../..` traversal tail would be mis-read as an absolute path.
ABS_RE = re.compile(r"(?:/(?!\.\.?(?:/|$))[\w.\-]+){2,}")
REL_RE = re.compile(r"(?<![\w/])(?:[\w.\-]+/)+[\w.\-]+\.(?:" + EXTS + r")\b")
TRAV_RE = re.compile(r"(?<![\w/])(?:\.\./)+[\w./\-]*")
BARE_RE = re.compile(r"(?<![\w/.\-])[\w\-]+\.(?:" + EXTS + r")\b")


def forms(path):
    out = {path}
    if path.startswith("/tmp/"):
        out.add("/private" + path)
    if path.startswith("/private/tmp/"):
        out.add(path[len("/private"):])
    return out


def norm_field(json_path):
    return re.sub(r"\[\d+\]", "[]", json_path)


def role_of(field, part_type):
    if field.startswith("info.location") or field.startswith("info.subpath"):
        return "location"
    m = re.match(r"messages\[\]\.content\[\]\.state\.input\.(\w+)", field)
    if m:
        return "embedded-content" if m.group(1) == "content" else "tool-param"
    if re.match(r"messages\[\]\.content\[\]\.state\.(content|output|metadata|title)", field):
        return "tool-output"
    if re.match(r"messages\[\]\.content\[\]\.state\.", field):
        return "tool-output"
    if part_type == "reasoning":
        return "reasoning"
    return "narrative"


def field_label(field):
    if field.startswith("info.location.directory"):
        return "info.location.directory"
    if field.startswith("info.subpath"):
        return "info.subpath"
    if field.startswith("info."):
        return "info.other"
    m = re.match(r"messages\[\]\.content\[\]\.state\.input\.(\w+)", field)
    if m:
        return "tool.state.input." + m.group(1)
    if re.match(r"messages\[\]\.content\[\]\.state\.content\[\]\.text", field):
        return "tool.state.content.text"
    if re.match(r"messages\[\]\.content\[\]\.state\.output", field):
        return "tool.state.output"
    if re.match(r"messages\[\]\.content\[\]\.state\.metadata", field):
        return "tool.state.metadata.*"
    if re.match(r"messages\[\]\.content\[\]\.state\.title", field):
        return "tool.state.title"
    if re.match(r"messages\[\]\.content\[\]\.state\.", field):
        return "tool.state.other"
    if re.match(r"messages\[\]\.content\[\]\.text", field):
        return "message.text"
    if re.match(r"messages\[\]\.text", field):
        return "message.text"
    return field


def classify(token, src_forms, dst_forms):
    if token.startswith(("http://", "https://", "file://")):
        return "url"
    if token.startswith("/"):
        if any(f in token for f in src_forms):
            return "abs-source"
        if any(f in token for f in dst_forms):
            return "abs-target"
        return "abs-other"
    if token.startswith(".."):
        return "rel-traversal"
    if "/" in token:
        return "rel"
    return "bare-file"


def tokens_of(text):
    """Yield tokens in order, masking what has already been consumed.

    Traversal tokens are taken before absolute ones so that the `/tmp/...` tail of a
    `../../..` reference is not re-read as an absolute path.
    """
    rest = text
    for m in URL_RE.finditer(rest):
        yield m.group(0)
    rest = URL_RE.sub(" ", rest)
    for regex in (TRAV_RE, ABS_RE, REL_RE, BARE_RE):
        for m in regex.finditer(rest):
            yield m.group(0)
        rest = regex.sub(" ", rest)


def walk(node, path, part_type, out, src_forms, dst_forms):
    if isinstance(node, dict):
        pt = node.get("type") if isinstance(node.get("type"), str) else part_type
        for k, v in node.items():
            walk(v, f"{path}.{k}", pt, out, src_forms, dst_forms)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", part_type, out, src_forms, dst_forms)
    elif isinstance(node, str):
        field = norm_field(path)
        for token in tokens_of(node):
            out.append(
                {
                    "class": classify(token, src_forms, dst_forms),
                    "role": role_of(field, part_type),
                    "field": field_label(field),
                    "token": token,
                }
            )


def load(path):
    with open(path) as fh:
        doc = json.load(fh)
    return doc.get("data", doc)


def inventory(path, src_forms, dst_forms):
    data = load(path)
    refs = []
    walk(data.get("messages", []), "messages", None, refs, src_forms, dst_forms)
    walk(data.get("info", {}), "info", None, refs, src_forms, dst_forms)
    return data, refs


def split_inventory(path, src_forms, dst_forms, imported_count):
    """Target export split into the messages that came from the import and the rest.

    Comparing the source references against the WHOLE target export would let a token that a
    target-side message happens to repeat hide a rewrite inside the imported messages, so the
    verbatim-survival check uses the imported slice only.
    """
    data = load(path)
    messages = data.get("messages", [])
    imported, new = [], []
    walk(messages[:imported_count], "messages", None, imported, src_forms, dst_forms)
    walk(messages[imported_count:], "messages", None, new, src_forms, dst_forms)
    info_refs = []
    walk(data.get("info", {}), "info", None, info_refs, src_forms, dst_forms)
    return data, imported, new, info_refs


def resolve(token, src_dir, dst_dir, src_moved):
    """Return (abs_now, rel_in_target, rel_in_source, rel_in_source_moved) as yes/no/na."""
    if token.startswith(("http://", "https://", "file://")):
        return ("na", "na", "na", "na")
    if token.startswith("/"):
        exists = any(os.path.exists(f) for f in forms(token))
        return ("yes" if exists else "no", "na", "na", "na")
    in_target = os.path.exists(os.path.join(dst_dir, token))
    in_source = os.path.exists(os.path.join(src_dir, token))
    in_moved = os.path.exists(os.path.join(src_moved, token)) if src_moved else None
    return (
        "na",
        "yes" if in_target else "no",
        "yes" if in_source else "no",
        "na" if in_moved is None else ("yes" if in_moved else "no"),
    )


def summarise(label, info, messages, refs, say):
    say(f"\n--- {label} ---")
    say(f"  messages   : {len(messages)}")
    tools = Counter()
    for msg in messages:
        for part in msg.get("content", []) or []:
            if part.get("type") == "tool":
                tools[part.get("name") or "?"] += 1
    say(f"  tool calls : {dict(sorted(tools.items()))}")
    say(f"  references : {len(refs)} total  {dict(sorted(Counter(r['class'] for r in refs).items()))}")
    for cls in ("abs-source", "abs-target", "abs-other", "rel", "rel-traversal", "bare-file", "url"):
        sub = [r for r in refs if r["class"] == cls]
        if not sub:
            continue
        say(f"    {cls} ({len(sub)}):")
        for (role, field), count in sorted(Counter((r["role"], r["field"]) for r in sub).items()):
            say(f"        {role:17s} {field:32s} x{count}")


def session_header(label, info, say):
    say(f"\n--- {label} ---")
    say(f"  session id : {info.get('id')}")
    say(f"  location   : {json.dumps(info.get('location'))}")
    say(f"  subpath    : {info.get('subpath')}")
    say(f"  projectID  : {info.get('projectID')}")


def selftest():
    """Regression probes for the token classes.

    The round-3 analyzer counted `info.subpath` (`../../../../../tmp/...`) under abs-target
    because its absolute-path regex accepted `.` and `..` segments, so a traversal tail was
    re-read as an absolute path. These probes pin that classification and the masking order
    that makes it hold.
    """
    src, dst = forms("/tmp/evoremote-p0/gap1d/src-a"), forms("/tmp/evoremote-p0/gap1d/src-b")
    fails = []

    def check(name, got, want):
        if got != want:
            fails.append(f"{name}: got {got!r}, want {want!r}")

    traversal = "../../../../../tmp/evoremote-p0/gap1d/src-b"
    toks = list(tokens_of(f"subpath {traversal}"))
    check("traversal tokens", toks, [traversal])
    check("traversal class", classify(toks[0], src, dst), "rel-traversal")

    hidden = "/Users/x/.config/opencode/auth.json"
    toks = list(tokens_of(f"read {hidden} now"))
    check("hidden-segment tokens", toks, [hidden])
    check("hidden-segment class", classify(toks[0], src, dst), "abs-other")

    url = "https://opencode.ai/docs/config.json"
    toks = list(tokens_of(f"see {url} for details"))
    check("url tokens", toks, [url])
    check("url class", classify(toks[0], src, dst), "url")

    check("rel tokens", list(tokens_of("wrote docs/spec.md")), ["docs/spec.md"])
    check("rel class", classify("docs/spec.md", src, dst), "rel")
    check("bare tokens", list(tokens_of("touched handler.py")), ["handler.py"])
    check("bare class", classify("handler.py", src, dst), "bare-file")

    abs_src = "/private/tmp/evoremote-p0/gap1d/src-a/README.txt"
    toks = list(tokens_of(f"created {abs_src}"))
    check("absolute tokens (no bare tail)", toks, [abs_src])
    check("abs-source class", classify(toks[0], src, dst), "abs-source")
    check("tmp form is the same workspace",
          classify("/tmp/evoremote-p0/gap1d/src-a/docs/spec.md", src, dst), "abs-source")
    check("target class", classify("/tmp/evoremote-p0/gap1d/src-b/docs/spec.md", src, dst), "abs-target")

    # A traversal that is NOT at the start of the string must still be one token.
    toks = list(tokens_of(f"cd ../.. && ls {traversal}"))
    check("mid-text traversal tokens", toks, ["../..", traversal])

    for line in fails:
        print(f"FAIL {line}")
    print(f"selftest: {'PASS' if not fails else 'FAIL'} ({len(fails)} failure(s))")
    return 0 if not fails else 1


def main():
    if "--selftest" in sys.argv[1:]:
        return selftest()

    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--source-dir", required=True)
    ap.add_argument("--target-dir", required=True)
    ap.add_argument("--source-moved-dir")
    ap.add_argument("--imported-count", type=int, default=0,
                    help="how many leading target messages came from the import")
    ap.add_argument("--tsv")
    args = ap.parse_args()

    src_forms, dst_forms = forms(args.source_dir), forms(args.target_dir)
    src_path = os.path.join(args.out_dir, "export-source.json")
    dst_path = os.path.join(args.out_dir, "export-target.json")
    lines = []
    say = lines.append

    say("=" * 78)
    say("gap1d path-reference inventory (every occurrence, no sampling)")
    say(f"source dir        : {args.source_dir} (forms {sorted(src_forms)})")
    say(f"source moved dir  : {args.source_moved_dir or '(not moved)'}")
    say(f"target dir        : {args.target_dir} (forms {sorted(dst_forms)})")
    say(f"imported messages : first {args.imported_count} of the target export")
    say("=" * 78)

    if not (os.path.exists(src_path) and os.path.exists(dst_path)):
        say("MISSING export file(s); nothing to compare")
        print("\n".join(lines))
        return 1

    src_data = load(src_path)
    src_messages = src_data.get("messages", [])
    src_msg_refs, src_info_refs = [], []
    walk(src_messages, "messages", None, src_msg_refs, src_forms, dst_forms)
    walk(src_data.get("info", {}), "info", None, src_info_refs, src_forms, dst_forms)
    src_refs = src_msg_refs + src_info_refs

    dst_data, dst_imported, dst_new, dst_info = split_inventory(
        dst_path, src_forms, dst_forms, args.imported_count)
    dst_messages = dst_data.get("messages", [])
    imported_count = min(args.imported_count, len(dst_messages))

    session_header("source export", src_data.get("info", {}), say)
    summarise("source messages", src_data.get("info", {}), src_messages, src_msg_refs, say)
    summarise("source info", src_data.get("info", {}), [], src_info_refs, say)
    session_header("target export", dst_data.get("info", {}), say)
    summarise("target messages imported from source", dst_data.get("info", {}),
              dst_messages[:imported_count], dst_imported, say)
    summarise("target messages produced after the import", dst_data.get("info", {}),
              dst_messages[imported_count:], dst_new, say)
    summarise("target info", dst_data.get("info", {}), [], dst_info, say)

    # ---- per-occurrence TSV --------------------------------------------------------
    tsv_path = args.tsv or os.path.join(args.out_dir, "path-inventory.tsv")
    with open(tsv_path, "w") as fh:
        fh.write("side\tclass\trole\tfield\ttoken\tabs_now\trel_in_target\trel_in_source\trel_in_source_moved\n")
        for side, refs in (("source", src_refs), ("target-imported", dst_imported),
                           ("target-new", dst_new), ("target-info", dst_info)):
            for r in refs:
                a, t, s, m = resolve(r["token"], args.source_dir, args.target_dir, args.source_moved_dir)
                fh.write(
                    "\t".join([side, r["class"], r["role"], r["field"], r["token"], a, t, s, m]) + "\n"
                )
    say(f"\nper-occurrence rows written to {tsv_path}")

    # ---- import behaviour ----------------------------------------------------------
    say("\n" + "=" * 78)
    say("what import did to each reference class")
    say("=" * 78)

    src_ids = [m.get("id") for m in src_messages]
    dst_ids = [m.get("id") for m in dst_messages]
    kept_ids = [i for i in src_ids if i in set(dst_ids)]
    say(f"source messages                  : {len(src_ids)}")
    say(f"target messages                  : {len(dst_ids)} (imported {imported_count}, new {len(dst_ids) - imported_count})")
    say(f"source ids kept in target        : {len(kept_ids)}/{len(src_ids)}")

    # Verbatim survival is measured against the IMPORTED slice only; a token repeated by a
    # target-side message must not be able to hide a rewrite inside the imported messages.
    src_key = Counter((r["class"], r["role"], r["field"], r["token"]) for r in src_msg_refs)
    imp_key = Counter((r["class"], r["role"], r["field"], r["token"]) for r in dst_imported)
    survived = sum(min(n, imp_key.get(k, 0)) for k, n in src_key.items())
    lost = sum(max(0, n - imp_key.get(k, 0)) for k, n in src_key.items())
    say(f"source message references surviving verbatim in the imported messages : "
        f"{survived}/{sum(src_key.values())}")
    say(f"source message references not found verbatim in the imported messages : {lost}")
    for k, n in sorted(src_key.items()):
        if n > imp_key.get(k, 0):
            say(f"    lost x{n - imp_key.get(k, 0)}  {k[0]:14s} {k[1]:17s} {k[2]:28s} {k[3]}")
    say(f"source info references (compared field by field below) : {len(src_info_refs)}")

    say(f"target-side new message references (produced after the import) : {len(dst_new)}")

    loc_src = (src_data.get("info", {}).get("location") or {}).get("directory")
    loc_dst = (dst_data.get("info", {}).get("location") or {}).get("directory")
    say(f"info.location.directory         : {loc_src} -> {loc_dst} "
        f"({'REWRITTEN' if loc_src != loc_dst else 'unchanged'})")
    say(f"info.projectID                  : {src_data.get('info', {}).get('projectID')} -> "
        f"{dst_data.get('info', {}).get('projectID')} "
        f"({'REPLACED' if src_data.get('info', {}).get('projectID') != dst_data.get('info', {}).get('projectID') else 'unchanged'})")
    say(f"info.subpath                    : {src_data.get('info', {}).get('subpath')} -> "
        f"{dst_data.get('info', {}).get('subpath')}")

    # ---- resolution ----------------------------------------------------------------
    say("\n" + "=" * 78)
    say("resolution of every distinct source token (measured on the filesystem)")
    say("=" * 78)
    say(f"{'class':14s} {'token':52s} {'abs':4s} {'tgt':4s} {'src':4s} {'moved':5s} fields")
    distinct = defaultdict(set)
    for r in src_refs:
        distinct[r["token"]].add(r["field"])
    for token in sorted(distinct, key=lambda t: (classify(t, src_forms, dst_forms), t)):
        cls = classify(token, src_forms, dst_forms)
        a, t, s, m = resolve(token, args.source_dir, args.target_dir, args.source_moved_dir)
        say(f"{cls:14s} {token[:52]:52s} {a:4s} {t:4s} {s:4s} {m:5s} {', '.join(sorted(distinct[token]))}")

    # ---- tool-state token survival --------------------------------------------------
    tool_roles = ("tool-param", "embedded-content", "tool-output")
    src_tool = Counter(r["token"] for r in src_msg_refs if r["role"] in tool_roles)
    imp_tool = Counter(r["token"] for r in dst_imported if r["role"] in tool_roles)
    missing_tool = sorted(t for t in src_tool if imp_tool.get(t, 0) < src_tool[t])
    say("\n" + "=" * 78)
    say("tool-state tokens (param / embedded content / output), imported slice only")
    say("=" * 78)
    say(f"distinct source tool-state tokens : {len(src_tool)}")
    say(f"missing or reduced after import   : {len(missing_tool)}")
    for t in missing_tool:
        say(f"    {t}  (source x{src_tool[t]}, imported x{imp_tool.get(t, 0)})")

    text = "\n".join(lines)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
