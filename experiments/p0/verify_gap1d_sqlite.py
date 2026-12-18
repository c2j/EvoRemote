#!/usr/bin/env python3
"""Route 4 persistence check: message integrity read straight out of the SQLite schema.

Usage:
  verify_gap1d_sqlite.py <opencode.db> <export.json> <session-id> [--imported-ids FILE]
                         [--json-out FILE]

The CLI / HTTP API routes answer "can a fresh process see the session". This one answers a
different question: does the database hold exactly the messages the export claims, with the
same content, and is the row graph consistent.

Two storage shapes are reconstructed and compared against the export:

  * imported messages keep their parts inline in `session_message.data.content` and have no
    `session_part` rows;
  * locally created messages have an empty `session_message.data.content` and their parts in
    `session_part` rows, ordered by `ordinal`.

A message is rebuilt as {id, type} + data, with content taken from the part rows when the
message has any, then compared to the exported message as canonical JSON. Anything that is
not a strict match is listed, never summarised away.
"""
import argparse
import json
import os
import sqlite3
import subprocess
import sys
import tempfile


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def load_export(path):
    with open(path) as fh:
        doc = json.load(fh)
    return doc.get("data", doc)


def diff_paths(a, b, prefix=""):
    """Yield dotted paths where two JSON values differ (bounded depth by construction)."""
    if type(a) is not type(b):
        yield f"{prefix} (type {type(a).__name__} vs {type(b).__name__})"
        return
    if isinstance(a, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a:
                yield f"{prefix}.{key} (only in export)"
            elif key not in b:
                yield f"{prefix}.{key} (only in db)"
            else:
                yield from diff_paths(a[key], b[key], f"{prefix}.{key}")
    elif isinstance(a, list):
        if len(a) != len(b):
            yield f"{prefix} (len {len(a)} vs {len(b)})"
        for i, (x, y) in enumerate(zip(a, b)):
            yield from diff_paths(x, y, f"{prefix}[{i}]")
    elif a != b:
        yield f"{prefix} (value differs)"


SELFTEST_SCHEMA = """
create table session_v2 (id text primary key, project_id text, directory text, path text,
                         version text, model text, agent text, title text, time_created integer);
create table session_message (id text primary key, session_id text, type text, seq integer,
                              time_created integer, data text);
create table session_part (message_id text, session_id text, ordinal integer, type text, data text);
"""


def _selftest_fixture(tmp, name, local_parts=None, orphan=False, both_shapes=False):
    """Build a throwaway db + matching export; return (db_path, export_path, session_id)."""
    db = os.path.join(tmp, name + ".db")
    exp = os.path.join(tmp, name + ".json")
    sid = "ses_selftest"
    if local_parts is None:
        local_parts = [(0, {"type": "text", "text": "hello"}),
                       (1, {"type": "tool", "name": "read", "state": {"status": "completed"}})]

    con = sqlite3.connect(db)
    con.executescript(SELFTEST_SCHEMA)
    con.execute("insert into session_v2 (id, project_id, directory, version, title, time_created)"
                " values (?,?,?,?,?,?)", (sid, "p1", "/tmp/x", "2.5.1", "selftest", 1))

    exported = []

    def add_message(mid, mtype, data, parts=()):
        con.execute("insert into session_message (id, session_id, type, seq, time_created, data)"
                    " values (?,?,?,?,?,?)", (mid, sid, mtype, len(exported) + 1, 1, json.dumps(data)))
        for ordinal, part in parts:
            con.execute("insert into session_part (message_id, session_id, ordinal, type, data)"
                        " values (?,?,?,?,?)", (mid, sid, ordinal, part["type"], json.dumps(part)))
        msg = {"id": mid, "type": mtype}
        msg.update(data)
        if parts:
            msg["content"] = [p for _, p in sorted(parts, key=lambda t: t[0])]
        exported.append(msg)

    # imported shape: content inline in session_message.data, no part rows
    add_message("msg_imported", "assistant",
                {"role": "assistant", "content": [{"type": "text", "text": "imported"}]},
                parts=[(0, {"type": "text", "text": "imported"})] if both_shapes else ())
    # locally created shape: empty content in data, parts in session_part
    add_message("msg_local", "assistant", {"role": "assistant", "content": []}, parts=local_parts)
    # no content key at all (what an exported user message looks like)
    add_message("msg_user", "user", {"role": "user"})

    if orphan:
        con.execute("insert into session_part (message_id, session_id, ordinal, type, data)"
                    " values (?,?,?,?,?)", ("msg_ghost", sid, 0, "text", json.dumps({"type": "text"})))
    con.commit()
    con.close()

    with open(exp, "w") as fh:
        json.dump({"messages": exported}, fh)
    return db, exp, sid, exported


def selftest():
    """Regression probes for the reconstruction rules.

    Two rules are pinned here, each with a mutation that must make the verdict FAIL:
      * a message with neither inline content nor part rows must be rebuilt WITHOUT a
        `content` key (an earlier version injected `content: []` and reported a spurious
        difference against an exported user message that has no content key);
      * the diff labels must point at the side that actually has the extra key.
    """
    fails = []

    def check(name, cond, detail=""):
        if not cond:
            fails.append(f"{name}{(': ' + detail) if detail else ''}")

    def run(db, exp, sid):
        proc = subprocess.run([sys.executable, os.path.abspath(__file__), db, exp, sid],
                              capture_output=True, text=True)
        return proc.returncode, proc.stdout

    with tempfile.TemporaryDirectory() as tmp:
        db, exp, sid, exported = _selftest_fixture(tmp, "baseline")
        code, out = run(db, exp, sid)
        check("baseline verdict", code == 0 and "VERDICT: PASS" in out, out)
        check("baseline identity count", "messages identical to export (canonical json) : 3/3" in out, out)

        # a rewritten value in the export must be detected
        mutated = json.loads(json.dumps(exported))
        mutated[1]["content"][0]["text"] = "tampered"
        with open(exp, "w") as fh:
            json.dump({"messages": mutated}, fh)
        code, out = run(db, exp, sid)
        check("tampered value detected", code == 1 and "differ from the export" in out, out)

        # an export that claims a content key the db does not have must FAIL: this is what
        # the removed injection would have masked in the other direction.
        mutated = json.loads(json.dumps(exported))
        mutated[2]["content"] = []
        with open(exp, "w") as fh:
            json.dump({"messages": mutated}, fh)
        code, out = run(db, exp, sid)
        check("extra key in export detected", code == 1 and "differ from the export" in out, out)

        # a message missing from the export must FAIL
        with open(exp, "w") as fh:
            json.dump({"messages": exported[:2]}, fh)
        code, out = run(db, exp, sid)
        check("missing message detected", code == 1 and "absent from export" in out, out)

        db, exp, sid, _ = _selftest_fixture(tmp, "orphan", orphan=True)
        code, out = run(db, exp, sid)
        check("orphan part row detected", code == 1 and "orphan part row" in out, out)

        db, exp, sid, _ = _selftest_fixture(
            tmp, "ordinals",
            local_parts=[(0, {"type": "text", "text": "hello"}),
                         (2, {"type": "tool", "name": "read", "state": {"status": "completed"}})])
        code, out = run(db, exp, sid)
        check("non-contiguous ordinals detected", code == 1 and "non-contiguous part ordinals" in out, out)

        db, exp, sid, _ = _selftest_fixture(tmp, "both", both_shapes=True)
        code, out = run(db, exp, sid)
        check("double-stored content detected", code == 1 and "store content twice" in out, out)

    for line in fails:
        print(f"FAIL {line}")
    print(f"selftest: {'PASS' if not fails else 'FAIL'} ({len(fails)} failure(s))")
    return 0 if not fails else 1


def main():
    if "--selftest" in sys.argv[1:]:
        return selftest()

    ap = argparse.ArgumentParser()
    ap.add_argument("db")
    ap.add_argument("export")
    ap.add_argument("session_id")
    ap.add_argument("--imported-ids", help="file with one message id per line (ids that came from the import)")
    ap.add_argument("--json-out")
    args = ap.parse_args()

    imported_ids = set()
    if args.imported_ids:
        with open(args.imported_ids) as fh:
            imported_ids = {line.strip() for line in fh if line.strip()}

    export = load_export(args.export)
    exp_messages = export.get("messages", [])
    exp_by_id = {m.get("id"): m for m in exp_messages}

    con = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()

    out = []
    verdict_fail = []

    def say(line=""):
        out.append(line)

    say("=" * 72)
    say("route 4: sqlite schema-level message integrity")
    say(f"db         : {args.db}")
    say(f"export     : {args.export}")
    say(f"session id : {args.session_id}")
    say("=" * 72)

    # ---- session row ---------------------------------------------------------------
    row = cur.execute("select * from session_v2 where id = ?", (args.session_id,)).fetchone()
    if row is None:
        say("session row          : MISSING")
        verdict_fail.append("session row missing")
    else:
        keys = row.keys()
        say("session row          : present")
        for col in ("project_id", "directory", "path", "version", "model", "agent", "title"):
            if col in keys:
                say(f"  {col:18s}: {row[col]}")
        if "time_created" in keys:
            say(f"  {'time_created':18s}: {row['time_created']}")

    # ---- message rows --------------------------------------------------------------
    rows = cur.execute(
        "select id, type, seq, time_created, data from session_message where session_id = ? order by seq, id",
        (args.session_id,),
    ).fetchall()
    db_ids = [r["id"] for r in rows]
    say(f"export messages      : {len(exp_messages)}")
    say(f"db message rows      : {len(rows)}")

    only_export = [i for i in exp_by_id if i not in set(db_ids)]
    only_db = [i for i in db_ids if i not in exp_by_id]
    say(f"ids only in export   : {len(only_export)} {only_export[:5]}")
    say(f"ids only in db       : {len(only_db)} {only_db[:5]}")
    if only_export:
        verdict_fail.append(f"{len(only_export)} exported message(s) absent from db")
    if only_db:
        verdict_fail.append(f"{len(only_db)} db message(s) absent from export")

    seqs = [r["seq"] for r in rows]
    gaps = sum(1 for a, b in zip(seqs, seqs[1:]) if b - a > 1)
    say(f"seq range            : {seqs[0] if seqs else '-'}..{seqs[-1] if seqs else '-'} "
        f"(unique={len(set(seqs)) == len(seqs)}, gaps={gaps}; informational, seq is not required to be dense)")

    # ---- parts ---------------------------------------------------------------------
    parts = cur.execute(
        "select message_id, session_id, ordinal, type, data from session_part "
        "where session_id = ? order by message_id, ordinal",
        (args.session_id,),
    ).fetchall()
    parts_by_msg = {}
    for p in parts:
        parts_by_msg.setdefault(p["message_id"], []).append(p)

    orphan_parts = cur.execute(
        "select count(*) from session_part p left join session_message m on m.id = p.message_id "
        "where p.session_id = ? and m.id is null",
        (args.session_id,),
    ).fetchone()[0]
    foreign_parts = cur.execute(
        "select count(*) from session_part where session_id = ? and message_id not in "
        "(select id from session_message where session_id = ?)",
        (args.session_id, args.session_id),
    ).fetchone()[0]
    say(f"part rows            : {len(parts)} across {len(parts_by_msg)} message(s)")
    say(f"orphan part rows     : {orphan_parts}")
    say(f"part rows w/ foreign session_id : {foreign_parts}")
    if orphan_parts:
        verdict_fail.append(f"{orphan_parts} orphan part row(s)")
    if foreign_parts:
        verdict_fail.append(f"{foreign_parts} part row(s) with a mismatched session_id")

    ordinal_problems = []
    for mid, plist in parts_by_msg.items():
        ordinals = [p["ordinal"] for p in plist]
        if ordinals != list(range(len(ordinals))):
            ordinal_problems.append((mid, ordinals))
    say(f"messages with non-contiguous ordinals : {len(ordinal_problems)}")
    for mid, ordinals in ordinal_problems[:5]:
        say(f"    {mid}: {ordinals}")
    if ordinal_problems:
        verdict_fail.append(f"{len(ordinal_problems)} message(s) with non-contiguous part ordinals")

    # ---- per-message reconstruction and comparison ---------------------------------
    identical = 0
    differing = []
    both_shapes = []
    imported_with_parts = 0
    new_without_parts = 0
    for r in rows:
        mid = r["id"]
        data = json.loads(r["data"])
        msg = {"id": mid, "type": r["type"]}
        msg.update(data)
        plist = parts_by_msg.get(mid, [])
        inline = data.get("content")
        if plist and inline:
            both_shapes.append(mid)
        if plist:
            msg["content"] = [json.loads(p["data"]) for p in plist]

        if imported_ids:
            if mid in imported_ids and plist:
                imported_with_parts += 1
            if mid not in imported_ids and not plist and r["type"] == "assistant":
                new_without_parts += 1

        exp = exp_by_id.get(mid)
        if exp is None:
            continue
        if canonical(msg) == canonical(exp):
            identical += 1
        else:
            differing.append((mid, list(diff_paths(msg, exp))[:6]))

    say(f"messages identical to export (canonical json) : {identical}/{len(exp_by_id)}")
    for mid, paths in differing[:10]:
        say(f"    {mid}: {'; '.join(paths)}")
    if len(differing) > 10:
        say(f"    ... and {len(differing) - 10} more")
    if differing:
        verdict_fail.append(f"{len(differing)} message(s) differ from the export")

    say(f"messages with BOTH inline content and part rows : {len(both_shapes)} {both_shapes[:5]}")
    if both_shapes:
        verdict_fail.append(f"{len(both_shapes)} message(s) store content twice")

    if imported_ids:
        say(f"imported ids        : {len(imported_ids)}")
        say(f"imported messages that also have part rows : {imported_with_parts}")
        say(f"new assistant messages without part rows   : {new_without_parts}")
        imp = [r for r in rows if r["id"] in imported_ids]
        imp_inline = sum(1 for r in imp if json.loads(r["data"]).get("content"))
        say(f"imported messages with inline content      : {imp_inline}/{len(imp)}")

    # ---- order ---------------------------------------------------------------------
    exp_order = [m.get("id") for m in exp_messages]
    db_order = [i for i in db_ids if i in exp_by_id]
    say(f"db order == export order : {'yes' if db_order == exp_order else 'no'}")
    if db_order != exp_order:
        verdict_fail.append("db row order differs from export order")

    say("")
    say(f"VERDICT: {'PASS' if not verdict_fail else 'FAIL'}")
    for reason in verdict_fail:
        say(f"  - {reason}")

    text = "\n".join(out)
    print(text)
    if args.json_out:
        with open(args.json_out, "w") as fh:
            json.dump(
                {
                    "session_id": args.session_id,
                    "export_messages": len(exp_messages),
                    "db_messages": len(rows),
                    "identical": identical,
                    "differing": differing,
                    "part_rows": len(parts),
                    "orphan_parts": orphan_parts,
                    "verdict": "PASS" if not verdict_fail else "FAIL",
                    "failures": verdict_fail,
                },
                fh,
                indent=2,
            )
    return 0 if not verdict_fail else 1


if __name__ == "__main__":
    sys.exit(main())
