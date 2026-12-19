import errno, fcntl, os, subprocess, sys, threading, time
base = sys.argv[1]

def fstype(path):
    try:
        return subprocess.check_output(["stat", "-f", "-c", "%T", path], text=True).strip()
    except Exception as e:
        return f"unknown({e})"

print(f"base={base}")
print(f"fstype={fstype(base)}")
st = os.statvfs(base)
print(f"fs_bsize={st.f_bsize} fs_namemax={st.f_namemax}")

# device / inode basics + hard links
f = os.path.join(base, "basic")
open(f, "w").write("x")
s1 = os.stat(f)
os.link(f, f + ".hard")
s2 = os.stat(f + ".hard")
print(f"dev={s1.st_dev} ino={s1.st_ino} hardlink_ok={s2.st_ino == s1.st_ino and s2.st_dev == s1.st_dev} nlink={s1.st_nlink}")

# inode behaviour across unlink while an fd stays open (same_file invariant)
p = os.path.join(base, "locklike")
open(p, "w").write("1")
ino_before = os.stat(p).st_ino
fd = os.open(p, os.O_RDWR)
os.unlink(p)
open(p, "w").write("2")
ino_after_unlink_open = os.stat(p).st_ino
reused_while_open = ino_after_unlink_open == ino_before
os.close(fd)
os.unlink(p)
open(p, "w").write("3")
ino_after_close = os.stat(p).st_ino
print(f"inode_before={ino_before} inode_new_while_fd_open={ino_after_unlink_open} inode_reused_while_fd_open={'yes' if reused_while_open else 'no'}")
print(f"inode_new_after_close={ino_after_close} inode_reused_after_close={'yes' if ino_after_close == ino_before else 'no'}")

# mtime resolution: sequential writes ~1ms apart
p = os.path.join(base, "mtime")
mt = []
import time
for i in range(5):
    open(p, "w").write(str(i))
    mt.append(os.stat(p).st_mtime_ns)
    time.sleep(0.001)
deltas = [b - a for a, b in zip(mt, mt[1:])]
print(f"mtime_ns_samples={mt}")
print(f"mtime_ns_deltas={deltas}")
print(f"mtime_distinct_within_5ms={'yes' if len(set(mt)) > 1 else 'no'}")

# case sensitivity
p = os.path.join(base, "CaseProbe")
open(p, "w").write("case")
print(f"case_insensitive={'yes' if os.path.exists(os.path.join(base, 'caseprobe')) else 'no'}")

# flock on same path / on replaced inode
p = os.path.join(base, "flock")
open(p, "w").write("a")
fa = os.open(p, os.O_RDWR)
try:
    fcntl.flock(fa, fcntl.LOCK_EX | fcntl.LOCK_NB)
    flock_ok = True
except OSError as e:
    flock_ok = False
    print(f"flock_first_errno={e.errno}")
fb = os.open(p, os.O_RDWR)
if flock_ok:
    try:
        fcntl.flock(fb, fcntl.LOCK_EX | fcntl.LOCK_NB)
        second_locks = True
    except OSError as e:
        second_locks = False
        print(f"flock_second_errno={e.errno} expected_EWOULDBLOCK={errno.EWOULDBLOCK}")
else:
    second_locks = False
print(f"flock_works={flock_ok and not second_locks}")
# unlink path while fa holds flock, recreate, lock new file
os.unlink(p)
open(p, "w").write("b")
fc = os.open(p, os.O_RDWR)
try:
    fcntl.flock(fc, fcntl.LOCK_EX | fcntl.LOCK_NB)
    new_inode_locks_while_orphan_held = True
except OSError:
    new_inode_locks_while_orphan_held = False
print(f"flock_is_per_inode_new_path_locks={new_inode_locks_while_orphan_held}")
os.close(fa); os.close(fb); os.close(fc)

# cross-process flock where the holder creates the file vs a pre-created file
holder_code = """
import fcntl, os, sys, time
p, ready, created = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
flags = os.O_RDWR | (os.O_CREAT | os.O_EXCL if created else 0)
fd = os.open(p, flags, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
open(ready, "w").write("1")
time.sleep(30)
"""
try_code = """
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    print("acquired")
except OSError as e:
    print("blocked:%d" % e.errno)
"""
for label, created in (("holder_created", True), ("precreated", False)):
    p = os.path.join(base, "flock-xproc-" + label)
    ready = p + ".ready"
    for f in (p, ready):
        if os.path.exists(f):
            os.unlink(f)
    if not created:
        fd = os.open(p, os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
    proc = subprocess.Popen([sys.executable, "-c", holder_code, p, ready, "1" if created else "0"])
    try:
        deadline = time.time() + 5
        while not os.path.exists(ready) and time.time() < deadline and proc.poll() is None:
            time.sleep(0.01)
        if not os.path.exists(ready):
            result = "holder_not_ready"
        else:
            try:
                out = subprocess.run([sys.executable, "-c", try_code, p],
                                     capture_output=True, text=True, timeout=5)
                result = out.stdout.strip() or ("err:" + out.stderr.strip().splitlines()[-1] if out.stderr.strip() else "empty")
            except subprocess.TimeoutExpired:
                result = "timeout"
    finally:
        proc.kill()
        proc.wait()
    print(f"flock_xproc_{label}={result}")

# rename overwrite + 0600 permissions
a = os.path.join(base, "a"); b = os.path.join(base, "b")
open(a, "w").write("a"); open(b, "w").write("b")
os.replace(a, b)
print(f"rename_overwrite_ok={open(b).read() == 'a' and not os.path.exists(a)}")
os.chmod(b, 0o600)
print(f"chmod_0600_mode={oct(os.stat(b).st_mode & 0o777)}")
# fsync directory
dfd = os.open(base, os.O_RDONLY)
try:
    os.fsync(dfd); dir_fsync_ok = True
except OSError as e:
    dir_fsync_ok = False; print(f"dir_fsync_errno={e.errno}")
os.close(dfd)
print(f"dir_fsync_ok={dir_fsync_ok}")

# --- flock contention storm (F1 / F2): holder + 16 failing-flock workers + close->relock ---
# Strict, non-false-positive accounting: the holder is required to own the lock at the
# start of every round; any worker acquisition in the release/reacquire window marks the
# holder failure as legitimate contention. Only a failure with zero worker acquisitions
# (confirmed after the storm is quiesced) and a free lock on an independent probe fd is
# counted as a spurious EWOULDBLOCK.
def storm_verdict(snap, acq_now, joined, acq_after, lock_free):
    if acq_now != snap:
        return "legit_immediate"
    if not joined:
        return "join_timeout"
    if acq_after != snap:
        return "legit_join"
    if lock_free:
        return "spurious"
    return "probe_held"

self_cases = [
    (storm_verdict(10, 11, True, 11, True), "legit_immediate"),
    (storm_verdict(10, 10, True, 11, True), "legit_join"),
    (storm_verdict(10, 10, False, 10, True), "join_timeout"),
    (storm_verdict(10, 10, True, 10, False), "probe_held"),
    (storm_verdict(10, 10, True, 10, True), "spurious"),
]
storm_selfcheck = "passed" if all(got == want for got, want in self_cases) else "FAILED"
print(f"flock_storm_selfcheck={storm_selfcheck}")

STORM_WORKERS = 16
STORM_ITERS = 1200
sp = os.path.join(base, "storm.lock")
if os.path.exists(sp):
    os.unlink(sp)
cur = os.open(sp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
fcntl.flock(cur, fcntl.LOCK_EX | fcntl.LOCK_NB)
mu = threading.Lock()
st = {"acq": 0, "fail": 0, "err": 0, "attempts": 0}

def start_storm():
    stop_ev = threading.Event()
    def worker():
        la = lf = le = 0
        while not stop_ev.is_set():
            try:
                f = os.open(sp, os.O_RDWR)
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with mu:
                        st["acq"] += 1
                    la += 1
                    fcntl.flock(f, fcntl.LOCK_UN)
                except OSError as e:
                    if e.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                        lf += 1
                    else:
                        le += 1
                finally:
                    os.close(f)
            except OSError:
                le += 1
        with mu:
            st["fail"] += lf
            st["err"] += le
            st["attempts"] += la + lf + le
    workers = [threading.Thread(target=worker, daemon=True) for _ in range(STORM_WORKERS)]
    for t in workers:
        t.start()
    deadline = time.time() + 2
    while time.time() < deadline:
        with mu:
            n = st["attempts"] + st["fail"]
        if n >= 200:
            break
        time.sleep(0.0005)
    return stop_ev, workers

def stop_storm(stop_ev, workers):
    stop_ev.set()
    for t in workers:
        t.join(timeout=5)
    return all(not t.is_alive() for t in workers)

stop_ev, workers = start_storm()
storm_ok = storm_fail = storm_legit = storm_legit_join = storm_spurious = 0
storm_probe_held = storm_join_timeout = storm_other = storm_reacq = 0
for it in range(STORM_ITERS):
    with mu:
        snap = st["acq"]
    os.close(cur)
    cur = os.open(sp, os.O_RDWR)
    try:
        fcntl.flock(cur, fcntl.LOCK_EX | fcntl.LOCK_NB)
        storm_ok += 1
        continue
    except OSError as e:
        if e.errno not in (errno.EWOULDBLOCK, errno.EAGAIN):
            storm_other += 1
            print(f"flock_storm_unexpected_errno={e.errno}")
            break
    storm_fail += 1
    with mu:
        acq_now = st["acq"]
    if acq_now != snap:
        verdict = storm_verdict(snap, acq_now, True, acq_now, False)
        storm_legit += 1
    else:
        joined = stop_storm(stop_ev, workers)
        if not joined:
            verdict = storm_verdict(snap, acq_now, False, acq_now, False)
            storm_join_timeout += 1
        else:
            with mu:
                acq_after = st["acq"]
            if acq_after != snap:
                verdict = storm_verdict(snap, acq_now, True, acq_after, False)
                storm_legit_join += 1
            else:
                pf = os.open(sp, os.O_RDWR)
                try:
                    fcntl.flock(pf, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    lock_free = True
                    fcntl.flock(pf, fcntl.LOCK_UN)
                except OSError as e2:
                    if e2.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                        lock_free = False
                        storm_probe_held += 1
                    else:
                        lock_free = False
                        storm_other += 1
                finally:
                    os.close(pf)
                verdict = storm_verdict(snap, acq_now, True, acq_after, lock_free)
                if verdict == "spurious":
                    storm_spurious += 1
                    print(f"flock_storm_spurious_iter={it} errno=11 acq_delta=0 lock_free=True")
        stop_ev, workers = start_storm()
    # Restore the invariant: the holder holds the lock before the next clean close->relock.
    while True:
        try:
            fcntl.flock(cur, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except OSError as e:
            if e.errno not in (errno.EWOULDBLOCK, errno.EAGAIN):
                storm_other += 1
                print(f"flock_storm_reacquire_errno={e.errno}")
                break
            storm_reacq += 1
            time.sleep(0)
stop_storm(stop_ev, workers)
os.close(cur)
print(f"flock_storm_workers={STORM_WORKERS}")
print(f"flock_storm_iters={STORM_ITERS}")
print(f"flock_storm_holder_ok={storm_ok}")
print(f"flock_storm_holder_fail={storm_fail}")
print(f"flock_storm_legit_winner={storm_legit + storm_legit_join}")
print(f"flock_storm_spurious={storm_spurious}")
print(f"flock_storm_probe_held={storm_probe_held}")
print(f"flock_storm_join_timeout={storm_join_timeout}")
print(f"flock_storm_worker_fails={st['fail']}")
print(f"flock_storm_worker_acq={st['acq']}")
print(f"flock_storm_worker_err={st['err']}")
print(f"flock_storm_reacquire_fail={storm_reacq}")
print(f"flock_storm_other={storm_other}")
print(f"flock_storm_ok={'yes' if storm_selfcheck == 'passed' and storm_spurious == 0 and storm_other == 0 else 'no'}")
