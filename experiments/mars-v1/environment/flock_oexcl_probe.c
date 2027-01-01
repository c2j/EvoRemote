/* Mars V1 admission probe: kernel flock / O_EXCL semantics on this host.
 * Mirrors the semantics EvoRemote controller relies on (docs/13, lib.rs
 * try_flock_exclusive / write_owner):
 *   P1: flock(LOCK_EX|LOCK_NB) succeeds on an independent open, then a second
 *       independent open gets EWOULDBLOCK (mutual exclusion across OFDs).
 *   P2: dup() shares the same open-file-description, so flock via the dup'd fd
 *       does NOT conflict (flock is per-OFD, not per-fd).
 *   P3: close of the last fd referencing the OFD releases the lock; the second
 *       holder then acquires.
 *   P4: flock holder replaced via rename: lock follows the inode, not the path
 *       (same_file() guards this in product; here we prove the primitive).
 *   P5: open(O_CREAT|O_EXCL|O_WRONLY) on an existing path -> EEXIST; on a fresh
 *       path -> success (write_owner staged-file semantics).
 *   P6: open(O_CREAT|O_EXCL) race under 8 concurrent creators -> exactly one
 *       winner, losers get EEXIST.
 *   P7: fork'd child holding flock blocks parent re-acquire; child exit
 *       releases (kernel releases flock at process exit).
 * Exit 0 iff all probes green. Prints PASS/FAIL per probe.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures = 0;

static void check(int cond, const char *name, const char *detail) {
    if (cond) {
        printf("PASS %s %s\n", name, detail ? detail : "");
    } else {
        printf("FAIL %s %s\n", name, detail ? detail : "");
        failures++;
    }
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "/tmp";
    char path[512], staged[512];
    snprintf(path, sizeof(path), "%s/mars-v1-flock-%d.lock", dir, (int)getpid());
    snprintf(staged, sizeof(staged), "%s/mars-v1-stage-%d.tmp", dir, (int)getpid());
    unlink(path);
    unlink(staged);

    /* ---- P1: cross-OFD mutual exclusion ---- */
    int a = open(path, O_RDWR | O_CREAT, 0600);
    int b = open(path, O_RDWR);
    check(a >= 0 && b >= 0, "P1.open", "two independent opens of lock file");
    int r1 = flock(a, LOCK_EX | LOCK_NB);
    int r2 = flock(b, LOCK_EX | LOCK_NB);
    int r2_errno = errno;
    check(r1 == 0, "P1.first-acquire", "flock(LOCK_EX|LOCK_NB) on fd a == 0");
    check(r2 == -1 && (r2_errno == EWOULDBLOCK || r2_errno == EAGAIN),
          "P1.second-conflict", "second OFD flock -> EWOULDBLOCK/EAGAIN");
    char det[128];
    snprintf(det, sizeof(det), "errno=%d", r2_errno);
    printf("     P1 detail: second flock errno=%d (%s)\n", r2_errno, strerror(r2_errno));

    /* ---- P2: dup shares OFD ---- */
    int a2 = dup(a);
    int r3 = flock(a2, LOCK_EX | LOCK_NB);
    check(r3 == 0, "P2.dup-same-ofd", "flock via dup'ed fd succeeds (per-OFD lock)");
    close(a2);

    /* ---- P4: lock follows inode across rename ---- */
    struct stat before, after;
    fstat(a, &before);
    rename(path, staged); /* holder's inode now reachable via staged */
    stat(staged, &after);
    check(before.st_ino == after.st_ino && before.st_dev == after.st_dev,
          "P4.inode-survives-rename", "holder inode unchanged after rename");
    int c = open(staged, O_RDWR);
    int r4 = flock(c, LOCK_EX | LOCK_NB);
    int r4_errno = errno;
    check(r4 == -1, "P4.lock-follows-inode", "new open of same inode still blocked");
    printf("     P4 detail: flock on renamed inode errno=%d (%s)\n", r4_errno, strerror(r4_errno));
    close(c);
    rename(staged, path); /* put it back */

    /* ---- P3: close releases ---- */
    close(a);
    int r5 = flock(b, LOCK_EX | LOCK_NB);
    check(r5 == 0, "P3.close-releases", "last close of holding OFD releases lock");
    close(b);

    /* ---- P5: O_EXCL create semantics ---- */
    unlink(path);
    int e1 = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    check(e1 >= 0, "P5.excl-create-fresh", "O_CREAT|O_EXCL on fresh path succeeds");
    int e2 = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    int e2_errno = errno;
    check(e2 == -1 && e2_errno == EEXIST, "P5.excl-create-existing",
          "O_CREAT|O_EXCL on existing path -> EEXIST");
    printf("     P5 detail: second exclusive create errno=%d (%s)\n", e2_errno, strerror(e2_errno));
    close(e1);

    /* ---- P6: O_EXCL race, 8 creators, exactly one winner ---- */
    unlink(path);
    pid_t kids[8];
    int pipes[8][2];
    for (int i = 0; i < 8; i++) {
        pipe(pipes[i]);
        kids[i] = fork();
        if (kids[i] == 0) {
            close(pipes[i][0]);
            int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
            int code = (fd >= 0) ? 0 : (errno == EEXIST ? 1 : 2);
            if (fd >= 0) { /* leave a mark then close */ dprintf(fd, "w%d", i); close(fd); }
            write(pipes[i][1], &code, 1);
            _exit(0);
        }
        close(pipes[i][1]);
    }
    int winners = 0, losers = 0, others = 0;
    for (int i = 0; i < 8; i++) {
        char code = 2;
        read(pipes[i][0], &code, 1);
        close(pipes[i][0]);
        if (code == 0) winners++;
        else if (code == 1) losers++;
        else others++;
        waitpid(kids[i], NULL, 0);
    }
    check(winners == 1 && losers == 7 && others == 0, "P6.excl-race",
          "8-way O_EXCL race -> exactly 1 winner, 7 EEXIST");
    printf("     P6 detail: winners=%d losers=%d other=%d\n", winners, losers, others);
    unlink(path);

    /* ---- P7: flock released on process exit ---- */
    unlink(path);
    int p[2];
    pipe(p);
    int holder = fork();
    if (holder == 0) {
        close(p[0]);
        int fd = open(path, O_RDWR | O_CREAT, 0600);
        if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0) { _exit(3); }
        char ok = 1;
        write(p[1], &ok, 1);
        sleep(2); /* hold, then exit -> kernel must release */
        _exit(0);
    }
    close(p[1]);
    char ok = 0;
    read(p[0], &ok, 1);
    close(p[0]);
    int h = open(path, O_RDWR);
    int blocked = flock(h, LOCK_EX | LOCK_NB);
    int blocked_errno = errno;
    check(ok == 1 && blocked == -1, "P7.child-holds", "fork'd child holds flock while alive");
    printf("     P7 detail: while child alive, parent flock errno=%d (%s)\n",
           blocked_errno, strerror(blocked_errno));
    int st = 0;
    waitpid(holder, &st, 0);
    int reacq = flock(h, LOCK_EX | LOCK_NB);
    check(reacq == 0, "P7.exit-releases", "child exit releases flock (kernel cleanup)");
    close(h);
    unlink(path);
    unlink(staged);

    printf("flock/O_EXCL probe: %d failure(s)\n", failures);
    return failures == 0 ? 0 : 1;
}
