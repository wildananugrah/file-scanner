"""Full test: real PostgreSQL (TLS), real processes, a mounted FUSE share.
Needs root, PostgreSQL server binaries, bindfs, psycopg2 and the packages used by samples.py.
Usage: sudo python3 tests/test_e2e.py [binary]"""
import glob, hashlib, os, pathlib, pwd, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(__file__))
import psycopg2
from samples import CASES, rezip
root = pathlib.Path(__file__).resolve().parent.parent
T = pathlib.Path(tempfile.mkdtemp(prefix="filescan-e2e-")); T.chmod(0o755)
EXE = T / "filescan"; shutil.copy(sys.argv[1] if len(sys.argv) > 1 else root / "target/release/filescan", EXE)
PG = sorted(glob.glob("/usr/lib/postgresql/*/bin"))[-1]; PORT = 5599
nobody = pwd.getpwnam("nobody"); pguser = pwd.getpwnam("postgres")
R = T / "up"; RULES = T / "rules"; shutil.copytree(root / "rules", RULES)
results = []
def check(name, ok, extra=""):
    results.append(bool(ok)); print("ok  " if ok else "FAIL", name, "" if ok else extra, flush=True)
def sh(*a, **k): return subprocess.run(a, check=True, capture_output=True, text=True, **k)
def pg(*a): sh(*a, user="postgres", cwd="/tmp")
def own(p): os.chown(p, nobody.pw_uid, nobody.pw_gid)
def mk(p):
    p.mkdir(parents=True, exist_ok=True); own(p); return p
def q(sql, *a, user="postgres", pw=None):
    c = psycopg2.connect(host="127.0.0.1", port=PORT, dbname="postgres", user=user, password=pw)
    try:
        c.autocommit = True; k = c.cursor(); k.execute(sql, a or None); return k.fetchall() if k.description else None
    finally: c.close()
def wait(f, t=25):
    e = time.time() + t
    while time.time() < e:
        try:
            r = f()
            if r: return r
        except psycopg2.OperationalError: pass
        time.sleep(.15)
    return None

class Scanner:
    """Restarts the process when it exits, like Docker or Kubernetes would."""
    def __init__(s, name, **env):
        s.name, s.codes, s.stop_now = name, [], False
        s.log = T / f"{name}.log"; mk(T / f"work-{name}")
        s.env = {"DATABASE_URL": f"host=localhost port={PORT} dbname=postgres user=scanner password=s sslmode=require", "DB_CA_FILE": str(T / "ca.crt"),
                 "ALLOWED_ROOTS": str(R), "WORK_DIR": str(T / f"work-{name}"), "RULES_DIR": str(RULES), "INSTANCE": name, "CONFIG_POLL_SECS": "1",
                 "LEASE_SECS": "6", "SHUTDOWN_GRACE_SECS": "20", **env}
        s.p = None; s.t = threading.Thread(target=s.loop, daemon=True); s.t.start()
    def loop(s):
        while not s.stop_now:
            with open(s.log, "a") as f: s.p = subprocess.Popen([EXE, "run"], env=s.env, stdout=f, stderr=f, user="nobody", group="nogroup", extra_groups=[])
            s.codes.append(s.p.wait()); time.sleep(.3)
    def text(s): return s.log.read_text() if s.log.exists() else ""
    def stop(s):
        s.stop_now = True; s.p.send_signal(signal.SIGTERM); s.t.join(30); return s.codes[-1]

def put(d, name, data, final=None):
    p = d / name; p.write_bytes(data); own(p)
    if final: p.rename(d / final)
    return p
def verdict(name, t=25):
    return wait(lambda: q("SELECT r.verdict, r.reasons::text, j.stored_name, j.sha256 FROM filescan.scan_job j JOIN filescan.scan_result r ON r.job_id=j.id WHERE j.source_name=%s AND j.status='done' ORDER BY j.created_at DESC", name), t)
def add_path(code, inc, out, ins="local", outs="local", **k):
    if ins == "local": mk(inc)
    if outs == "local": mk(out / "clean"); mk(out / "rejected")
    cols = {"code": code, "incoming_path": str(inc), "clean_path": str(out / "clean"), "rejected_path": str(out / "rejected"), "incoming_storage": ins, "output_storage": outs, "settle_seconds": 1, "poll_seconds": 1 if ins == "network" else 60, **k}
    q(f"INSERT INTO filescan.scan_path ({','.join(cols)}) VALUES ({','.join(['%s']*len(cols))})", *cols.values())
def publish(): return q("SELECT filescan.publish_config()")[0][0]
def vstat(v): return q("SELECT status, error FROM filescan.config_version WHERE version=%s", v)[0]

scanners = []
try:
    # --- PostgreSQL with TLS
    d = T / "pg"; d.mkdir(); os.chown(d, pguser.pw_uid, pguser.pw_gid)
    pg(f"{PG}/initdb", "-D", str(d), "-A", "trust")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", str(d / "server.key"), "-out", str(d / "server.crt"))
    shutil.copy(d / "server.crt", T / "ca.crt")
    for f in ("server.key", "server.crt"): os.chown(d / f, pguser.pw_uid, pguser.pw_gid); (d / f).chmod(0o600)
    pgstart = lambda: pg(f"{PG}/pg_ctl", "-D", str(d), "-w", "-l", "/tmp/filescan-pg.log", "-o", f"-p {PORT} -k /tmp -c ssl=on -c fsync=off -c max_connections=200", "start")
    pgstop = lambda: pg(f"{PG}/pg_ctl", "-D", str(d), "-m", "immediate", "stop")
    pgstart()
    sh("psql", "-h", "127.0.0.1", "-p", str(PORT), "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-f", str(root / "migrations/001_init.sql"))
    q("CREATE ROLE scanner LOGIN PASSWORD 's' IN ROLE filescan_app; CREATE ROLE boss LOGIN IN ROLE filescan_admin; CREATE ROLE app LOGIN IN ROLE filescan_consumer")
    mk(R)

    # --- a share that can be mounted and unmounted
    export = T / "export"; share = mk(R / "share")
    for x in ("incoming", "clean", "rejected"): mk(export / x)
    mount = lambda: sh("bindfs", "-o", "allow_other", str(export), str(share))
    umount = lambda: sh("umount", "-l", str(share))
    mount()

    s = Scanner("a"); scanners.append(s)
    check("waits without a config instead of crash-looping", wait(lambda: "no config published yet" in s.text()) and not s.codes, s.text())

    L, N = R / "local/incoming", share / "incoming"; Lo = R / "local"
    add_path("local", L, Lo, parallel_scans=2); add_path("share", N, share, "network", "network")
    v1 = publish()
    check("first config becomes active", wait(lambda: vstat(v1)[0] == "active"), s.text())

    for i, (n, (data, want, code)) in enumerate(CASES.items()): put(L if i % 2 else N, n, data)
    bad = []
    for n, (data, want, code) in CASES.items():
        r = verdict(n, 60)
        folder = "clean" if want == "ALLOW" else "rejected"
        i = list(CASES).index(n); out = (Lo if i % 2 else share) / folder
        if not r or r[0][0] != want or (code and code not in r[0][1]): bad.append((n, r))
        elif hashlib.sha256((out / r[0][2]).read_bytes()).hexdigest() != hashlib.sha256(data).hexdigest() or r[0][3] != hashlib.sha256(data).hexdigest(): bad.append((n, "content"))
    check(f"{len(CASES)} files: right verdict, right folder, same bytes (local and share)", not bad, bad)
    check("incoming folders are empty again", not list(L.iterdir()) and not list(N.iterdir()), list(L.iterdir()))
    want = sum(v[1] == "ALLOW" for v in CASES.values())
    rows = q("SELECT file_path FROM filescan.clean_file", user="app")
    check("consumer view lists exactly the clean files, and they exist", len(rows) == want and all(os.path.exists(r[0]) for r in rows), rows)

    ok = CASES["ok.pdf"][0]
    put(L, "up.pdf.part", ok); time.sleep(3)
    check(".part upload is left alone", (L / "up.pdf.part").exists() and not q("SELECT 1 FROM filescan.scan_job WHERE source_name LIKE 'up.pdf%'"))
    (L / "up.pdf.part").rename(L / "up.pdf"); t0 = time.time()
    check("scanned after rename", verdict("up.pdf")); print(f"     ({time.time()-t0:.1f}s from rename to result, settle 1s)")

    f = open(L / "slow.pdf", "wb"); own(L / "slow.pdf")
    for i in range(0, 5): f.write(ok[i * len(ok) // 5:(i + 1) * len(ok) // 5]); f.flush(); time.sleep(.6)
    f.close(); r = verdict("slow.pdf")
    check("file still being written is not judged early", r and r[0][0] == "ALLOW", r)

    os.symlink("/etc/passwd", L / "link.pdf"); time.sleep(3)
    check("symlink is never followed", not q("SELECT 1 FROM filescan.scan_job WHERE source_name='link.pdf'")); (L / "link.pdf").unlink()

    q("INSERT INTO filescan.known_bad_hash VALUES (%s,'test')", hashlib.sha256(ok + b"\n").hexdigest(), user="boss")
    put(L, "known.pdf", ok + b"\n"); check("known bad hash blocked", "KNOWN_BAD_HASH" in (verdict("known.pdf") or [("", "")])[0][1])
    big = b"%PDF-1.4\n" + b"x" * (21 << 20); put(L, "big.pdf", big); r = verdict("big.pdf")
    check("oversized file blocked, hash stored", r and "TOO_LARGE" in r[0][1] and r[0][3] == hashlib.sha256(big).hexdigest(), r)

    # --- config changes
    pid = s.p.pid
    q("UPDATE filescan.scan_path SET clean_path='/etc' WHERE code='local'", user="boss"); v = publish()
    check("bad config marked invalid", wait(lambda: vstat(v)[0] == "invalid") and "allowed root" in vstat(v)[1], vstat(v))
    put(L, "after bad.pdf", ok); check("old config keeps running, no restart", verdict("after bad.pdf") and s.p.pid == pid)
    q("UPDATE filescan.scan_path SET clean_path=%s WHERE code='local'", str(Lo / "clean"), user="boss")
    add_path("overlap", Lo / "clean/sub", R / "o"); v = publish()
    check("overlapping folders refused", wait(lambda: vstat(v)[0] == "invalid") and "overlaps" in vstat(v)[1], vstat(v))
    q("DELETE FROM filescan.scan_path WHERE code='overlap'")
    add_path("second", R / "second/incoming", R / "second"); time.sleep(2.5)
    check("edits do nothing until published", s.p.pid == pid)
    v = publish(); check("good config restarts the app cleanly", wait(lambda: s.p.pid != pid and vstat(v)[0] == "active") and s.codes == [0], (s.codes, s.text()[-800:]))
    put(R / "second/incoming", "new folder.pdf", ok); check("new folder is scanned", verdict("new folder.pdf"))
    check("config edits are audited with user name", q("SELECT 1 FROM filescan.scan_path_audit WHERE changed_by='boss' AND new_row->>'clean_path'='/etc'"))
    pid = s.p.pid; r = RULES / "extra.yar"; r.write_text("rule broken {"); time.sleep(3)
    check("broken rule file does not stop the app", s.p.pid == pid and "rules are broken" in s.text())
    r.write_text('rule Extra { strings: $a = "Halaman-XYZ" condition: $a }'); check("new rules restart the app", wait(lambda: s.p.pid != pid))
    put(L, "extra.pdf", ok + b"%Halaman-XYZ\n"); check("new rule is applied", "YARA:Extra" in (verdict("extra.pdf") or [("", "")])[0][1])

    # --- failures
    umount(); check("lost share is reported", wait(lambda: q("SELECT 1 FROM filescan.scan_path_status t JOIN filescan.scan_path p ON p.id=t.path_id WHERE code='share' AND state='unavailable'"), 40), s.text()[-500:])
    put(L, "while share down.pdf", ok); check("other folders keep working", verdict("while share down.pdf"))
    check("nothing written into the empty mount point", not list(share.iterdir()))
    put(export / "incoming", "back.pdf", ok); mount()
    check("work resumes when the share returns", verdict("back.pdf", 40) and (share / "clean").exists(), s.text()[-800:])

    pgstop(); put(L, "db down.pdf", ok); time.sleep(4)
    check("database down: file stays in incoming", (L / "db down.pdf").exists()); pgstart()
    check("scanned when the database returns", verdict("db down.pdf", 60), s.text()[-800:])

    for i in range(60): put(L, f"kill{i}.docx", CASES["ok.docx"][0])
    for _ in range(4): time.sleep(1.2); s.p.kill()
    done = wait(lambda: q("SELECT count(*) FROM filescan.scan_job WHERE source_name LIKE 'kill%' AND status='done'")[0][0] == 60, 90)
    n = len({r[0] for r in q("SELECT file_path FROM filescan.clean_file WHERE original_name LIKE 'kill%'") if os.path.exists(r[0])})
    check("kill -9 four times during 60 files: none lost or doubled", done and n == 60 and not [x for x in L.iterdir()], (done, n, q("SELECT status,count(*) FROM filescan.scan_job WHERE source_name LIKE 'kill%' GROUP BY 1")))
    check("no unfinished files left in clean/", not [x for x in (Lo / "clean").iterdir() if x.name.startswith(".")])
    known = {r[0] for r in q("SELECT stored_name FROM filescan.scan_job")}
    check("every file in clean/ has a stored result", not (x := [x.name for x in (Lo / "clean").iterdir() if x.is_file() and x.name not in known]), x)

    b = Scanner("b"); scanners.append(b); wait(lambda: "scanner started" in b.text())
    for i in range(120): put(L, f"two{i}.png", CASES["ok.png"][0])
    wait(lambda: q("SELECT count(*) FROM filescan.scan_job WHERE source_name LIKE 'two%' AND status='done'")[0][0] == 120, 60)
    r = q("SELECT status,count(*) FROM filescan.scan_job WHERE source_name LIKE 'two%' GROUP BY 1")
    check("two instances share 120 files without duplicates", dict(r).get("done") == 120, r)
    check("both instances did work", '"file":"two' in s.text() and '"file":"two' in b.text())
    check("SIGTERM stops cleanly", b.stop() == 0)

    # --- ClamAV protocol, using a stand-in server
    state = {"up": True}
    srv = socket.create_server(("127.0.0.1", 5398))
    def clam():
        while True:
            c, _ = srv.accept()
            if not state["up"]: c.close(); continue
            f = c.makefile("rwb"); cmd = b""
            while not cmd.endswith(b"\0"): cmd += f.read(1)
            if cmd == b"zVERSION\0": f.write(b"ClamAV stand-in\0")
            else:
                data = b""
                while (n := struct.unpack(">I", f.read(4))[0]): data += f.read(n)
                f.write(b"stream: Test.Virus FOUND\0" if b"CLAMTEST" in data else b"stream: OK\0")
            f.flush(); f.close(); c.close()
    threading.Thread(target=clam, daemon=True).start()
    s.stop(); q("UPDATE filescan.scan_path SET use_clamav=true WHERE code='second'"); v = publish()
    s = Scanner("c", CLAMD_ADDR="127.0.0.1:5398"); scanners.append(s); S = R / "second/incoming"
    put(S, "clam ok.pdf", ok); put(S, "clam bad.pdf", ok + b"%CLAMTEST\n")
    check("ClamAV clean and infected answers", (verdict("clam ok.pdf") or [[0]])[0][0] == "ALLOW" and "Test.Virus" in (verdict("clam bad.pdf") or [("", "")])[0][1], s.text()[-600:])
    state["up"] = False; put(S, "clam down.pdf", ok)
    wait(lambda: q("SELECT 1 FROM filescan.scan_job WHERE source_name='clam down.pdf' AND last_error IS NOT NULL"))
    check("ClamAV down: file is held, not allowed", (S / "clam down.pdf").exists() and not verdict("clam down.pdf", 1)); state["up"] = True
    check("scanned when ClamAV returns", verdict("clam down.pdf", 40)); s.stop()

    s = Scanner("d", CLAMD_ADDR="127.0.0.1:5398", WORKER_MEMORY_MB="8"); scanners.append(s); put(L, "crash.docx", rezip(CASES["ok.docx"][0], [("word/media/n.bin", os.urandom(15 << 20))]))
    r = verdict("crash.docx", 90); check("file that keeps crashing the worker is blocked", r and r[0][0] == "BLOCK" and "SCAN_FAILED" in r[0][1], (r, s.text()[-600:])); s.stop()

    # --- permissions
    def denied(sql, user):
        try: q(sql, user=user, pw="s"); return False
        except psycopg2.errors.InsufficientPrivilege: return True
    check("scanner login cannot edit or publish config", denied("UPDATE filescan.scan_path SET enabled=false", "scanner") and denied("SELECT filescan.publish_config()", "scanner") and denied("UPDATE filescan.config_version SET snapshot='[]'", "scanner"))
    check("app login can read only the clean list", denied("SELECT * FROM filescan.scan_job", "app") and denied("DELETE FROM filescan.scan_path", "app"))
finally:
    for x in scanners:
        x.stop_now = True
        if x.p and x.p.poll() is None: x.p.kill()
    subprocess.run(["umount", "-l", str(R / "share")], capture_output=True)
    subprocess.run([f"{PG}/pg_ctl", "-D", str(T / "pg"), "-m", "immediate", "stop"], user="postgres", cwd="/tmp", capture_output=True)
    if all(results): shutil.rmtree(T, ignore_errors=True)
    else: print("logs kept in", T)
print(f"{sum(results)}/{len(results)} passed"); sys.exit(not all(results))
