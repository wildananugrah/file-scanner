"""Runs `filescan scan` on every sample. Usage: python3 tests/test_checks.py [binary]"""
import json, os, pathlib, random, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
from samples import CASES
root = pathlib.Path(__file__).resolve().parent.parent
exe = sys.argv[1] if len(sys.argv) > 1 else root / "target/release/filescan"
env = {**os.environ, "RULES_DIR": str(root / "rules")}
def scan(p): return subprocess.run([exe, "scan", str(p)], capture_output=True, text=True, env=env)
bad = 0
with tempfile.TemporaryDirectory() as t:
    for name, (data, want, code) in CASES.items():
        p = pathlib.Path(t) / name; p.write_bytes(data); r = scan(p)
        try: o = json.loads(r.stdout); got = o["verdict"]; codes = [x["code"] for x in o["reasons"]]
        except Exception: got, codes = "ERROR", [r.stderr[-300:]]
        ok = got == want and (code is None or code in codes)
        bad += not ok
        print("ok  " if ok else "FAIL", f"{name!r:36} {got:7} {','.join(codes)[:90]}")
    # Damaged input must never crash the worker or hang.
    random.seed(1); crashes = 0; n = int(os.environ.get("FUZZ", 300))
    good = [(k, v[0]) for k, v in CASES.items() if 100 < len(v[0]) < 400_000 and k.isascii() and "." in k and not k.endswith("html")]
    for i in range(n):
        name, d = random.choice(good); d = bytearray(d)
        for _ in range(random.choice([1, 5, 50])):
            d[random.randrange(len(d))] = random.choice([0, 255, random.randrange(256)])
        if random.random() < .3: del d[random.randrange(len(d)):]
        p = pathlib.Path(t) / ("f" + pathlib.Path(name).suffix); p.write_bytes(d); r = scan(p)
        if r.returncode not in (0, 1, 2): crashes += 1; print("CRASH", name, r.stderr[-200:])
    print(f"fuzz: {n} damaged files, {crashes} crashes"); bad += crashes
print("FAILED" if bad else "all passed", f"({len(CASES)} samples)"); sys.exit(bool(bad))
