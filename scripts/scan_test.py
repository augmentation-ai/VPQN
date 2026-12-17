#!/usr/bin/env python3
"""Self-test for scan.py: each rule must fire (red) and stay quiet (green) in a
throwaway repository. Run by preship.sh. Exit 0 when every case holds."""
import os
import subprocess
import sys
import tempfile

SCAN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan.py")
def ip(*parts):  # fixtures are assembled at run time, so this file itself scans clean
    return ".".join(str(p) for p in parts)


NOREPLY = "dev" + "@" + "users.noreply.github.com"
FAKE_KEY = "tskey-" + "auth-" + "kZZZZZZZZZZZZZZZZZ"  # split so this file holds no key-shaped string


def run(*a, cwd, env=None, check=True):
    r = subprocess.run(a, cwd=cwd, capture_output=True, text=True, env=env)
    if check and r.returncode != 0:
        raise SystemExit(f"{a}: {r.stderr}")
    return r


def repo(files, msg="init", email=NOREPLY, binary=None):
    d = tempfile.mkdtemp(prefix="scan-test-")
    run("git", "init", "-q", cwd=d)
    os.makedirs(os.path.join(d, "go"), exist_ok=True)
    files = {"go/go.mod": "module example.com/thing\n", **files}
    for p, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, p)) or d, exist_ok=True)
        open(os.path.join(d, p), "w").write(body)
    for p, body in (binary or {}).items():
        open(os.path.join(d, p), "wb").write(body)
    run("git", "add", "-A", cwd=d)
    env = dict(os.environ, GIT_AUTHOR_NAME="dev", GIT_AUTHOR_EMAIL=email, GIT_COMMITTER_NAME="dev", GIT_COMMITTER_EMAIL=email)
    run("git", "commit", "-q", "-m", msg, cwd=d, env=env)
    return d


def scan_full(d, *args):
    with tempfile.NamedTemporaryFile("w", delete=False) as deny, tempfile.NamedTemporaryFile("w", delete=False) as prod:
        deny.write("secret-host\n")
        prod.write("acme product\n")
    try:
        env = dict(os.environ, PUBLIC_SCAN_DENY=deny.name, PRODUCT_DENY=prod.name)
        env.pop("PRODUCT_CREDIT", None)
        return run(sys.executable, "-I", SCAN, *args, cwd=d, env=env, check=False)
    finally:
        for p in (deny.name, prod.name):
            try:
                os.unlink(p)
            except OSError:
                pass


def scan(d, *args):
    return scan_full(d, *args).returncode


def commit_step(d, files, remove=(), msg="step", email=NOREPLY):
    for p in remove:
        full = os.path.join(d, p)
        if os.path.exists(full):
            os.remove(full)
    for p, body in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, p)) or d, exist_ok=True)
        open(os.path.join(d, p), "w").write(body)
    run("git", "add", "-A", cwd=d)
    env = dict(os.environ, GIT_AUTHOR_NAME="dev", GIT_AUTHOR_EMAIL=email, GIT_COMMITTER_NAME="dev", GIT_COMMITTER_EMAIL=email)
    run("git", "commit", "-q", "-m", msg, cwd=d, env=env)


CASES = [
    # (name, repo kwargs, scan args, want exit)
    ("clean tree", dict(files={"a.txt": f"hello {ip(192, 0, 2, 7)} {ip(127, 0, 0, 1)}\n"}), ("tree", "HEAD"), 0),
    ("LAN IP in a file", dict(files={"a.txt": f"x {ip(192, 168, 1, 20)}\n"}), ("tree", "HEAD"), 1),
    ("lab CGNAT outside lab/", dict(files={"main.go": f"// {ip(100, 64, 0, 5)}\n"}), ("tree", "HEAD"), 1),
    ("lab CGNAT in lab/", dict(files={"lab/x.sh": f"ip={ip(100, 64, 0, 5)}\n"}), ("tree", "HEAD"), 0),
    ("CGNAT network address anywhere", dict(files={"conf.yaml": f"v4: {ip(100, 64, 0, 0)}/10\n"}), ("tree", "HEAD"), 0),
    ("private name", dict(files={"a.md": "see Secret-Host now\n"}), ("tree", "HEAD"), 1),
    ("product name", dict(files={"a.md": "by ACME Product\n"}), ("tree", "HEAD"), 1),
    ("deny-listed filename in tree", dict(files={"secret-host.txt": "clean\n"}), ("tree", "HEAD"), 1),
    ("deny-listed filename in root history", dict(files={"secret-host.txt": "clean\n"}), ("history", "--root", "HEAD"), 1),
    ("key in a binary", dict(files={}, binary={"b.bin": b"\0\1\2" + FAKE_KEY.encode() + b"\0"}), ("tree", "HEAD"), 1),
    ("line starting ++ in history", dict(files={"a.txt": f"++ {ip(10, 1, 2, 3)}\n"}), ("history", "--root", "HEAD"), 1),
    ("root commit scanned", dict(files={"a.txt": f"x {ip(192, 168, 9, 9)}\n"}), ("history", "--root", "HEAD"), 1),
    ("private name in a commit message", dict(files={"a.txt": "ok\n"}, msg="fix secret-host thing"), ("history", "--root", "HEAD"), 1),
    ("real author e-mail", dict(files={"a.txt": "ok\n"}, email="someone" + "@" + "realmail.net"), ("history", "--root", "HEAD"), 1),
    ("deny-listed noreply identity", dict(files={"a.txt": "ok\n"}, email="secret-host" + "@" + "users.noreply.github.com"), ("history", "--root", "HEAD"), 1),
    ("clean history", dict(files={"a.txt": "ok\n"}), ("history", "--root", "HEAD"), 0),
    ("DCO trailer noreply PASS", dict(files={"a.txt": "ok\n"}, msg="docs: update\n\nSigned-off-by: dev <" + NOREPLY + ">"), ("history", "--root", "HEAD"), 0),
    ("non-trailer noreply FAIL", dict(files={"a.txt": "ok\n"}, msg="contact " + NOREPLY), ("history", "--root", "HEAD"), 1),
    ("public contact in LICENSING.md", dict(files={"LICENSING.md": "Contact: " + "admin" + "@au" + "gmentation" + "ai.com\n"}), ("tree", "HEAD"), 0),
    ("public contact in android/LICENSING.md", dict(files={"android/LICENSING.md": "Contact: " + "admin" + "@au" + "gmentation" + "ai.com\n"}), ("tree", "HEAD"), 0),
    ("gmail in LICENSING.md", dict(files={"LICENSING.md": "Contact: " + "someone" + "@" + "gmail.com\n"}), ("tree", "HEAD"), 1),
    ("public contact outside LICENSING.md", dict(files={"a.txt": "admin" + "@au" + "gmentation" + "ai.com\n"}), ("tree", "HEAD"), 1),
    ("public contact as author", dict(files={"a.txt": "ok"}, email="admin" + "@au" + "gmentation" + "ai.com"), ("history", "--root", "HEAD"), 0),
    ("mobile bootstrap DNS", dict(files={"go/mobile/protect.go": ip(9, 9, 9, 9)}), ("tree", "HEAD"), 0),
    ("other mobile address", dict(files={"go/mobile/protect.go": ip(10, 1, 2, 3)}), ("tree", "HEAD"), 1),
    ("android fallback DNS allowed in android/app/", dict(files={"android/app/Policy.java": "String d = " + repr(ip(1, 1, 1, 1)) + ";\n"}), ("tree", "HEAD"), 0),
    ("non-fallback resolver IP rejected in android/app/", dict(files={"android/app/Policy.java": "String d = " + repr(ip(1, 1, 1, 2)) + ";\n"}), ("tree", "HEAD"), 1),
    ("augshell go module allowed in augshell/", dict(files={"augshell/go.mod": "module example.com/acme product/augshell\n", "augshell/main.go": "import \"example.com/acme product/augshell/pkg\"\n"}), ("tree", "HEAD"), 0),
    ("declared android package allowed in android/ only", dict(files={"android/app/AndroidManifest.xml": '<manifest package="com.secret-host.app" />\n', "android/app/src/com/secret-host/app/Main.java": "package com.secret-host.app;\n"}), ("tree", "HEAD"), 0),
    ("undeclared android subpackage still rejected", dict(files={"android/app/AndroidManifest.xml": '<manifest package="com.secret-host.app" />\n', "android/app/Bad.java": "package com.secret-host.other;\n"}), ("tree", "HEAD"), 1),
]


def main():
    bad = 0
    for name, kw, args, want in CASES:
        d = repo(**kw)
        r = scan_full(d, *args)
        got = r.returncode
        leaked = ("secret-host" in r.stdout.lower()) or ("acme product" in r.stdout.lower())
        ok = (got == want) and not leaked
        bad += not ok
        extra = " (LEAKED denied text in output!)" if leaked else ""
        print(f"{'ok  ' if ok else 'FAIL'} {name}: exit {got}, want {want}{extra}")
        subprocess.run(["rm", "-rf", d])

    # Multi-commit case: a lab-only blob moved into core and moved back to lab/
    # must fail both --root and incremental BASE..HEAD history scans.
    d = repo(files={"lab/x.sh": f"ip={ip(100, 64, 0, 5)}\n"})
    base = run("git", "rev-parse", "HEAD", cwd=d).stdout.strip()
    commit_step(d, files={"core.go": f"ip={ip(100, 64, 0, 5)}\n"}, remove=("lab/x.sh",), msg="move to core")
    commit_step(d, files={"lab/x.sh": f"ip={ip(100, 64, 0, 5)}\n"}, remove=("core.go",), msg="move back to lab")
    for label, args in [
        ("lab blob moved to core and back (root)", ("history", "--root", "HEAD")),
        ("lab blob moved to core and back (incremental)", ("history", base, "HEAD")),
    ]:
        r = scan_full(d, *args)
        ok = r.returncode == 1
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}: exit {r.returncode}, want 1")
    subprocess.run(["rm", "-rf", d])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
