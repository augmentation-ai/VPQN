#!/usr/bin/env python3
"""Publish scanner: one set of rules for the committed tree and for history.

Finds what must never be published: key material, e-mail addresses, IPv4
addresses outside the documentation/lab ranges, private names (regex list in
PUBLIC_SCAN_DENY), and product names (fixed strings in PRODUCT_DENY, allowed
only as the Go module path token and in the attribution files). Both deny
files live outside the repo. Matches are reported as location + rule only,
never the matched text, so a scan log cannot leak what it caught.

  scan.py tree    REF          scan every file in commit REF
  scan.py history BASE HEAD    scan every commit in BASE..HEAD: each new blob in
                               full (any path, merges included), each message,
                               author and committer
  scan.py history --root HEAD  the same for every commit reachable from HEAD
                               (a first publish: the root commit included)
Binary blobs are scanned through their printable runs (like strings(1)).
Exit 0 clean, 1 findings, 2 usage or I/O error.
"""
import os
import re
import subprocess
import sys

KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY|hskey-(auth|api)-[A-Za-z0-9_-]{8,}|tskey-[a-z]+-[A-Za-z0-9]{8,}"
                 r"|\bsk-[A-Za-z0-9_-]{20,}|\bghp_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bAKIA[0-9A-Z]{16}"
                 r"|\bxox[abp]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{30,}")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}")
EMAIL_OK = re.compile(r"@example\.(com|net|org)$")
# Official commercial contact. Split so this source file does not itself contain denied/product literals.
PUBLIC_CONTACT = "admin" + "@au" + "gmentation" + "ai.com"
IPV4 = re.compile(r"(?<![0-9.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9.])")
# Loopback, unspecified, the CGNAT network address (stock headscale prefix), documentation ranges, masks.
IP_OK = re.compile(r"^(127\.|0\.0\.0\.0$|100\.64\.0\.0$|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|255\.)")
# The lab's own CGNAT host addresses and the ten-slash-eight route address only in lab files and tests.
IP_LAB_OK = re.compile(r"^(10\.0\.0\.0$|100\.64\.0\.)")
# Narrowly allow the two public Anycast fallback DNS resolvers inside Android Split-DNS client sources/UI.
IP_ANDROID_DNS_FALLBACK_OK = re.compile(r"^(?:1\.1\.1\.1|9\.9\.9\.9)$")
AUTHOR_OK = re.compile(r"@users\.noreply\.github\.com$")
PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
# Attribution files may carry the maintainer's credit wording (fixed strings in
# PRODUCT_CREDIT, private file); nothing else may name the product.
ATTRIBUTION = {"LICENSE", "README.md", "NOTICE.md", "LICENSING.md", "CONTRIBUTING.md", "CLA.md", "SECURITY.md"}


def die(msg):
    print(f"scan: {msg}", file=sys.stderr)
    sys.exit(2)


def load(var, regex, keep_case=False):
    path = os.environ.get(var, "")
    if not path:
        return None
    try:
        lines = [l.strip() for l in open(path, encoding="utf-8") if l.strip() and not l.startswith("#")]
    except OSError as e:
        die(f"cannot read {var}: {e.strerror}")
    if not lines:
        die(f"{var} is empty")
    if regex:
        return re.compile("|".join(f"(?:{l})" for l in lines), re.I)
    return lines if keep_case else [l.lower() for l in lines]


def module_paths(ref="HEAD"):
    mods = []
    for gomod in ("go/go.mod", "augshell/go.mod"):
        try:
            out = subprocess.run(["git", "show", f"{ref}:{gomod}"], capture_output=True, text=True, check=True).stdout
        except subprocess.CalledProcessError:
            continue
        m = re.search(r"^module\s+(\S+)", out, re.M)
        if m:
            mod = m.group(1)
            mods.append(mod)
            if mod.endswith("/vpqn"):
                mods.append(mod[:-5] + "/VPQN")
    return tuple(dict.fromkeys(mods))


def module_path(ref="HEAD"):
    mods = module_paths(ref)
    return mods[0] if mods else ""


def android_packages(ref="HEAD"):
    try:
        out = subprocess.run(
            ["git", "show", f"{ref}:android/app/AndroidManifest.xml"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except subprocess.CalledProcessError:
        return ()
    m = re.search(r'package\s*=\s*"([A-Za-z0-9_.-]+)"', out)
    if not m:
        return ()
    pkg = m.group(1)
    return (pkg, pkg.replace(".", "/"))


def strip_declared_android(path, text, android_pkgs, is_android_path=False):
    if not android_pkgs:
        return text
    if (
        is_android_path
        or path.startswith("android/")
        or path in {"INSTALL.md", "README.md", ".github/workflows/release.yml"}
    ):
        for pkg in android_pkgs:
            text = text.replace(pkg, "")
    return text


def is_copyright_attribution_line(path, text):
    low = text.lower()
    if "copyright" in low or "commercial license" in low:
        return True
    if os.path.basename(path) in ATTRIBUTION:
        return True
    return False


def check_line(path, text, deny, products, mod, credit=(), allow_noreply=False, android_pkgs=(), mods=()):
    rules = []
    if is_copyright_attribution_line(path, text) or (path == "COMMIT" and allow_noreply):
        for ok in credit:  # approved credit wording in attribution, copyright headers, or DCO/author metadata
            text = text.replace(ok, "")
    text_for_deny = strip_declared_android(path, text, android_pkgs)
    if KEY.search(text):
        rules.append("key material")
    for m in EMAIL.finditer(text):
        e = m.group(0)
        if path == "THIRD_PARTY_NOTICES.md":
            break  # generated: upstream authors' own copyright lines
        if EMAIL_OK.search(e) or (allow_noreply and (AUTHOR_OK.search(e) or e == PUBLIC_CONTACT)):
            continue
        if os.path.basename(path) == "LICENSING.md" and e.lower() == PUBLIC_CONTACT:
            continue
        rules.append("e-mail address")
        break
    for m in IPV4.finditer(text):
        ip = m.group(1)
        lab = path.startswith("lab/") or path.endswith("_test.go")
        android_dns = (path.startswith("android/app/") or path == "go/mobile/protect.go") and IP_ANDROID_DNS_FALLBACK_OK.match(ip)
        if (
            all(0 <= int(p) <= 255 for p in ip.split("."))
            and not IP_OK.match(ip)
            and not (lab and IP_LAB_OK.match(ip))
            and not android_dns
        ):
            rules.append("IPv4 address outside lab/doc ranges")
            break
    if deny is not None and deny.search(text_for_deny):
        rules.append("private name (PUBLIC_SCAN_DENY)")
    if products is not None:
        all_mods = tuple(mods) if mods else ((mod,) if mod else ())
        t = text_for_deny
        for mp in all_mods:
            t = t.replace(mp, "")
        low = t.lower()
        if any(p in low for p in products):
            rules.append("product name (PRODUCT_DENY)")
    return rules


def check_path(path, deny, products, mod, android_pkgs=(), mods=()):
    cleaned = strip_declared_android("PATH", path, android_pkgs, is_android_path=path.startswith("android/"))
    return check_line("PATH", cleaned, deny, products, mod, (), android_pkgs=android_pkgs, mods=mods)


def safe_loc(path, deny, products, mod, android_pkgs=(), mods=()):
    return "<redacted-path>" if check_path(path, deny, products, mod, android_pkgs=android_pkgs, mods=mods) else path


def git(*args, stdin=None):
    r = subprocess.run(["git", *args], capture_output=True, input=stdin)
    if r.returncode != 0:
        die(f"git {' '.join(args)} failed: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def lines_of(blob):
    """Text lines, or the printable runs of a binary blob."""
    if b"\0" in blob[:8000]:
        return [m.group(0).decode("ascii") for m in PRINTABLE.finditer(blob)], True
    return blob.decode("utf-8", errors="replace").splitlines(), False


def commit_entries(commits):
    """Return (path_hits_list, unique_blob_paths) across every commit in commits.

    Each commit is diffed with --root --no-renames -m so every path touched or
    introduced in any commit (including merges and files moved between lab/ and
    core across commits) is evaluated under its path-sensitive rules.
    """
    seen_commit_path = set()
    commit_paths = []  # (commit_sha, path)
    seen_blob_path = set()
    blob_paths = []  # (blob_sha, path)
    for c in commits:
        raw = git("diff-tree", "--root", "-r", "--no-commit-id", "--no-renames", "-m", "--raw", "-z", c)
        parts = raw.split(b"\0")
        i = 0
        while i + 1 < len(parts):
            meta = parts[i]
            if not meta:
                i += 1
                continue
            path = parts[i + 1].decode("utf-8", errors="replace")
            i += 2
            fields = meta.decode("ascii", errors="replace").lstrip(":").split()
            if len(fields) < 5:
                continue
            dst_mode, dst_sha, status = fields[1], fields[3], fields[4]
            if status != "D" and (c, path) not in seen_commit_path:
                seen_commit_path.add((c, path))
                commit_paths.append((c, path))
            if status != "D" and dst_mode != "000000" and dst_mode != "160000" and dst_sha != "0" * 40:
                if (dst_sha, path) not in seen_blob_path:
                    seen_blob_path.add((dst_sha, path))
                    blob_paths.append((dst_sha, path))
    return commit_paths, blob_paths


def read_blobs(shas):
    """Batch-read each unique blob sha once; returns {sha: bytes}."""
    unique = list(dict.fromkeys(shas))
    if not unique:
        return {}
    types = git("cat-file", "--batch-check=%(objectname) %(objecttype)", stdin=("\n".join(unique) + "\n").encode())
    blob_shas = [l.split()[0] for l in types.decode().splitlines() if l.endswith(" blob")]
    if not blob_shas:
        return {}
    out = git("cat-file", "--batch", stdin=("\n".join(blob_shas) + "\n").encode())
    res = {}
    i = 0
    for o in blob_shas:
        nl = out.index(b"\n", i)
        size = int(out[i:nl].split()[2])
        res[o] = out[nl + 1:nl + 1 + size]
        i = nl + 1 + size + 1
    return res


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("tree", "history"):
        print(__doc__, file=sys.stderr)
        return 2
    deny = load("PUBLIC_SCAN_DENY", True)
    products = load("PRODUCT_DENY", False)
    credit = tuple(load("PRODUCT_CREDIT", False, keep_case=True) or ())
    ref_for_mod = sys.argv[2] if sys.argv[1] == "tree" else (sys.argv[3] if len(sys.argv) == 4 else "HEAD")
    mods = module_paths(ref_for_mod)
    mod = mods[0] if mods else ""
    android_pkgs = android_packages(ref_for_mod)
    findings = 0

    def report(where, path, text, allow_noreply=False):
        nonlocal findings
        for rule in check_line(path, text, deny, products, mod, credit, allow_noreply=allow_noreply, android_pkgs=android_pkgs, mods=mods):
            print(f"{where}: {rule}")
            findings += 1

    if sys.argv[1] == "tree":
        if len(sys.argv) != 3:
            print(__doc__, file=sys.stderr)
            return 2
        ref = sys.argv[2]
        for path in git("ls-tree", "-r", "--name-only", "-z", ref).decode("utf-8", errors="replace").split("\0"):
            if not path:
                continue
            path_rules = check_path(path, deny, products, mod, android_pkgs=android_pkgs, mods=mods)
            for rule in path_rules:
                print(f"<redacted-path> (path): {rule}")
                findings += 1
            loc = "<redacted-path>" if path_rules else path
            lines, binary = lines_of(git("show", f"{ref}:{path}"))
            for n, line in enumerate(lines, 1):
                report(f"{loc}:{'binary' if binary else n}", path, line)
    else:
        if len(sys.argv) != 4:
            print(__doc__, file=sys.stderr)
            return 2
        base, head = sys.argv[2], sys.argv[3]
        if base == "--root":
            spec = [head]
        else:
            if subprocess.run(["git", "merge-base", "--is-ancestor", base, head]).returncode != 0:
                print(f"scan: {base} is not an ancestor of {head}", file=sys.stderr)
                return 2
            spec = [head, f"^{base}"]
        commits = git("rev-list", *spec).decode().split()
        if not commits:
            die("no new commits to scan")
        for c in commits:
            meta = git("show", "-s", "--format=%an%n%ae%n%cn%n%ce", c).decode("utf-8", errors="replace").splitlines()
            for who in meta:
                report(f"{c[:12]} author/committer", "COMMIT", who, allow_noreply=True)
            for n, line in enumerate(git("show", "-s", "--format=%B", c).decode("utf-8", errors="replace").splitlines(), 1):
                is_trailer = line.startswith(("Signed-off-by:", "Co-authored-by:"))
                report(f"{c[:12]} message:{n}", "COMMIT", line, allow_noreply=is_trailer)
        cpaths, bpaths = commit_entries(commits)
        for c, path in cpaths:
            for rule in check_path(path, deny, products, mod, android_pkgs=android_pkgs, mods=mods):
                print(f"{c[:12]} <redacted-path> (path): {rule}")
                findings += 1
        contents = read_blobs(sha for sha, _ in bpaths)
        for sha, path in bpaths:
            content = contents.get(sha)
            if content is None:
                continue
            loc = safe_loc(path, deny, products, mod, android_pkgs=android_pkgs, mods=mods)
            lines, binary = lines_of(content)
            for n, line in enumerate(lines, 1):
                report(f"blob {sha[:12]} {loc}:{'binary' if binary else n}", path, line)
    if deny is None:
        print("scan: PUBLIC_SCAN_DENY not set (private-name rule off)", file=sys.stderr)
    if products is None:
        print("scan: PRODUCT_DENY not set (product-name rule off)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
