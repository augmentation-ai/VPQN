#!/usr/bin/env python3
"""Writes THIRD_PARTY_NOTICES.md: every Go module linked into a VPQN binary or
the Android library (Linux, Android, Windows, macOS builds), with its full
license text. Run from the repo root after changing dependencies:
  python3 scripts/notices.py
"""
import os
import re
import subprocess
import sys

TARGETS = ["linux/amd64", "linux/arm64", "android/arm64", "windows/amd64", "darwin/arm64"]
here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
mods = {}
for t in TARGETS:
    goos, arch = t.split("/")
    env = dict(os.environ, GOOS=goos, GOARCH=arch, CGO_ENABLED="0")
    out = subprocess.run(["go", "list", "-deps", "-f", "{{with .Module}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}",
                          "./cmd/...", "./mobile"], cwd=os.path.join(here, "go"), env=env,
                         capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(out.stderr)
    own = subprocess.run(["go", "list", "-m"], cwd=os.path.join(here, "go"), capture_output=True, text=True).stdout.strip()
    for line in out.stdout.splitlines():
        path, ver, d = line.split("\t")
        if path != own:
            mods[path] = (ver, d)
parts = ["# Third-party notices\n",
         "VPQN is licensed under the GNU Affero General Public License v3.0 (see LICENSE and LICENSING.md).",
         "It links the following third-party Go modules, which keep their own licenses, reproduced below.",
         "Stock headscale (BSD-3-Clause) and the Tailscale clients (BSD-3-Clause) are installed separately",
         "and are not part of this repository.\n"]
for path in sorted(mods):
    ver, d = mods[path]
    names = sorted(f for f in os.listdir(d) if re.match(r"(?i)^(licen[cs]e|copying|notice)(\.(md|txt))?$", f))
    if not names:
        sys.exit(f"no license file for {path} {ver}")
    parts.append(f"## {path} {ver}\n")
    for n in names:
        parts.append("```\n" + open(os.path.join(d, n), encoding="utf-8", errors="replace").read().rstrip() + "\n```\n")
open(os.path.join(here, "THIRD_PARTY_NOTICES.md"), "w").write("\n".join(parts))
print(f"THIRD_PARTY_NOTICES.md: {len(mods)} modules")
