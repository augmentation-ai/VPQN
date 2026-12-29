"""Verified native launcher. No third-party runtime dependencies."""
import gzip
import hashlib
import io
import os
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

PACKAGE = "vpqn"
VERSION = "0.2.1"
TAG = "v0.2.1"
BASE = "https://github.com/augmentation-ai/VPQN/releases/download/" + TAG + "/"
MANIFEST_PIN = "e15e663955bd6281198e7004d308672835ea81492b75c525f0b22b3f7950094b"
NOTICE = "VPQN and AugShell: pre-external-audit"
LIMIT = 128 * 1024 * 1024


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def target():
    cpu = {"arm64": "aarch64", "aarch64": "aarch64",
           "x86_64": "x86_64", "amd64": "x86_64"}.get(platform.machine().lower())
    system = platform.system()
    if system == "Windows" and cpu == "x86_64":
        return "x86_64-pc-windows-msvc"
    require(cpu and system in ("Linux", "Darwin"), "unsupported platform")
    return cpu + ("-unknown-linux-gnu" if system == "Linux" else "-apple-darwin")


def read_limit(stream, maximum):
    data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, "empty or oversized input")
    return data


class HTTPS(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(newurl.startswith("https://"), "insecure redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(name, directory, maximum):
    if directory is not None:
        path = Path(directory) / name
        require(not path.is_symlink() and path.is_file(), "missing regular file: " + name)
        with path.open("rb") as stream:
            return read_limit(stream, maximum)
    with urllib.request.build_opener(HTTPS()).open(BASE + name, timeout=45) as stream:
        return read_limit(stream, maximum)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked(name, directory):
    manifest = fetch("SHA256SUMS", directory, 65536)
    if directory is None and MANIFEST_PIN:
        require(digest(manifest) == MANIFEST_PIN, "release manifest pin mismatch")
    rows = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([a-fA-F0-9]{64}) [ *]([A-Za-z0-9_.-]+)", line)
        require(match and match[2] not in rows, "invalid or duplicate checksum")
        rows[match[2]] = match[1].lower()
    require(name in rows, "missing checksum")
    data = fetch(name, directory, LIMIT)
    require(digest(data) == rows[name], "SHA256 mismatch")
    return data


def unpack(data, root, wanted, windows):
    # No archive-provided path is ever passed to the filesystem.
    found = {}
    seen = set()
    if windows:
        archive = zipfile.ZipFile(io.BytesIO(data))
    else:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            archive = tarfile.open(fileobj=io.BytesIO(read_limit(gz, LIMIT)), mode="r:")
    with archive:
        members = archive.infolist() if windows else archive
        for member in members:
            require(len(seen) < 128, "too many entries")
            if windows:
                name, folder = member.orig_filename, member.is_dir()
                kind = stat.S_IFMT(member.external_attr >> 16)
                require(kind in (0, stat.S_IFDIR if folder else stat.S_IFREG)
                        and not member.external_attr & 0x400, "special entry")
            else:
                name, folder = member.name, member.isdir()
                require(folder or member.type in (tarfile.REGTYPE, tarfile.AREGTYPE),
                        "special entry")
            if folder:
                require(name in (root, root + "/"), "unsafe folder")
                name = root
            else:
                parts = name.split("/")
                require(len(parts) == 2 and parts[0] == root and
                        re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", parts[1]),
                        "unsafe path")
            require(name.lower() not in seen, "duplicate member")
            seen.add(name.lower())
            if not folder and parts[1] in wanted:
                with (archive.open(member) if windows else archive.extractfile(member)) as src:
                    found[parts[1]] = read_limit(src, LIMIT // 2)
    require(set(found) == set(wanted), "missing executable")
    return found


def payload(tool, directory):
    triple = target()
    windows = triple.endswith("msvc")
    require(not (windows and tool == "augshell"), "AugShell is POSIX only")
    root = tool + "-" + TAG + "-" + triple
    name = root + (".zip" if windows else ".tar.gz")
    binary = ("augsh" if tool == "augshell" else tool) + (".exe" if windows else "")
    return unpack(checked(name, directory), root, [binary], windows)[binary]


def launch(tool, args):
    print(NOTICE, file=sys.stderr)
    directory = destination = None
    while args and args[0] in ("--local-dir", "--install-dir"):
        key = args.pop(0)
        require(args and args[0] and not args[0].startswith("--"), "expected directory")
        if key == "--local-dir":
            directory = args.pop(0)
        else:
            destination = Path(args.pop(0))
    if args == ["--wrapper-version"]:
        print(PACKAGE, VERSION)
        return 0
    if args[:1] == ["--"]:
        args.pop(0)
    require(not destination or not args, "unexpected installation arguments")
    tools = [tool]
    if destination and tool == "vpqn" and os.name != "nt":
        tools.append("augshell")
    files = {item + (".exe" if os.name == "nt" else ""): payload(item, directory)
             for item in tools}
    if destination:
        destination.mkdir(mode=0o755, parents=True, exist_ok=True)
        require(destination.resolve() == destination.absolute(), "unsafe destination")
        for name in files:
            require(not os.path.lexists(destination / name), "destination already exists")
        for name, data in files.items():
            with tempfile.NamedTemporaryFile(dir=destination, delete=False) as out:
                temp = Path(out.name)
                out.write(data)
            try:
                temp.chmod(0o755)
                os.link(temp, destination / name)
            finally:
                temp.unlink()
        return 0
    with tempfile.TemporaryDirectory() as work:
        name, data = next(iter(files.items()))
        path = Path(work) / name
        path.write_bytes(data)
        path.chmod(0o700)
        return subprocess.call([str(path)] + args)


def run(tool):
    try:
        return launch(tool, sys.argv[1:])
    except (OSError, EOFError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        print(tool + ": " + (str(exc) if isinstance(exc, ValueError) else
              "download, archive or filesystem failure"), file=sys.stderr)
        return 1


def main():
    return run(PACKAGE)


def augshell():
    return run("augshell")


if __name__ == "__main__":
    sys.exit(main())
