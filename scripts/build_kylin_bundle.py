#!/usr/bin/env python3
"""Build self-contained, offline manager archives using only the Python standard library."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from zipfile import ZIP_STORED, ZipFile, ZipInfo


PLATFORMS = ("linux-amd64", "linux-arm64", "windows-amd64")
BINARIES = ("sentinel-agent", "sentinel-guard", "sentinel-tray", "sentinel-ctl")
NODE_VERSION = re.compile(r"node-v(\d+)\.(\d+)\.(\d+)-linux-(x64|arm64)\.tar\.xz")
CHECKSUM = re.compile(r"^([0-9a-fA-F]{64}) [ *](\S+)$")


def fail(message: str) -> None:
    raise SystemExit(message)


def resolve_input(value: str) -> Path:
    if os.name == "nt" and value.startswith("/") and shutil.which("cygpath"):
        value = subprocess.check_output(["cygpath", "-w", value], text=True).strip()
    return Path(value).resolve()


def within(path: Path, parent: Path, label: str) -> None:
    if not path.resolve().is_relative_to(parent.resolve()):
        fail(f"{label} must stay inside {parent}")


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            result.update(chunk)
    return result.hexdigest()


def write_bytes(path: Path, content: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)


def write_text(path: Path, content: str, mode: int = 0o644) -> None:
    write_bytes(path, content.encode("utf-8"), mode)


def node_runtime(node_cache: Path, arch: str, runtime: Path) -> None:
    sums_file = node_cache / "SHASUMS256.txt"
    if not sums_file.is_file():
        fail(f"Missing official Node checksum inventory: {sums_file}")
    published: dict[str, str] = {}
    for line in sums_file.read_text("utf-8").splitlines():
        fields = line.split()
        if len(fields) == 2 and re.fullmatch(r"[0-9a-fA-F]{64}", fields[0]):
            published[fields[1].lstrip("*")] = fields[0].lower()
    candidates: list[tuple[tuple[int, int, int], Path]] = []
    for path in node_cache.glob(f"node-v*-linux-{arch}.tar.xz"):
        match = NODE_VERSION.fullmatch(path.name)
        if match and match[4] == arch:
            version = (int(match[1]), int(match[2]), int(match[3]))
            if version >= (22, 19, 0):
                candidates.append((version, path))
    if not candidates:
        fail(f"Node >=22.19.0 Linux {arch} tarball is missing from {node_cache}")
    version, archive = max(candidates)
    expected = published.get(archive.name)
    if not expected or digest(archive) != expected:
        fail(f"Node tarball published SHA-256 mismatch: {archive.name}")
    prefix = f"node-v{version[0]}.{version[1]}.{version[2]}-linux-{arch}"
    with tarfile.open(archive, "r:xz") as package:
        for member_name, destination, mode in (
            (f"{prefix}/bin/node", runtime / "bin" / "node", 0o755),
            (f"{prefix}/LICENSE", runtime / "LICENSE", 0o644),
        ):
            member = package.getmember(member_name)
            if not member.isfile():
                fail(f"Node archive member is not a regular file: {member_name}")
            stream = package.extractfile(member)
            if stream is None:
                fail(f"Cannot read Node archive member: {member_name}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            with stream, destination.open("wb") as output:
                shutil.copyfileobj(stream, output)
            destination.chmod(mode)
    binary = (runtime / "bin" / "node").read_bytes()
    machine = int.from_bytes(binary[18:20], "little") if len(binary) >= 20 else 0
    expected_machine = 62 if arch == "x64" else 183
    if binary[:6] != b"\x7fELF\x02\x01" or machine != expected_machine:
        fail(f"Node executable ELF machine mismatch: {archive.name}")
    glibc = [tuple(map(int, item.split(b"."))) for item in re.findall(rb"GLIBC_([0-9]+\.[0-9]+)", binary)]
    glibcxx = [
        tuple(map(int, item.split(b".")))
        for item in re.findall(rb"GLIBCXX_([0-9]+\.[0-9]+\.[0-9]+)", binary)
    ]
    if not glibc or max(glibc) > (2, 28):
        fail(f"Node executable exceeds glibc 2.28: {archive.name}, max={max(glibc, default=None)}")
    if not glibcxx or max(glibcxx) > (3, 4, 25):
        fail(f"Node executable exceeds libstdc++ 3.4.25: {archive.name}, max={max(glibcxx, default=None)}")
    write_text(runtime / "VERSION", f"v{version[0]}.{version[1]}.{version[2]}\n")
    write_text(runtime / "SOURCE-SHA256", f"{expected}  {archive.name}\n")
    print(f"Node {arch}: {archive.name}, SHA256={expected}, GLIBC={max(glibc)}, GLIBCXX={max(glibcxx)}")


def npm_command(node: Path) -> list[str]:
    npm_cli = node.parent / "node_modules" / "npm" / "bin" / "npm-cli.js"
    if npm_cli.is_file():
        return [str(node), str(npm_cli)]
    npm = shutil.which("npm")
    if not npm:
        fail("npm is required on the packaging host")
    return [npm]


def prepare_modules(root: Path, stage: Path, arch: str, node: Path, offline: bool, out: Path) -> Path:
    source = stage / "npm-input"
    (source / "apps" / "server").mkdir(parents=True)
    (source / "apps" / "webui").mkdir(parents=True)
    for relative in ("package.json", "package-lock.json", "apps/server/package.json", "apps/webui/package.json"):
        item = root / relative
        if not item.is_file():
            fail(f"Missing locked workspace manifest: {item}")
        target = source / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, target)
    environment = os.environ.copy()
    temp = out / "tmp"
    seeded_cache = root.parent / "_preflight" / "step1-deps" / "npm-cache"
    cache = seeded_cache if seeded_cache.is_dir() else root.parent / "_preflight" / "npm-cache"
    temp.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    environment.update(
        {
            "TMP": str(temp),
            "TEMP": str(temp),
            "TMPDIR": str(temp),
            "npm_config_cache": str(cache),
            "npm_config_audit": "false",
            "npm_config_fund": "false",
            "npm_config_update_notifier": "false",
        }
    )
    args = npm_command(node) + [
        "ci",
        "--prefix",
        str(source),
        "--omit=dev",
        "--omit=optional",
        "--ignore-scripts",
        "--workspace=@sentinel-inspect/server",
        f"--cache={cache}",
        "--os=linux",
        f"--cpu={arch}",
        "--libc=glibc",
    ]
    if offline:
        args.append("--offline")
    print(f"Installing locked production dependencies for Linux {arch} (optional/dev omitted)")
    subprocess.run(args, cwd=root, env=environment, check=True)
    modules = source / "node_modules"
    if not modules.is_dir():
        fail("npm ci did not produce node_modules")
    return modules


def copy_runtime_app(root: Path, modules: Path, app: Path) -> None:
    for relative in ("apps/server", "apps/webui"):
        source = root / relative
        if not (source / "dist").is_dir():
            fail(f"Missing compiled application: {source / 'dist'}")
        target = app / relative
        target.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / "package.json", target / "package.json")
        shutil.copytree(source / "dist", target / "dist")
    if not (app / "apps" / "server" / "dist" / "index.js").is_file():
        fail("Manager entry is missing")
    if not (app / "apps" / "webui" / "dist" / "index.html").is_file():
        fail("Console entry is missing")
    if not (app / "apps" / "webui" / "dist" / "fill.html").is_file():
        fail("Public fill entry is missing")

    def omit_workspace_links(path: str, names: list[str]) -> set[str]:
        if Path(path).resolve() == modules.resolve():
            return {name for name in names if name in {".bin", "@sentinel-inspect"}}
        return set()

    shutil.copytree(modules, app / "node_modules", symlinks=True, ignore=omit_workspace_links)
    production = app / "node_modules"
    for item in production.rglob("*"):
        if item.is_symlink():
            fail(f"Production dependency contains a symlink: {item}")
        if item.is_file() and item.suffix.lower() == ".node":
            fail(f"Native Node addon is forbidden: {item}")
    if (production / "@napi-rs" / "canvas").exists():
        fail("Optional native canvas package remains in production dependencies")
    if (production / "pdf-parse").exists() or (production / "better-sqlite3").exists():
        fail("Forbidden runtime dependency remains in production dependencies")


def verify_agent_binaries(root: Path, platform: str) -> Path:
    source = root / "dist" / "agents" / platform
    manifest = source / "SHA256SUMS"
    if not manifest.is_file():
        fail(f"Agent checksum inventory is missing: {manifest}")
    expected_names = {name + (".exe" if platform.startswith("windows-") else "") for name in BINARIES}
    observed: dict[str, str] = {}
    for line in manifest.read_text("ascii").splitlines():
        match = CHECKSUM.fullmatch(line)
        if not match or match[2] in observed:
            fail(f"Invalid agent SHA256SUMS: {manifest}")
        observed[match[2]] = match[1].lower()
    if set(observed) != expected_names:
        fail(f"Incomplete agent binary inventory: {platform}")
    for name, expected in observed.items():
        item = source / name
        if not item.is_file() or item.is_symlink() or digest(item) != expected:
            fail(f"Agent binary SHA-256 mismatch: {item}")
    return source


def make_zip(source: Path, destination: Path) -> None:
    files = sorted((item for item in source.rglob("*") if item.is_file()), key=lambda item: item.relative_to(source).as_posix())
    with ZipFile(destination, "w", compression=ZIP_STORED) as archive:
        for item in files:
            name = item.relative_to(source).as_posix()
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            executable = name == "install.sh" or (name.startswith("bin/sentinel-") and not name.endswith(".exe"))
            info.external_attr = ((0o100755 if executable else 0o100644) << 16)
            info.compress_type = ZIP_STORED
            archive.writestr(info, item.read_bytes())
    with ZipFile(destination) as verify:
        names = verify.namelist()
        if verify.testzip() or len(names) != len(set(names)):
            fail(f"Agent archive CRC or duplicate entry failure: {destination}")
        for line in verify.read("SHA256SUMS").decode("ascii").splitlines():
            match = CHECKSUM.fullmatch(line)
            if not match or hashlib.sha256(verify.read(match[2])).hexdigest() != match[1].lower():
                fail(f"Agent archive checksum mismatch: {destination}")


def package_agents(root: Path, stage: Path, payload: Path) -> None:
    downloads = payload / "agent-downloads"
    downloads.mkdir()
    for platform in PLATFORMS:
        source = verify_agent_binaries(root, platform)
        package = stage / f"agent-{platform}"
        binaries = package / "bin"
        binaries.mkdir(parents=True)
        for name in BINARIES:
            filename = name + (".exe" if platform.startswith("windows-") else "")
            shutil.copy2(source / filename, binaries / filename)
        shutil.copy2(source / "SHA256SUMS", binaries / "SHA256SUMS")
        installer = root / "deploy" / "agent" / ("windows/install.ps1" if platform.startswith("windows-") else "linux-kylin/install.sh")
        if not installer.is_file():
            fail(f"Agent installer is missing: {installer}")
        shutil.copy2(installer, package / installer.name)
        inventory = sorted((item for item in package.rglob("*") if item.is_file()), key=lambda item: item.relative_to(package).as_posix())
        write_text(package / "SHA256SUMS", "".join(
            f"{digest(item)}  {item.relative_to(package).as_posix()}\n" for item in inventory
        ))
        make_zip(package, downloads / f"{platform}.zip")
        print(f"Agent archive {platform}: SHA256={digest(downloads / f'{platform}.zip')}")


def package_rules(root: Path, payload: Path) -> None:
    source = root / "offline-assets" / "rules.json"
    if not source.is_file():
        fail(f"Offline rule source is missing: {source}")
    data = json.loads(source.read_text("utf-8"))
    if set(data) != {"version", "rules"} or data["version"] != 1 or not isinstance(data["rules"], list) or not data["rules"]:
        fail("Offline rule source has an invalid schema")
    output = payload / "offline-assets" / "rules-bundle.zip"
    output.parent.mkdir()
    with ZipFile(output, "w", compression=ZIP_STORED) as archive:
        info = ZipInfo("rules.json", date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        archive.writestr(info, source.read_bytes())
    with ZipFile(output) as verify:
        if verify.namelist() != ["rules.json"] or verify.testzip():
            fail("Offline rule archive is not a single valid rules.json")
    print(f"Offline rules: {len(data['rules'])} read-only entries, SHA256={digest(output)}")


def manifests(payload: Path) -> None:
    if any(item.is_symlink() for item in payload.rglob("*")):
        fail("Bundle contains a symbolic link")
    files = sorted(
        (item for item in payload.rglob("*") if item.is_file()),
        key=lambda item: item.relative_to(payload).as_posix().encode(),
    )
    write_text(payload / "FILES", "".join(f"./{item.relative_to(payload).as_posix()}\n" for item in files))
    files.append(payload / "FILES")
    files.sort(key=lambda item: item.relative_to(payload).as_posix().encode())
    write_text(
        payload / "MANIFEST-SHA256",
        "".join(f"{digest(item)}  ./{item.relative_to(payload).as_posix()}\n" for item in files),
    )


def archive_bundle(payload: Path, output: Path) -> None:
    temporary = output.with_name(f".{output.name}.tmp")

    def modes(info: tarfile.TarInfo) -> tarfile.TarInfo:
        name = info.name
        if info.isdir():
            info.mode = 0o755
        elif info.isfile():
            executable = (
                name.endswith("/run.sh")
                or name.endswith("/install.sh")
                or name.endswith("/runtime/node/bin/node")
            )
            info.mode = 0o755 if executable else 0o644
        return info

    try:
        with tarfile.open(temporary, "w:gz", format=tarfile.PAX_FORMAT, compresslevel=6) as archive:
            archive.add(payload, arcname=payload.name, filter=modes)
        with tarfile.open(temporary, "r:gz") as verify:
            names = verify.getnames()
            if not names or len(names) != len(set(names)):
                fail("Bundle archive has missing or duplicate entries")
            if any(name.startswith("/") or ".." in Path(name).parts for name in names):
                fail("Bundle archive contains an unsafe path")
            if any(member.issym() or member.islnk() for member in verify.getmembers()):
                fail("Bundle archive contains an unexpected link")
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()


def build_arch(root: Path, out: Path, node_cache: Path, arch: str, node: Path, offline: bool) -> Path:
    stage = Path(tempfile.mkdtemp(prefix=f".stage-{arch}-", dir=out)).resolve()
    within(stage, out, "Temporary bundle stage")
    try:
        payload = stage / f"sentinel-inspect-kylin-{arch}-offline"
        payload.mkdir()
        node_runtime(node_cache, arch, payload / "runtime" / "node")
        modules = prepare_modules(root, stage, arch, node, offline, out)
        copy_runtime_app(root, modules, payload / "app")
        package_agents(root, stage, payload)
        package_rules(root, payload)
        shutil.copytree(root / "deploy" / "kylin", payload / "deploy" / "kylin")
        shutil.copytree(root / "deploy" / "agent", payload / "deploy" / "agent")
        shutil.copy2(root / "deploy" / "kylin" / "run.sh", payload / "run.sh")
        (payload / "run.sh").chmod(0o755)
        manifests(payload)
        archive_path = out / f"{payload.name}.tar.gz"
        archive_bundle(payload, archive_path)
        print(f"Bundle ready: {archive_path} SHA256={digest(archive_path)}")
        return archive_path
    finally:
        within(stage, out, "Temporary bundle stage")
        if stage.is_dir() and not stage.is_symlink():
            shutil.rmtree(stage)


def main() -> None:
    if len(sys.argv) < 2:
        fail("Repository path is required")
    root = resolve_input(sys.argv[1])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("x64", "arm64", "all"), default="all")
    parser.add_argument("--node-tarball-dir")
    parser.add_argument("--out")
    parser.add_argument("--npm-offline", action="store_true")
    parser.add_argument("--use-existing-build", action="store_true")
    args = parser.parse_args(sys.argv[2:])
    if not (root / "apps" / "server" / "package.json").is_file():
        fail(f"Not a SentinelInspect repository: {root}")
    node_cache = resolve_input(args.node_tarball_dir) if args.node_tarball_dir else (root.parent / "_preflight" / "node-linux").resolve()
    within(node_cache, root.parent, "Node tarball cache")
    out = resolve_input(args.out) if args.out else (root / "dist" / "bundles").resolve()
    within(out, root, "Bundle output")
    out.mkdir(parents=True, exist_ok=True)
    node_name = shutil.which("node")
    if not node_name:
        fail("Node.js >=22.19.0 is required on the packaging host")
    node = Path(node_name).resolve()
    result = subprocess.check_output([str(node), "-v"], text=True).strip()
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", result)
    if not match or tuple(int(part) for part in match.groups()) < (22, 19, 0):
        fail(f"Node.js >=22.19.0 is required, found {result}")
    if not args.use_existing_build:
        print("Building server and console")
        subprocess.run(npm_command(node) + ["run", "build"], cwd=root, check=True)
    arches = ("x64", "arm64") if args.arch == "all" else (args.arch,)
    archives = [build_arch(root, out, node_cache, arch, node, args.npm_offline) for arch in arches]
    write_text(out / "SHA256SUMS", "".join(f"{digest(item)}  {item.name}\n" for item in archives))
    print(f"Verified {len(archives)} complete offline bundle(s) under {out}")


if __name__ == "__main__":
    main()
