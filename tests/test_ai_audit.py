"""The managed AI install under OrcaSlicer's plugin audit hook.

PluginAuditManager denies a path whose component below data_dir() is named like
`config` (or ends in .conf/.ini), and the official Node.js archive ships npm's
own `@npmcli/config`. Only this Python process is audited; Node is not.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

import pytest

import ai.bootstrap as bootstrap

_AUDITED_ROOT: list[Path] = []
_PATH_EVENTS = {"open", "os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.scandir", "os.listdir",
                "os.symlink", "os.link", "os.chmod", "shutil.copyfile", "shutil.rmtree"}


def _orca_audit(event, args):
    if not _AUDITED_ROOT or event not in _PATH_EVENTS:
        return
    for arg in args:
        if not isinstance(arg, (str, bytes, os.PathLike)):
            continue
        try:
            below = Path(os.fsdecode(arg)).relative_to(_AUDITED_ROOT[0])
        except ValueError:
            continue
        if any(bootstrap._audit_denied_member(part) for part in below.parts):
            raise PermissionError(f'Plugin attempted audited operation "{event}" without permission: '
                                  f"denied path: {os.fsdecode(arg)}")


sys.addaudithook(_orca_audit)  # inert until the fixture names a data root


@pytest.fixture
def orca_audit(tmp_path):
    _AUDITED_ROOT[:] = [tmp_path]
    yield
    _AUDITED_ROOT.clear()


requires_node = pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")

# Stands in for npm: fails unless npm_install.mjs restored @npmcli/config first,
# then writes a Pi package carrying a `config` folder, as real dependencies do.
FAKE_NPM = r"""
const fs = require('fs'), path = require('path');
if (!fs.existsSync(path.join(__dirname, '..', 'node_modules', '@npmcli', 'config', 'lib', 'index.js'))) process.exit(3);
const argv = process.argv, prefix = argv[argv.indexOf('--prefix') + 1];
const pkg = path.join(prefix, 'node_modules', '@earendil-works', 'pi-coding-agent');
fs.mkdirSync(path.join(pkg, 'dist', 'bundle'), { recursive: true });
fs.mkdirSync(path.join(pkg, 'config'));
fs.writeFileSync(path.join(pkg, 'config', 'defaults.js'), '');
fs.writeFileSync(path.join(pkg, 'dist', 'bundle', 'cli.js'), '// fake Pi CLI');
fs.writeFileSync(path.join(pkg, 'package.json'), '{"version":"0.87.1"}');
"""

DENIED_NPM_MEMBERS = ("node_modules/@npmcli/config/package.json", "node_modules/@npmcli/config/lib/index.js",
                      "node_modules/@npmcli/config/lib/definitions/index.js")


class Response(io.BytesIO):
    def __init__(self, body: bytes, url: str):
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))}
        self.url = url

    def geturl(self):
        return self.url


def serve(body: bytes):
    return lambda request, timeout: Response(body, request.full_url)


def fake_node_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("node-v24.21.0-win-x64/node.exe", b"node-placeholder")
        archive.writestr("node-v24.21.0-win-x64/node_modules/npm/bin/npm-cli.js", FAKE_NPM)
        for name in DENIED_NPM_MEMBERS:
            archive.writestr(f"node-v24.21.0-win-x64/node_modules/npm/{name}", b"{}")
    return buffer.getvalue()


def _denied_paths(root: Path) -> list[Path]:
    return [path for path in root.rglob("*")
            if any(bootstrap._audit_denied_member(part) for part in path.relative_to(root).parts)]


def test_pending_name_renames_only_audit_denied_components():
    assert bootstrap._pending_name("npm/node_modules/@npmcli/config/lib/index.js") == \
        "npm/node_modules/@npmcli/config.orcad-pending/lib/index.js"
    assert bootstrap._pending_name("a/certs/b.ini") == "a/certs.orcad-pending/b.ini.orcad-pending"
    assert bootstrap._pending_name("npm/lib/commands/config.js") == "npm/lib/commands/config.js"
    assert not any(bootstrap._audit_denied_member(part)
                   for part in PurePosixPath(bootstrap._pending_name("x/conf/secret/y.conf")).parts)


def test_zip_extraction_never_touches_an_audit_denied_path(tmp_path, orca_audit):
    archive = tmp_path / "node.zip"
    archive.write_bytes(fake_node_zip())
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    bootstrap._extract_zip(archive, runtime)
    npm = runtime / "node-v24.21.0-win-x64/node_modules/npm"
    assert (npm / "node_modules/@npmcli/config.orcad-pending/lib/index.js").is_file()
    assert not _denied_paths(runtime)


def test_tar_extraction_never_touches_an_audit_denied_path(tmp_path, orca_audit):
    archive = tmp_path / "node.tar.xz"
    with tarfile.open(archive, "w:xz") as bundle:
        for name, body in (("bin/node", b"node"), ("lib/node_modules/npm/bin/npm-cli.js", b"npm"),
                           *((f"lib/node_modules/npm/{name}", b"{}") for name in DENIED_NPM_MEMBERS)):
            info = tarfile.TarInfo(f"node-v24.21.0-darwin-arm64/{name}")
            info.size, info.mode = len(body), 0o755
            bundle.addfile(info, io.BytesIO(body))
        link = tarfile.TarInfo("node-v24.21.0-darwin-arm64/lib/node_modules/npm/config-link")
        link.type, link.linkname = tarfile.SYMTYPE, "node_modules/@npmcli/config/lib/index.js"
        bundle.addfile(link)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    bootstrap._extract_tar(archive, runtime)
    npm = runtime / "node-v24.21.0-darwin-arm64/lib/node_modules/npm"
    assert (npm / "node_modules/@npmcli/config.orcad-pending/lib/index.js").is_file()
    assert os.readlink(npm / "config-link") == "node_modules/@npmcli/config.orcad-pending/lib/index.js"
    assert not _denied_paths(runtime)


@requires_node
def test_npm_helper_restores_pending_names_sweeps_trash_and_runs_npm(tmp_path):
    staging = tmp_path / ".install"
    nested = staging / "runtime/npm/node_modules/@npmcli/config.orcad-pending/conf.orcad-pending"
    nested.mkdir(parents=True)
    (nested / "x.ini.orcad-pending").write_text("", encoding="utf-8")
    (tmp_path / ".trash-0123/runtime/config").mkdir(parents=True)
    helper = staging / "npm_install.mjs"
    shutil.copyfile(Path(bootstrap.__file__).with_name("npm_install.mjs"), helper)
    npm_cli = tmp_path / "npm-cli.js"
    npm_cli.write_text("require('fs').writeFileSync(process.argv[3], JSON.stringify(process.argv.slice(1)));",
                       encoding="utf-8")
    seen = tmp_path / "argv.json"
    subprocess.run([shutil.which("node"), str(helper), str(staging / "runtime"), str(npm_cli), "install", str(seen)],
                   check=True, timeout=30)
    assert json.loads(seen.read_text(encoding="utf-8")) == [str(npm_cli), "install", str(seen)]
    assert (staging / "runtime/npm/node_modules/@npmcli/config/conf/x.ini").is_file()
    assert not list((staging / "runtime").rglob("*.orcad-pending"))
    assert not list(tmp_path.glob(".trash-*"))


@requires_node
def test_ai_install_and_reinstall_pass_the_orcaslicer_audit_hook(tmp_path, monkeypatch, orca_audit):
    monkeypatch.setattr(bootstrap, "_system_pi", lambda: None)
    payload = fake_node_zip()
    monkeypatch.setitem(bootstrap.NODE_HASHES, "win-x64", hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(bootstrap, "child_env", lambda: {"PATH": os.environ.get("PATH", "")})
    run_install, commands = bootstrap._run_install, []

    def install(argv, env, cancel):  # the archive's node.exe is a placeholder; run the host's Node
        commands.append(argv[1:])
        run_install([shutil.which("node"), *argv[1:]], env, cancel)

    monkeypatch.setattr(bootstrap, "_run_install", install)
    paths = bootstrap.ensure_ai(root=tmp_path, system="win32", machine="x86_64", opener=serve(payload))
    target = tmp_path / "runtime-24.21.0-pi-0.87.1"
    assert Path(paths["pi"]).is_relative_to(target)
    assert (target / "runtime/node-v24.21.0-win-x64/node_modules/npm/node_modules/@npmcli/config").is_dir()
    assert commands[0][0] == str(tmp_path / ".install" / "npm_install.mjs")

    # A rejected install is replaced; this process cannot delete its `config`
    # folders, and the next npm_install.mjs run sweeps what it left behind.
    (tmp_path / "current.json").unlink()
    assert bootstrap.ensure_ai(root=tmp_path, system="win32", machine="x86_64", opener=serve(payload)) == paths
    assert commands[1] == commands[0]
    assert not list(tmp_path.glob(".trash-*")) and not (tmp_path / ".install").exists()
