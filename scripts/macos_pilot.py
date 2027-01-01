"""GitHub-hosted macOS pilot. Never run candidate code with the identity present."""
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import signal
import shlex
import subprocess
import sys
import tempfile

APP = Path("extracted/PiNT.app")
KEYS = ("MACOS_CERTIFICATE_P12_BASE64", "MACOS_CERTIFICATE_PASSWORD", "APPLE_ID",
        "APPLE_TEAM_ID", "APPLE_APP_SPECIFIC_PASSWORD", "PILOT_ARCHIVE_PASSWORD")


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def codesign_failure(args, stderr):
    # Allowlist fixed labels only. Apple diagnostics can include identity details.
    categories = (
        (b"unable to build chain", "certificate chain"),
        (b"not trusted", "certificate trust"),
        (b"no identity found", "identity lookup"),
        (b"could not be found in the keychain", "keychain lookup"),
        (b"user interaction is not allowed", "key access"),
        (b"errsecinternalcomponent", "internal security error"),
        (b"timestamp service", "timestamp service"),
        (b"resource fork", "resource metadata"),
        (b"bundle format", "bundle layout"),
        (b"not signed at all", "missing signature"),
    )
    reason = next((label for marker, label in categories if marker in stderr.lower()), "unknown")
    operation = "sign" if "--sign" in args else "verify" if "--verify" in args else "inspect"
    kind = {".so": "extension", ".dylib": "library", ".framework": "framework",
            ".app": "app", ".dmg": "image"}.get(Path(args[-1]).suffix, "native binary")
    return f"codesign {operation} failed for {kind} ({reason})"


def run(*args, data=b"", cwd=None):
    # Commands may contain private arguments. Never log argv, output or exceptions.
    result = subprocess.run(args, input=data, capture_output=True, cwd=cwd)
    if result.returncode and args[0] == "codesign":
        raise SystemExit(codesign_failure(args, result.stderr))
    require(result.returncode == 0, f"{args[0]} failed ({result.returncode})")
    # codesign writes display information to stderr. Keep diagnostics out of JSON/plist.
    output = result.stderr if args[:2] == ("codesign", "-dvvv") else result.stdout
    return output.decode(errors="replace")


def inventory(app):
    root = app.resolve()
    require(not app.is_symlink() and app.is_dir(), "Missing app")
    targets = []
    for path in app.rglob("*"):
        if path.is_symlink():
            require(not os.path.isabs(os.readlink(path)) and
                    root in path.resolve(strict=True).parents, "Unsafe symlink")
        elif path.is_dir():
            if path.suffix in (".framework", ".app", ".xpc", ".appex", ".plugin"):
                targets.append(path)
        else:
            require(path.is_file() and path.stat().st_nlink == 1, "Unexpected file")
            with path.open("rb") as stream:
                magic = stream.read(4).hex()
            if magic in {"feedface", "feedfacf", "cefaedfe", "cffaedfe",
                         "cafebabe", "cafebabf", "bebafeca", "bfbafeca"}:
                run("lipo", path, "-verify_arch", platform.machine())
                targets.append(path)
    for name in ("MacOS/PiNT", "Frameworks/engine/iperf3"):
        binary = app / "Contents" / name
        require(binary in targets and run("lipo", "-archs", binary).strip()
                == platform.machine(), "Missing or wrong architecture")
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    version = info["CFBundleShortVersionString"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", version) and info["CFBundleVersion"] == version
            and info["CFBundleIdentifier"] == "com.pinetworktools.pint"
            and info["CFBundleExecutable"] == "PiNT", "Invalid app metadata")
    run("codesign", "--verify", "--deep", "--strict", app)
    return version, sorted(targets, key=lambda p: -len(p.parts)) + [app]


@contextmanager
def identity(work, conf):
    chain = work / "pilot.keychain-db"
    search = ("security", "list-keychains", "-d", "user")
    original = shlex.split(run(*search))
    password = secrets.token_hex(32)
    p12 = work / "import.p12"
    p12.write_bytes(base64.b64decode(conf[KEYS[0]], validate=True))
    try:
        run("security", "create-keychain", "-p", password, chain)
        # Include the temporary keychain in Security.framework's search list.
        # Keep the existing intermediates and still scope codesign to this keychain.
        run(*search, "-s", chain, *original)
        run("security", "set-keychain-settings", "-lut", "7200", chain)
        run("security", "unlock-keychain", "-p", password, chain)
        run("security", "import", p12, "-k", chain, "-P", conf[KEYS[1]],
            "-T", "/usr/bin/codesign")
        p12.unlink()
        run("security", "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:",
            "-s", "-k", password, chain)
        listing = run("security", "find-identity", "-v", "-p", "codesigning", chain)
        matches = re.findall(r'([0-9A-F]{40}) "Developer ID Application: .*? \(([A-Z0-9]+)\)"', listing)
        require(len(matches) == 1 and matches[0][1] == conf["APPLE_TEAM_ID"],
                "Expected one valid Developer ID Application identity for this team")
        yield ("--keychain", chain, "--sign", matches[0][0], "--force", "--timestamp")
    finally:
        p12.unlink(missing_ok=True)
        if chain.exists():
            try:
                run(*search, "-s", *original)
            finally:
                run("security", "delete-keychain", chain)


def verify(path, team, runtime=True):
    run("codesign", "--verify", "--strict", "--all-architectures", path)
    details = run("codesign", "-dvvv", path).splitlines()
    require("TeamIdentifier=" + team in details
            and any(x.startswith("Authority=Developer ID Application:") for x in details)
            and any(x.startswith("Timestamp=") for x in details)
            and (not runtime or any("flags=" in x and "runtime" in x for x in details)),
            "Incorrect signature, timestamp or runtime")


def notarize(upload, target, conf):
    response = run("xcrun", "notarytool", "submit", upload, "--wait", "--timeout", "35m",
                   "--output-format", "json", "--apple-id", conf["APPLE_ID"],
                   "--team-id", conf["APPLE_TEAM_ID"], "--password",
                   conf["APPLE_APP_SPECIFIC_PASSWORD"])
    result = json.loads(response)
    require(result.get("status") == "Accepted" and result.get("id"), "Notarization incomplete")
    run("xcrun", "stapler", "staple", target)
    run("xcrun", "stapler", "validate", target)
    return result["id"]


def check_app(app):
    run("codesign", "--verify", "--deep", "--strict", app)
    run("xcrun", "stapler", "validate", app)
    run("spctl", "--assess", "--type", "execute", app)
    return {p.relative_to(app): os.readlink(p) if p.is_symlink() else
            (hashlib.sha256(p.read_bytes()).digest(), p.stat().st_mode & 0o111)
            for p in app.rglob("*") if p.is_symlink() or p.is_file()}


def package(work, conf, version, targets):
    arch = {"arm64": "arm64", "x86_64": "x64"}[platform.machine()]
    require(os.environ["PILOT_ARCH"] == arch, "Unexpected runner architecture")
    require(f'APP_VERSION = "{version}"' in Path("updater.py").read_text().splitlines(),
            "Updater version mismatch")
    out = work / "assets"
    out.mkdir()
    archive = out / f"PiNT-{version}-macos-{arch}.zip"
    dmg = archive.with_suffix(".dmg")
    ditto = ("ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", APP)
    with identity(work, conf) as options:
        print("Signing nested code and app", flush=True)
        for path in targets:
            run("codesign", *options, "--options", "runtime", path)
        for path in targets:
            verify(path, conf["APPLE_TEAM_ID"])
        run("codesign", "--verify", "--deep", "--strict", APP)
        print("Submitting app", flush=True)
        submission = work / "submission.zip"
        run(*ditto, submission)
        app_id = notarize(submission, APP, conf)
        expected = check_app(APP)
        run(*ditto, archive)
        run("bash", "scripts/make_dmg.sh", APP, dmg)
        run("codesign", *options, dmg)
    print("Submitting disk image", flush=True)
    dmg_id = notarize(dmg, dmg, conf)
    verify(dmg, conf["APPLE_TEAM_ID"], runtime=False)
    run("spctl", "--assess", "--type", "open", "--context", "context:primary-signature", dmg)
    run("hdiutil", "verify", dmg)
    run("ditto", "-x", "-k", archive, work / "zip")
    require(check_app(work / "zip/PiNT.app") == expected, "ZIP changed app")
    mount = work / "mount"
    mount.mkdir()
    run("hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", mount, dmg)
    try:
        require(check_app(mount / "PiNT.app") == expected and
                os.readlink(mount / "Applications") == "/Applications", "DMG changed app")
    finally:
        run("hdiutil", "detach", mount)
    (out / "receipt.json").write_text(json.dumps(dict(commit=os.environ["GITHUB_SHA"],
                                                      app=app_id, dmg=dmg_id)))
    sums = run("shasum", "-a", "256", archive.name, dmg.name, cwd=out)
    (out / "SHA256SUMS.txt").write_text(sums)
    run("shasum", "-a", "256", "-c", "SHA256SUMS.txt", cwd=out)
    outer = Path("private-pilot.dmg")
    run("hdiutil", "create", "-srcfolder", out, "-volname", "Private PiNT pilot",
        "-format", "UDZO", "-encryption", "AES-256", "-stdinpass", outer,
        data=conf["PILOT_ARCHIVE_PASSWORD"].encode() + b"\0")
    metadata = plistlib.loads(run("hdiutil", "isencrypted", "-plist", outer).encode())
    require(metadata["encrypted"] is True and metadata["passphrase-count"] == 1,
            "Unsealed pilot")
    print("Encrypted pilot SHA-256", hashlib.sha256(outer.read_bytes()).hexdigest())


def main(mode):
    os.umask(0o077)
    conf = {k: os.environ.pop(k, "") for k in KEYS}
    os.environ["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    if mode == "inspect":
        inventory(APP)
        return
    require(mode == "sign" and os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.getenv("GITHUB_REF") == "refs/heads/main"
            and os.getenv("GITHUB_REPOSITORY") == "ReeceRRG12/PiNT-Desktop"
            and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted", "Hosted dispatch only")
    require(all(v.strip() for v in conf.values()) and len(conf[KEYS[-1]]) >= 24
            and re.fullmatch("[A-Z0-9]{10}", conf["APPLE_TEAM_ID"]), "Invalid pilot secrets")
    with tempfile.TemporaryDirectory() as folder:
        package(Path(folder), conf, *inventory(APP))


if __name__ == "__main__":
    def cancelled(*_):
        raise SystemExit("Cancelled")

    signal.signal(signal.SIGTERM, cancelled)
    try:
        main(sys.argv[1])
    except Exception as exc:
        sys.exit("Pilot stopped: " + type(exc).__name__)
