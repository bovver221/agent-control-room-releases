"""Sign and publish an Agent Control Room update. Runs in the PUBLIC updates repository (.github/workflows/publish.yml).

Nothing here comes from the private source repository: this file, publish.yml and requirements.txt are copied
into the updates repository once by its owner (see README.md). The source repository's build is treated as
untrusted DATA: it is downloaded, checked and signed, but none of its code runs here, so a collaborator who can
push to the source repository can't reach the signing key.

Standard library only, plus `cryptography` (pinned with hashes in requirements.txt) for Ed25519 in `sign`.

  python -I publish_update.py fetch --out DIR
      Job 1 (MAIN_REPO_READ_TOKEN, no signing key). Environment: GH_TOKEN, MAIN_REPO, UPDATES_REPO, TAG,
      RUN_ID (optional), EXPECT_COMMIT (optional). Finds the source repository's `windows` workflow run (RUN_ID,
      or the newest run that has the `update-bundle-<TAG>` artifact), checks it (that workflow file, a push or
      "Run workflow" on main or on the tag, finished successfully, commit on main, EXPECT_COMMIT if given),
      downloads the artifact, unpacks it safely, verifies it (verify_bundle), reads the update public key and the
      version from tauri.conf.json at that commit, and downloads this repository's previous signed addons.json.
      Writes DIR/bundle/ (the files), DIR/checked.json, DIR/previous/ and a review summary.

  python -I publish_update.py sign --checked DIR --out OUT
      Job 2 (TAURI_SIGNING_PRIVATE_KEY + _PASSWORD, no tokens). Verifies the bundle again, checks that the key's
      public key is the one built into the app at that commit, then writes OUT/upload/: the installers + .sig,
      latest.json, catalog-data.json + .sig (purpose:catalog-data), the add-on packs + .minisig, addons.json + .sig;
      and OUT/notes.md (the release notes).

  python -I publish_update.py verify --dir BUNDLE --tag vX.Y.Z
      Only the bundle check (what `fetch` and `sign` run), for trying it by hand.

The bundle (written by the source repository's CI, desktop/updater_ci.py bundle) is a flat folder:
  bundle.json                          {schema, kind, tag, version, commit, run_id, app_pubkey, catalog_version?,
                                        files: {name: {sha256, bytes}}, addons: [{file, id, version, min_app, notes}]}
  Agent-Control-Room-<tag>-setup.exe   required
  Agent-Control-Room-<tag>.msi         optional
  catalog-data.json                    optional
  release-notes.md                     optional
  <addon-id>-<x.y.z>.zip               optional, one per entry of `addons`
Every file must be listed with its SHA-256 and size, and nothing else may be there.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)$")
REPO_RE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ADDON_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
ADDON_VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,6}$")
ADDON_FILE_RE = re.compile(r"^([a-z0-9][a-z0-9-]{1,39})-(\d{1,4}\.\d{1,4}\.\d{1,6})\.zip$")
WORKFLOW_PATH = ".github/workflows/windows.yml"
CONF_PATH = "desktop/src-tauri/tauri.conf.json"
BUNDLE_KIND = "agent-control-room-update-bundle"
API = "https://api.github.com"

MB = 1024 * 1024
MAX_BUNDLE_JSON = 1 * MB
MAX_INSTALLER = 600 * MB
MAX_CATALOG = 4 * MB
MAX_NOTES = 200 * 1024
MAX_PACK = 64 * MB
MAX_ARTIFACT = 1400 * MB
MAX_ADDONS = 20
MAX_INDEX = 2 * MB
MSI_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")

# What the owner should look at before signing: changes here can change what gets built or which key the app trusts.
SENSITIVE = (".github/", "desktop/", "addons/", "backend/catalog-data.json", "backend/pyproject.toml",
             "backend/uv.lock", "frontend/package.json", "frontend/package-lock.json")


class PublishError(Exception):
    pass


def installer_names(tag: str) -> tuple[str, str]:
    return f"Agent-Control-Room-{tag}-setup.exe", f"Agent-Control-Room-{tag}.msi"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(MB), b""):
            h.update(chunk)
    return h.hexdigest()


# --- Bundle check ----------------------------------------------------------------------------------------

def _load_bundle_json(d: Path) -> dict:
    p = d / "bundle.json"
    if not p.is_file() or p.is_symlink():
        raise PublishError("bundle.json is missing")
    if p.stat().st_size > MAX_BUNDLE_JSON:
        raise PublishError("bundle.json is too large")
    try:
        b = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise PublishError(f"bundle.json is not JSON: {e}") from None
    if not isinstance(b, dict) or b.get("schema") != 1 or b.get("kind") != BUNDLE_KIND:
        raise PublishError("bundle.json is not an update bundle (schema 1)")
    return b


def _zip_manifest(path: Path) -> dict:
    """manifest.json of an add-on pack zip (read only; the app does the full check when it installs it)."""
    try:
        with zipfile.ZipFile(path) as zf:
            info = zf.getinfo("manifest.json")
            if info.file_size > MB:
                raise PublishError(f"{path.name}: manifest.json is too large")
            m = json.loads(zf.read(info))
    except (KeyError, zipfile.BadZipFile, ValueError, OSError) as e:
        raise PublishError(f"{path.name}: not an add-on pack ({e})") from None
    if not isinstance(m, dict):
        raise PublishError(f"{path.name}: manifest.json is not an object")
    return m


def verify_bundle(d: Path, tag: str, *, commit: str | None = None, run_id: int | None = None) -> dict:
    """Check the downloaded bundle against its manifest and the release being published. Returns bundle.json.
    Raises PublishError with the reason on the first problem."""
    m = TAG_RE.match(tag or "")
    if not m:
        raise PublishError(f"the tag must look like v1.2.3, got {tag!r}")
    version = m.group(1)
    if not d.is_dir():
        raise PublishError(f"{d} is not a folder")
    b = _load_bundle_json(d)
    if b.get("tag") != tag:
        raise PublishError(f"the bundle is for {b.get('tag')!r}, not {tag}")
    if b.get("version") != version:
        raise PublishError(f"the bundle's app version {b.get('version')!r} does not match {tag}")
    if not isinstance(b.get("commit"), str) or not SHA_RE.match(b["commit"]):
        raise PublishError("bundle.json has no commit")
    if commit is not None and b["commit"] != commit:
        raise PublishError(f"the bundle was built from {b['commit'][:12]}, but the run is for {commit[:12]}")
    if run_id is not None and b.get("run_id") != run_id:
        raise PublishError(f"the bundle names run {b.get('run_id')!r}, not {run_id}")
    if not isinstance(b.get("app_pubkey"), str) or not b["app_pubkey"].strip():
        raise PublishError("bundle.json has no app_pubkey")
    files = b.get("files")
    if not isinstance(files, dict) or not files:
        raise PublishError("bundle.json lists no files")

    exe, msi = installer_names(tag)
    addons = b.get("addons") or []
    if not isinstance(addons, list) or len(addons) > MAX_ADDONS:
        raise PublishError("bundle.json: addons must be a short list")
    addon_files: dict[str, dict] = {}
    for e in addons:
        if not isinstance(e, dict):
            raise PublishError("bundle.json: an addons entry is not an object")
        fm = ADDON_FILE_RE.match(str(e.get("file")))
        if not fm or e.get("id") != fm.group(1) or e.get("version") != fm.group(2):
            raise PublishError(f"bundle.json: add-on entry {e.get('file')!r} doesn't match its id and version")
        if e.get("min_app") is not None and not (isinstance(e["min_app"], str) and ADDON_VERSION_RE.match(e["min_app"])):
            raise PublishError(f"bundle.json: {e['file']}: min_app must look like 1.2.3")
        if not isinstance(e.get("notes", ""), str):
            raise PublishError(f"bundle.json: {e['file']}: notes must be text")
        if e["file"] in addon_files:
            raise PublishError(f"bundle.json: {e['file']} is listed twice")
        addon_files[e["file"]] = e

    caps = {exe: MAX_INSTALLER, msi: MAX_INSTALLER, "catalog-data.json": MAX_CATALOG, "release-notes.md": MAX_NOTES,
            **{f: MAX_PACK for f in addon_files}}
    if exe not in files:
        raise PublishError(f"the bundle has no {exe}")
    for name in files:
        if name not in caps:
            raise PublishError(f"unexpected file in bundle.json: {name!r}")
    present = {p.name for p in d.iterdir()} - {"bundle.json"}
    if present != set(files):
        extra, missing = sorted(present - set(files)), sorted(set(files) - present)
        raise PublishError(f"the bundle's files don't match bundle.json (extra: {extra}, missing: {missing})")
    for f in addon_files:
        if f not in files:
            raise PublishError(f"the add-on {f} is listed but not in the bundle")

    for name, meta in files.items():
        p = d / name
        if p.is_symlink() or not p.is_file():
            raise PublishError(f"{name} is not a plain file")
        if not isinstance(meta, dict) or not isinstance(meta.get("bytes"), int) or not HEX64_RE.match(str(meta.get("sha256"))):
            raise PublishError(f"bundle.json: {name} needs sha256 and bytes")
        size = p.stat().st_size
        if size != meta["bytes"]:
            raise PublishError(f"{name}: {size} bytes, but bundle.json says {meta['bytes']}")
        if size == 0 or size > caps[name]:
            raise PublishError(f"{name}: size {size} is outside the allowed range")
        if sha256_file(p) != meta["sha256"]:
            raise PublishError(f"{name}: SHA-256 doesn't match bundle.json (changed after the build?)")
        with p.open("rb") as fh:
            head = fh.read(8)
        if name == exe and head[:2] != b"MZ":
            raise PublishError(f"{name} is not a Windows program")
        if name == msi and head != MSI_MAGIC:
            raise PublishError(f"{name} is not an MSI package")
        if name in addon_files:
            if head[:4] != b"PK\x03\x04":
                raise PublishError(f"{name} is not a zip")
            zm = _zip_manifest(p)
            if zm.get("id") != addon_files[name]["id"] or zm.get("version") != addon_files[name]["version"]:
                raise PublishError(f"{name}: its manifest.json names {zm.get('id')} {zm.get('version')}")
        if name == "catalog-data.json":
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError) as e:
                raise PublishError(f"catalog-data.json is not JSON: {e}") from None
            v = data.get("version") if isinstance(data, dict) else None
            if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(v, int) or isinstance(v, bool) or v < 1:
                raise PublishError("catalog-data.json must be {schema: 1, version: <positive integer>, ...}")
        if name == "release-notes.md":
            try:
                p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                raise PublishError("release-notes.md is not UTF-8 text") from None
    return b


# --- Minisign / Tauri signing ----------------------------------------------------------------------------
# Formats: https://jedisct1.github.io/minisign/ . Tauri wraps each minisign file in one more layer of base64.
#   secret key  "untrusted comment: ...\n" + base64("Ed" + kdf_alg[2] "Sc" + cksum_alg[2] "B2" + salt[32]
#               + opslimit[8 LE] + memlimit[8 LE] + XOR(keynum, scrypt stream)[104])
#               keynum = key_id[8] + ed25519 secret key[64] (seed + public key) + BLAKE2b-256("Ed" + key_id + sk)[32]
#   signature   prehashed "ED": Ed25519(BLAKE2b-512(file)); global signature: Ed25519(sig + trusted comment)

def _wrap(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _scrypt_params(opslimit: int, memlimit: int) -> tuple[int, int, int]:
    """(N, r, p) as libsodium's crypto_pwhash_scryptsalsa208sha256 derives them (minisign, rsign, Tauri)."""
    opslimit = max(opslimit, 32768)
    r = 8
    if opslimit < memlimit // 32:
        p = 1
        max_n = opslimit // (r * 4)
    else:
        max_n = memlimit // (r * 128)
    n_log2 = 1
    while n_log2 < 63 and (1 << n_log2) <= max_n // 2:
        n_log2 += 1
    if opslimit >= memlimit // 32:
        p = min((opslimit // 4) // (1 << n_log2), 0x3FFFFFFF) // r
    return 1 << n_log2, r, max(p, 1)


def _kdf(password: str, salt: bytes, opslimit: int, memlimit: int) -> bytes:
    n, r, p = _scrypt_params(opslimit, memlimit)
    if n > (1 << 24) or p > 16:
        raise PublishError("the signing key asks for unreasonable scrypt parameters")
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=104,
                          maxmem=128 * r * n * (p + 1) + 64 * MB)


class SecretKey:
    def __init__(self, key_id: bytes, seed: bytes):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.key_id = key_id
        self._sk = Ed25519PrivateKey.from_private_bytes(seed)

    def public_key_text(self) -> str:
        """Tauri's public key text (what plugins.updater.pubkey holds)."""
        from cryptography.hazmat.primitives import serialization
        pk = self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return _wrap(f"untrusted comment: minisign public key: {self.key_id[::-1].hex().upper()}\n"
                     + base64.b64encode(b"Ed" + self.key_id + pk).decode("ascii") + "\n")

    def sign_prehashed(self, digest: bytes, trusted_comment: str) -> str:
        """Tauri signature text for a file whose BLAKE2b-512 is `digest`."""
        if "\n" in trusted_comment or "\r" in trusted_comment:
            raise PublishError("a trusted comment is one line")
        sig = self._sk.sign(digest)
        global_sig = self._sk.sign(sig + trusted_comment.encode("utf-8"))
        return _wrap("untrusted comment: signature from tauri secret key\n"
                     + base64.b64encode(b"ED" + self.key_id + sig).decode("ascii") + "\n"
                     + f"trusted comment: {trusted_comment}\n" + base64.b64encode(global_sig).decode("ascii") + "\n")

    def sign_bytes(self, data: bytes, file_name: str, *, purpose: str | None = None, timestamp: int | None = None) -> str:
        return self.sign_prehashed(hashlib.blake2b(data, digest_size=64).digest(),
                                   trusted_comment(file_name, purpose=purpose, timestamp=timestamp))

    def sign_file(self, path: Path, file_name: str | None = None, *, purpose: str | None = None,
                  timestamp: int | None = None, version: str | None = None) -> str:
        h = hashlib.blake2b(digest_size=64)
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(MB), b""):
                h.update(chunk)
        return self.sign_prehashed(h.digest(), trusted_comment(file_name or path.name, purpose=purpose, timestamp=timestamp,
                                                               version=version))


def trusted_comment(file_name: str, *, purpose: str | None = None, timestamp: int | None = None,
                    version: str | None = None) -> str:
    """`timestamp:<unix>\\tfile:<name>` like `tauri signer sign`, plus `\\tversion:<v>` like its `--app-version` (the
    app's updater requires it on installers: requireSignedVersion) and `\\tpurpose:<p>` (catalogue data requires it)."""
    if not re.fullmatch(r"[^\t\r\n]{1,200}", file_name):
        raise PublishError(f"bad file name for a signature: {file_name!r}")
    if version is not None and not TAG_RE.match(f"v{version}"):
        raise PublishError(f"bad version for a signature: {version!r}")
    t = f"timestamp:{int(time.time() if timestamp is None else timestamp)}\tfile:{file_name}"
    return t + (f"\tversion:{version}" if version else "") + (f"\tpurpose:{purpose}" if purpose else "")


def load_secret_key(text: str, password: str = "") -> SecretKey:
    """A Tauri secret key (base64 of the minisign key file from `tauri signer generate`) or the minisign file."""
    text = (text or "").strip()
    if not text:
        raise PublishError("TAURI_SIGNING_PRIVATE_KEY is empty")
    if not text.startswith("untrusted comment:"):
        try:
            text = base64.b64decode(text, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            raise PublishError("TAURI_SIGNING_PRIVATE_KEY is not a Tauri signing key") from None
    lines = [ln.strip() for ln in text.strip().splitlines()]
    try:
        raw = base64.b64decode(lines[1], validate=True)
    except (IndexError, ValueError):
        raise PublishError("TAURI_SIGNING_PRIVATE_KEY has no key line") from None
    if len(raw) != 158 or raw[:2] != b"Ed" or raw[4:6] != b"B2":
        raise PublishError("not an Ed25519 minisign secret key")
    kdf_alg, salt = raw[2:4], raw[6:38]
    opslimit, memlimit = struct.unpack("<QQ", raw[38:54])
    keynum = raw[54:158]
    if kdf_alg == b"Sc":
        keynum = bytes(a ^ b for a, b in zip(keynum, _kdf(password, salt, opslimit, memlimit)))
    elif kdf_alg != b"\0\0":
        raise PublishError("unknown key encryption")
    key_id, sk, checksum = keynum[:8], keynum[8:72], keynum[72:104]
    if not hmac_equal(hashlib.blake2b(b"Ed" + key_id + sk, digest_size=32).digest(), checksum):
        raise PublishError("wrong TAURI_SIGNING_PRIVATE_KEY_PASSWORD (or a damaged key)")
    key = SecretKey(key_id, sk[:32])
    from cryptography.hazmat.primitives import serialization
    pk = key._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if pk != sk[32:]:
        raise PublishError("the signing key is damaged (its public half doesn't match)")
    return key


def hmac_equal(a: bytes, b: bytes) -> bool:
    import hmac
    return hmac.compare_digest(a, b)


def verify_signature(data: bytes, signature: str, public_key: str) -> str | None:
    """The trusted comment if `signature` is a valid Tauri/minisign signature of `data` by `public_key`, else None.
    Used for the previous addons.json before it is merged and signed again."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    def lines(t: str) -> list[str]:
        t = t.strip()
        if not t.startswith("untrusted comment:"):
            t = base64.b64decode(t, validate=True).decode("utf-8")
        return [ln.rstrip("\r") for ln in t.strip().split("\n")]
    try:
        pk_raw = base64.b64decode(lines(public_key)[1], validate=True)
        s = lines(signature)
        raw = base64.b64decode(s[1], validate=True)
        gsig = base64.b64decode(s[3], validate=True)
        if len(pk_raw) != 42 or pk_raw[:2] != b"Ed" or len(raw) != 74 or raw[:2] not in (b"Ed", b"ED") \
                or not s[2].startswith("trusted comment: ") or len(gsig) != 64:
            return None
        if raw[2:10] != pk_raw[2:10]:
            return None
        comment = s[2][len("trusted comment: "):]
        ed = Ed25519PublicKey.from_public_bytes(pk_raw[10:42])
        ed.verify(raw[10:74], hashlib.blake2b(data, digest_size=64).digest() if raw[:2] == b"ED" else data)
        ed.verify(gsig, raw[10:74] + comment.encode("utf-8"))
        return comment
    except (IndexError, ValueError, UnicodeDecodeError, InvalidSignature):
        return None


def signed_file_name(comment: str | None) -> str | None:
    names = re.findall(r"(?:^|\t)file:([^\t]+)", comment or "")
    return names[-1].strip() if names else None


# --- Signing the bundle ----------------------------------------------------------------------------------

def latest_json(tag: str, repo: str, exe_sig: str, msi_sig: str | None, notes: str, now: dt.datetime | None = None) -> dict:
    """Tauri v2's static update manifest, as the app's updater reads it."""
    version = TAG_RE.match(tag).group(1)
    base = f"https://github.com/{repo}/releases/download/{tag}"
    exe, msi = installer_names(tag)
    nsis = {"signature": exe_sig, "url": f"{base}/{exe}"}
    platforms = {"windows-x86_64": nsis, "windows-x86_64-nsis": nsis}
    if msi_sig:
        platforms["windows-x86_64-msi"] = {"signature": msi_sig, "url": f"{base}/{msi}"}
    now = now or dt.datetime.now(dt.timezone.utc)
    return {"version": version, "notes": notes,
            "pub_date": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "platforms": platforms}


def merge_addons_index(entries: list[dict], previous: Path | None, public_key: str) -> list[dict]:
    """The new entries after the previous index's (only if that carries a valid signature for addons.json by this
    key: the publisher never re-signs entries it can't trust), keeping the 20 newest per add-on."""
    merged: list[dict] = []
    if previous and (previous / "addons.json").is_file() and (previous / "addons.json.sig").is_file():
        body = (previous / "addons.json").read_bytes()
        sig = (previous / "addons.json.sig").read_text(encoding="utf-8", errors="replace")
        comment = verify_signature(body, sig, public_key) if len(body) <= MAX_INDEX else None
        if comment is None or signed_file_name(comment) != "addons.json":
            print("::warning::the previous addons.json isn't signed by this key for addons.json; it is not merged")
        else:
            try:
                prev = json.loads(body)
                merged = [e for e in prev.get("addons", []) if isinstance(e, dict)]
            except (ValueError, AttributeError):
                print("::warning::the previous addons.json isn't readable; it is not merged")
    for entry in entries:
        merged = [e for e in merged if not (e.get("id") == entry["id"] and e.get("version") == entry["version"])]
        merged.append(entry)
    ids = list(dict.fromkeys(e.get("id") for e in merged))
    return [e for i in ids for e in [x for x in merged if x.get("id") == i][-20:]]


def sign_bundle(checked: Path, out: Path, key: SecretKey, repo: str, *, timestamp: int | None = None,
                now: dt.datetime | None = None) -> list[str]:
    """Sign a checked bundle into OUT/upload (+ OUT/notes.md). Returns the uploaded file names, latest.json last."""
    info = json.loads((checked / "checked.json").read_text(encoding="utf-8"))
    tag = info["tag"]
    d = checked / "bundle"
    b = verify_bundle(d, tag, commit=info["commit"], run_id=info["run_id"])
    pub = key.public_key_text()
    if b["app_pubkey"].strip() != pub or str(info.get("app_pubkey", "")).strip() != pub:
        raise PublishError("TAURI_SIGNING_PRIVATE_KEY is not the key built into this version of the app "
                           f"(plugins.updater.pubkey in {CONF_PATH} at {info['commit'][:12]}). Refusing to sign: "
                           "installed apps would reject it, or the new app would trust another key.")
    if not REPO_RE.match(repo or ""):
        raise PublishError(f"UPDATES_REPO must look like owner/name, got {repo!r}")
    up = out / "upload"
    up.mkdir(parents=True, exist_ok=True)
    names: list[str] = []

    def put(name: str, body: bytes) -> None:
        (up / name).write_bytes(body)
        names.append(name)

    def put_installer(name: str) -> str:
        # Copied first, then the copy (what gets uploaded) is checked and signed.
        shutil.copyfile(d / name, up / name)
        names.append(name)
        if sha256_file(up / name) != b["files"][name]["sha256"]:
            raise PublishError(f"{name} changed while it was being signed")
        sig = key.sign_file(up / name, name, timestamp=timestamp, version=TAG_RE.match(tag).group(1))
        put(name + ".sig", sig.encode())
        return sig

    exe, msi = installer_names(tag)
    exe_sig = put_installer(exe)
    msi_sig = put_installer(msi) if (d / msi).is_file() else None
    if (d / "catalog-data.json").is_file():
        body = (d / "catalog-data.json").read_bytes()
        put("catalog-data.json", body)
        put("catalog-data.json.sig", key.sign_bytes(body, "catalog-data.json", purpose="catalog-data",
                                                    timestamp=timestamp).encode())
    else:
        print("::warning::no catalog-data.json in the bundle: installed apps keep the model data they have")
    entries = []
    for e in b.get("addons") or []:
        body = (d / e["file"]).read_bytes()
        put(e["file"], body)
        put(e["file"] + ".minisig", key.sign_bytes(body, e["file"], timestamp=timestamp).encode())
        entries.append({"id": e["id"], "version": e["version"], "file": e["file"], "tag": tag,
                        "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body), "min_app": e.get("min_app"),
                        "notes": str(e.get("notes") or "")[:500]})
    if entries:
        index = merge_addons_index(entries, checked / "previous", pub)
        body = (json.dumps({"schema": 1, "addons": index}, indent=2) + "\n").encode()
        put("addons.json", body)
        put("addons.json.sig", key.sign_bytes(body, "addons.json", timestamp=timestamp).encode())
    notes = (d / "release-notes.md").read_text(encoding="utf-8").strip() if (d / "release-notes.md").is_file() else ""
    (out / "notes.md").write_text(notes + "\n", encoding="utf-8")
    manifest = latest_json(tag, repo, exe_sig, msi_sig, notes, now)
    put("latest.json", (json.dumps(manifest, indent=2) + "\n").encode())  # last: it points at the files above
    return names


# --- Fetching from the source repository ---------------------------------------------------------------


def _request(url: str, token: str | None, accept: str = "application/vnd.github+json", limit: int = 20 * MB) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "acr-update-publisher",
                                               "X-GitHub-Api-Version": "2022-11-28"})
    if token:
        # Unredirected: artifact downloads redirect to blob storage, which must not receive the token.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            body = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        raise PublishError(f"GitHub answered {e.code} for {url.split('?')[0]}") from None
    except urllib.error.URLError as e:
        raise PublishError(f"couldn't reach {url.split('?')[0]}: {e.reason}") from None
    if len(body) > limit:
        raise PublishError(f"{url.split('?')[0]}: answer too large")
    return body


def api_json(path: str, token: str):
    return json.loads(_request(f"{API}/{path}", token))


def check_run(run: dict, main_repo: str, tag: str, expect_commit: str = "") -> str:
    """The run's commit, if the run is one this publisher may sign. Raises PublishError otherwise."""
    if str((run.get("repository") or {}).get("full_name", "")).lower() != main_repo.lower():
        raise PublishError("the run is not from MAIN_REPO")
    if run.get("path") != WORKFLOW_PATH:
        raise PublishError(f"the run is from {run.get('path')!r}, not {WORKFLOW_PATH}")
    if run.get("event") not in ("push", "workflow_dispatch"):
        raise PublishError(f"the run was started by {run.get('event')!r}; only a push or Run workflow is published")
    if run.get("head_branch") not in ("main", tag):
        raise PublishError(f"the run is for {run.get('head_branch')!r}; only main or {tag} is published")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise PublishError(f"the run hasn't finished successfully ({run.get('status')}, {run.get('conclusion')})")
    sha = str(run.get("head_sha", ""))
    if not SHA_RE.match(sha):
        raise PublishError("the run has no commit")
    want = (expect_commit or "").strip().lower()
    if want and (len(want) < 7 or not re.fullmatch(r"[0-9a-f]+", want) or not sha.startswith(want)):
        raise PublishError(f"the run built {sha[:12]}, not the expected commit {want[:12]}")
    return sha


def safe_extract(zip_bytes: bytes, dest: Path) -> list[str]:
    """Unpack an artifact zip: flat plain files with simple names, under the size caps. Nothing else."""
    dest.mkdir(parents=True, exist_ok=True)
    names = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile:
        raise PublishError("the artifact is not a zip") from None
    infos = zf.infolist()
    if len(infos) > 64:
        raise PublishError("the artifact has too many files")
    total = 0
    for info in infos:
        n = info.filename
        if info.is_dir() or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,120}", n) or ".." in n:
            raise PublishError(f"the artifact holds an unexpected entry {n!r}")
        if info.flag_bits & 0x1:
            raise PublishError(f"{n} is encrypted")
        total += info.file_size
        if info.file_size > MAX_INSTALLER or total > MAX_ARTIFACT:
            raise PublishError("the artifact is too large")
        if n.lower() in {x.lower() for x in names}:
            raise PublishError(f"{n} is in the artifact twice")
        with zf.open(info) as src, (dest / n).open("xb") as out:
            while chunk := src.read(MB):
                out.write(chunk)
        names.append(n)
    return names


def review_summary(files: list[dict], prev_tag: str | None) -> str:
    """Markdown for the job summary: what changed in sensitive places since the last published version."""
    if not prev_tag:
        return "No earlier release in this repository: review the whole source repository before the first publish.\n"
    hits = [f"- `{f.get('filename')}` ({f.get('status')})" for f in files
            if str(f.get("filename", "")).startswith(SENSITIVE)]
    if not hits:
        return f"No changes under build, workflow or desktop paths since {prev_tag}.\n"
    return (f"**Review before trusting this update**: files that shape the build or the app changed since {prev_tag}:\n\n"
            + "\n".join(hits[:200]) + "\n")


def cmd_fetch(args) -> int:
    env = os.environ
    token, main_repo, repo = env.get("GH_TOKEN", ""), env.get("MAIN_REPO", "").strip(), env.get("UPDATES_REPO", "").strip()
    tag, run_in, expect = env.get("TAG", "").strip(), env.get("RUN_ID", "").strip(), env.get("EXPECT_COMMIT", "").strip()
    if not token:
        raise PublishError("secrets.MAIN_REPO_READ_TOKEN is not set (README.md, setup)")
    if not REPO_RE.match(main_repo):
        raise PublishError("vars.MAIN_REPO must be set to owner/name of the source repository")
    if not TAG_RE.match(tag):
        raise PublishError(f"tag must look like v1.2.3, got {tag!r}")
    artifact_name = f"update-bundle-{tag}"
    if run_in:
        if not run_in.isdigit():
            raise PublishError("run_id must be a number")
        run_id = int(run_in)
    else:
        found = api_json(f"repos/{main_repo}/actions/artifacts?name={artifact_name}&per_page=30", token)
        arts = [a for a in found.get("artifacts", []) if not a.get("expired")]
        if not arts:
            raise PublishError(f"no unexpired {artifact_name} artifact in {main_repo}: build the release first "
                               "(artifacts are kept 30 days)")
        run_id = int(max(arts, key=lambda a: a.get("created_at", ""))["workflow_run"]["id"])
    run = api_json(f"repos/{main_repo}/actions/runs/{run_id}", token)
    sha = check_run(run, main_repo, tag, expect)
    cmp = api_json(f"repos/{main_repo}/compare/{sha}...main", token)
    if cmp.get("status") not in ("identical", "ahead"):
        raise PublishError(f"{sha[:12]} is not on main of {main_repo}")
    arts = [a for a in api_json(f"repos/{main_repo}/actions/runs/{run_id}/artifacts?name={artifact_name}", token)
            .get("artifacts", []) if a.get("name") == artifact_name]
    if len(arts) != 1 or arts[0].get("expired"):
        raise PublishError(f"run {run_id} has no (unexpired) {artifact_name} artifact")
    if int(arts[0].get("size_in_bytes") or 0) > MAX_ARTIFACT:
        raise PublishError("the artifact is too large")
    out = Path(args.out)
    blob = _request(f"{API}/repos/{main_repo}/actions/artifacts/{arts[0]['id']}/zip", token, limit=MAX_ARTIFACT)
    safe_extract(blob, out / "bundle")
    del blob
    conf = json.loads(_request(f"{API}/repos/{main_repo}/contents/{CONF_PATH}?ref={sha}", token,
                               accept="application/vnd.github.raw", limit=MB))
    if conf.get("version") != TAG_RE.match(tag).group(1):
        raise PublishError(f"{CONF_PATH} at {sha[:12]} says version {conf.get('version')}, not {tag}")
    pubkey = str(((conf.get("plugins") or {}).get("updater") or {}).get("pubkey", "")).strip()
    b = verify_bundle(out / "bundle", tag, commit=sha, run_id=run_id)
    if b["app_pubkey"].strip() != pubkey:
        raise PublishError(f"the bundle's app_pubkey differs from {CONF_PATH} at {sha[:12]}")
    (out / "checked.json").write_text(json.dumps({"tag": tag, "commit": sha, "run_id": run_id, "main_repo": main_repo,
                                                  "app_pubkey": pubkey, "run_url": run.get("html_url")}, indent=2))
    prev = out / "previous"
    prev.mkdir(exist_ok=True)
    prev_tag = None
    try:
        latest = json.loads(_request(f"{API}/repos/{repo}/releases/latest", None, limit=MB))
        prev_tag = latest.get("tag_name") if isinstance(latest, dict) else None
        for n in ("addons.json", "addons.json.sig"):
            (prev / n).write_bytes(_request(f"https://github.com/{repo}/releases/latest/download/{n}", None,
                                            accept="application/octet-stream", limit=MAX_INDEX))
    except PublishError as e:
        print(f"::notice::no earlier signed addons.json here ({e}); the index starts fresh")
    files: list[dict] = []
    if prev_tag and TAG_RE.match(str(prev_tag)) and prev_tag != tag:
        try:
            files = api_json(f"repos/{main_repo}/compare/{prev_tag}...{sha}", token).get("files") or []
        except PublishError as e:
            print(f"::warning::couldn't compare with {prev_tag}: {e}")
    summary = (f"### {tag} from {main_repo}\n\nCommit `{sha}` ([run {run_id}]({run.get('html_url')})), "
               f"{len(b['files'])} files checked against bundle.json.\n\n" + review_summary(files, prev_tag))
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary)
    print(summary)
    return 0


def cmd_sign(args) -> int:
    key = load_secret_key(os.environ.get("TAURI_SIGNING_PRIVATE_KEY", ""),
                          os.environ.get("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", ""))
    names = sign_bundle(Path(args.checked), Path(args.out), key, os.environ.get("UPDATES_REPO", "").strip())
    print("Signed: " + ", ".join(names))
    return 0


def cmd_verify(args) -> int:
    b = verify_bundle(Path(args.dir), args.tag)
    print(f"{args.tag}: {len(b['files'])} files match bundle.json (commit {b['commit'][:12]})")
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--out", required=True)
    f.set_defaults(func=cmd_fetch)
    s = sub.add_parser("sign")
    s.add_argument("--checked", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_sign)
    v = sub.add_parser("verify")
    v.add_argument("--dir", required=True)
    v.add_argument("--tag", required=True)
    v.set_defaults(func=cmd_verify)
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except PublishError as e:
        print(f"::error::{e}")
        return 1
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"::error::{type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
