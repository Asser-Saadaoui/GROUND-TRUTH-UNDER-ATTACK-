"""One-shot init for docker compose: fetch and verify the demo data pack, create the broker bundle once.

The pack comes from ``/pack/demo-pack.tar.gz`` when present (offline), else from ``DEMO_PACK_URL``; its
SHA-256 must equal ``DEMO_PACK_SHA256``. Keys and certificates are generated inside the ``bundle`` volume
on first start and never leave it.
"""
import hashlib
import os
import secrets
import sys
import tarfile
import urllib.request
from pathlib import Path

from core.provenance.keyregistry import KeyRegistry
from core.utils import ROOT
from scripts.setup_local import setup_local

DATA = ROOT / "data"
BUNDLE = Path(os.environ.get("BUNDLE_DIR", "/bundle"))
LOCAL_PACK = Path("/pack/demo-pack.tar.gz")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch_pack():
    if (DATA / "PACK.json").exists():
        print("demo pack: already installed")
        return
    expected = os.environ.get("DEMO_PACK_SHA256", "").strip().lower()
    if not expected:
        sys.exit("DEMO_PACK_SHA256 is not set (see .env.example)")
    pack = LOCAL_PACK
    if not pack.is_file():
        url = os.environ.get("DEMO_PACK_URL", "").strip()
        if not url.startswith("https://"):
            sys.exit("no local pack in ./dist and DEMO_PACK_URL is not an https URL (see .env.example)")
        pack = DATA / "download.tar.gz"
        print(f"demo pack: downloading {url}", flush=True)
        urllib.request.urlretrieve(url, pack)
    if sha256(pack) != expected:
        sys.exit("demo pack: SHA-256 mismatch, refusing to extract")
    with tarfile.open(pack) as tar:
        members = [m for m in tar.getmembers() if m.name.startswith("data/")]
        tar.extractall(ROOT, members=members, filter="data")
    if pack != LOCAL_PACK:
        pack.unlink()
    print("demo pack: verified and installed")


def make_bundle():
    root = BUNDLE / "mqtt"
    if (root / "manifest.json").exists():
        print("broker bundle: already provisioned")
        return
    password_file = BUNDLE / "key-password"
    if not password_file.exists():
        password_file.write_text(secrets.token_urlsafe(24))
        password_file.chmod(0o600)
    setup_local(root, password_file.read_text().encode(), broker_host="broker")
    registry = KeyRegistry.import_bundle(root / "receiver.sqlite3", root / "sensors")
    print(f"broker bundle: 3 stations, observer and broker identities in {root} ({registry.path.name} ready)")


if __name__ == "__main__":
    fetch_pack()
    make_bundle()
