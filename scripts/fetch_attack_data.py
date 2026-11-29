"""Download the pinned MITRE ATT&CK Enterprise STIX bundle into data/attack/.

Usage:
    python scripts/fetch_attack_data.py           # download (skips if already complete)
    python scripts/fetch_attack_data.py --force   # download again

Features: progress bar, resume of partial downloads (HTTP Range), retries with
backoff, and a final integrity check (valid JSON, collection version matches the pin).
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from attack_mapper import config  # noqa: E402

URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"enterprise-attack/enterprise-attack-{config.ATTACK_VERSION}.json"
)
USER_AGENT = "attack-mapper-fetch/1.0"
CHUNK = 256 * 1024
MAX_ATTEMPTS = 8
TIMEOUT_S = 60


def _remote_size(url: str) -> int | None:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        length = resp.headers.get("Content-Length")
    return int(length) if length else None


def _progress(done: int, total: int | None, start: float, resumed_from: int) -> None:
    elapsed = max(time.time() - start, 1e-6)
    speed = (done - resumed_from) / elapsed / 1024 / 1024
    if total:
        pct = done / total
        bar = "#" * int(pct * 30)
        line = f"\r[{bar:<30}] {pct:6.1%}  {done / 1e6:6.1f}/{total / 1e6:.1f} MB  {speed:5.2f} MB/s"
    else:
        line = f"\r{done / 1e6:6.1f} MB  {speed:5.2f} MB/s"
    sys.stdout.write(line)
    sys.stdout.flush()


def _download_once(url: str, part: Path, total: int | None) -> None:
    """Download (or resume) into `part`. Raises on network errors so the caller retries."""
    have = part.stat().st_size if part.exists() else 0
    headers = {"User-Agent": USER_AGENT}
    if have:
        headers["Range"] = f"bytes={have}-"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        if have and resp.status != 206:
            print("\nServer ignored the resume request, starting over.")
            have = 0
        mode = "ab" if have else "wb"
        start = time.time()
        done = have
        with open(part, mode) as fh:
            while True:
                chunk = resp.read(CHUNK)
                if not chunk:
                    break
                fh.write(chunk)
                done += len(chunk)
                _progress(done, total, start, have)
    print()


def _verify(path: Path) -> str:
    """Parse the bundle and return its x-mitre-collection version."""
    with open(path, encoding="utf-8") as fh:
        bundle = json.load(fh)
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            return str(obj.get("x_mitre_version", ""))
    raise ValueError("no x-mitre-collection object found in bundle")


def fetch(force: bool = False) -> Path:
    dest = config.ATTACK_STIX_PATH
    part = dest.with_suffix(dest.suffix + ".part")
    dest.parent.mkdir(parents=True, exist_ok=True)

    if dest.exists() and not force:
        try:
            if _verify(dest) == config.ATTACK_VERSION:
                print(f"Already present and valid: {dest} (ATT&CK {config.ATTACK_VERSION}). Use --force to re-download.")
                config.ATTACK_VERSION_FILE.write_text(config.ATTACK_VERSION + "\n", encoding="utf-8")
                return dest
        except (ValueError, json.JSONDecodeError):
            print("Existing file is invalid, downloading again.")
    if force:
        part.unlink(missing_ok=True)

    print(f"Downloading ATT&CK Enterprise {config.ATTACK_VERSION}\n  from {URL}\n  to   {dest}")
    total = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            if total is None:
                total = _remote_size(URL)
            if total and part.exists() and part.stat().st_size >= total:
                break
            _download_once(URL, part, total)
            if total is None or part.stat().st_size >= total:
                break
            print("Download ended early, resuming.")
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
            wait = min(2 ** attempt, 60)
            print(f"\nAttempt {attempt}/{MAX_ATTEMPTS} failed: {exc}. Retrying in {wait}s (progress is kept).")
            time.sleep(wait)
    else:
        sys.exit(f"Download failed after {MAX_ATTEMPTS} attempts. Run the script again to resume.")

    version = _verify(part)
    if version != config.ATTACK_VERSION:
        sys.exit(f"Version mismatch: file says {version!r}, expected {config.ATTACK_VERSION!r}.")
    part.replace(dest)
    config.ATTACK_VERSION_FILE.write_text(config.ATTACK_VERSION + "\n", encoding="utf-8")
    print(f"Done: {dest} ({dest.stat().st_size / 1e6:.1f} MB), version {version} written to {config.ATTACK_VERSION_FILE}")
    return dest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--force", action="store_true", help="download again even if the file is present")
    fetch(force=parser.parse_args().force)


if __name__ == "__main__":
    main()
