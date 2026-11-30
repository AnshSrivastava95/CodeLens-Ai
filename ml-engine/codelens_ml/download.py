"""Download PrimeVul v0.1 at a pinned revision and verify size and SHA-256."""
import hashlib
import json
import time

import requests

from . import config

REVISION = "4fd7158322872d711e90f091dbd8673ef32cb1be"
BASE = f"https://huggingface.co/datasets/colin/PrimeVul/resolve/{REVISION}/"
SOURCE = {
    "name": "PrimeVul", "version": "v0.1", "revision": REVISION,
    "mirror": "https://huggingface.co/datasets/colin/PrimeVul",
    "origin": "https://github.com/DLVulDet/PrimeVul", "license": "MIT",
    "paper": "https://arxiv.org/abs/2403.18624",
    "note": "Community mirror; the authors distribute the original through Google Drive. "
            "Code samples come from third-party projects that retain their own licenses.",
}
# name -> (bytes, sha256), from the repository's Git LFS pointers at REVISION
FILES = {
    "primevul_train.jsonl": (470918175, "5cadee7f3383124cc26ef6e67c8dd76c321e5461c94bef399a2f03a28767e6f5"),
    "primevul_valid.jsonl": (63564497, "7f0b4d05b063c20d5cf57478128538b8c0c36354e8def7f2d4febe6773b9dc7c"),
    "primevul_test.jsonl": (66064689, "c9dcab5ee897da36eccf0dbb3b510de2dab66a7dec681af29a7a28c8a53331c4"),
    "primevul_test_paired.jsonl": (6033298, "384758c25142b640f1768bb0d334c43f315c580022ae94973c66e77128fb3821"),
}


def sha256(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def is_valid(path, size, digest) -> bool:
    return path.exists() and path.stat().st_size == size and sha256(path) == digest


def fetch(name, size, digest, attempts=5):
    path = config.RAW / name
    if is_valid(path, size, digest):
        print(f"verified (cached): {name}", flush=True)
        return
    part = path.with_suffix(".part")
    for n in range(attempts):
        try:
            have = part.stat().st_size if part.exists() else 0
            if have > size:
                part.unlink()
                have = 0
            if have < size:
                headers = {"Range": f"bytes={have}-"} if have else {}
                with requests.get(BASE + name, headers=headers, stream=True, timeout=60) as r:
                    r.raise_for_status()
                    with open(part, "ab" if r.status_code == 206 else "wb") as f:
                        for chunk in r.iter_content(1 << 20):
                            f.write(chunk)
            if is_valid(part, size, digest):
                part.replace(path)
                print(f"downloaded and verified: {name}", flush=True)
                return
            if part.stat().st_size >= size:
                part.unlink()
                raise OSError("checksum mismatch")
        except (requests.RequestException, OSError) as e:
            print(f"attempt {n + 1} failed for {name}: {e}", flush=True)
            time.sleep(3 * (n + 1))
    raise SystemExit(f"Could not download a valid copy of {name}")


def main():
    config.ensure_dirs()
    for name, (size, digest) in FILES.items():
        fetch(name, size, digest)
    manifest = {**SOURCE, "files": {k: {"bytes": v[0], "sha256": v[1]} for k, v in FILES.items()}}
    (config.SUMMARIES / "source_manifest.json").write_text(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
