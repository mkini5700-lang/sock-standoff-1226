# Wordless Standoff: Robot Vacuum vs. One Stubborn Sock — make.fun entry.
#
# Writes one wordless picture: high noon on a living-room rug, a round
# robot vacuum with narrowed glowing sensor eyes and its side brush raised
# like a gunslinger's hand, facing down one lone red-striped sock standing
# upright in a cowboy hat. A lint tumbleweed rolls between them through
# blind-striped sunlight. No text anywhere in the image.
#
# The artwork is this entry's own picture, shipped beside this file as
# standoff.png (1024x1024 PNG). Before writing, the program checks the
# bounty gate itself — a whole PNG, at most 1 MiB and 1024x1024, matching
# the recorded sha256 — parsing the PNG IHDR with the standard library
# only, so the check holds offline and without PIL. The write is atomic
# (temp file + rename) and the bytes on disk are re-hashed afterwards, so
# a torn or swapped copy can never pass silently.
#
# Run it:  MAKEFUN_OUTPUT_DIR=out python3 main.py   (writes out/entry.png)
#          ENTRY_OUTPUT=pic.png python3 main.py     (writes pic.png)
# With neither set, it writes /output/entry.png.

import hashlib
import os
import struct
import sys
from pathlib import Path

IMAGE_FILE = Path(__file__).resolve().parent / "standoff.png"
IMAGE_SHA256 = "26988d4b905c4e142cf1c562fd203c2d9bad68cd9bfcbdcfa5818ad1b25c1f7a"

MAX_BYTES = 1_048_576  # 1 MiB gate
MAX_SIDE = 1024        # 1024x1024 gate
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def png_dimensions(raw: bytes) -> tuple[int, int]:
    """Read (width, height) from a PNG's IHDR chunk.

    The first chunk after the 8-byte signature must be IHDR: 4-byte
    length, the literal type, then width and height as big-endian
    uint32s. Anything else is not a whole PNG this entry can ship.
    """
    if raw[:8] != PNG_SIGNATURE:
        raise ValueError("missing PNG signature")
    if len(raw) < 24 or raw[12:16] != b"IHDR":
        raise ValueError("missing IHDR chunk")
    width, height = struct.unpack(">II", raw[16:24])
    if width == 0 or height == 0:
        raise ValueError(f"implausible dimensions {width}x{height}")
    if not raw.rstrip().endswith(b"IEND\xaeB`\x82"):
        raise ValueError("missing IEND chunk (truncated PNG?)")
    return width, height


def check_gate(raw: bytes) -> tuple[int, int]:
    """Refuse to write anything that would fail the bounty gate."""
    if len(raw) > MAX_BYTES:
        raise SystemExit(f"standoff.png is {len(raw)} bytes, over the 1 MiB gate")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != IMAGE_SHA256:
        raise SystemExit(f"standoff.png sha256 {digest} != recorded {IMAGE_SHA256}")
    try:
        width, height = png_dimensions(raw)
    except ValueError as exc:
        raise SystemExit(f"standoff.png is not a whole PNG: {exc}") from exc
    if width > MAX_SIDE or height > MAX_SIDE:
        raise SystemExit(f"image is {width}x{height}, over the 1024x1024 gate")
    return width, height


def resolve_output_path() -> Path:
    """ENTRY_OUTPUT (a file) wins, then MAKEFUN_OUTPUT_DIR, then /output."""
    entry_output = os.environ.get("ENTRY_OUTPUT", "").strip()
    if entry_output:
        return Path(entry_output)
    out_dir = os.environ.get("MAKEFUN_OUTPUT_DIR", "").strip() or "/output"
    return Path(out_dir) / "entry.png"


def write_image_entry(raw: bytes) -> Path:
    """Write the entry image atomically, then prove the disk bytes match."""
    out_path = resolve_output_path()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f".{out_path.name}.tmp")
    try:
        tmp_path.write_bytes(raw)
        os.replace(tmp_path, out_path)
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise SystemExit(f"could not write {out_path}: {exc}") from exc
    if hashlib.sha256(out_path.read_bytes()).hexdigest() != IMAGE_SHA256:
        raise SystemExit(f"{out_path} on disk does not match standoff.png")
    return out_path


def main() -> int:
    try:
        raw = IMAGE_FILE.read_bytes()
    except OSError as exc:
        print(f"error: cannot read shipped artwork {IMAGE_FILE}: {exc}",
              file=sys.stderr)
        return 1
    width, height = check_gate(raw)
    entry_path = write_image_entry(raw)
    print(f"wrote {entry_path} ({len(raw)} bytes, {width}x{height}, "
          f"sha256 {IMAGE_SHA256})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
