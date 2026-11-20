"""Split an image package into transport volumes and restore it.

The package ("原包") is the uploaded single-manifest OCI Image Layout tar,
after the sender has verified the image (blob sizes, SHA-256 and diff_ids).
It is cut into data volumes of at most ``volume_limit`` bytes plus exactly
one check (parity) volume.  The parity volume is the byte-wise XOR of all
data volumes, zero-padded to the longest one, so **any one** missing or
damaged volume -- data or parity -- can be rebuilt from the rest.

All I/O is block oriented: volumes are written and read in :data:`CHUNK`
pieces and SHA-256 is streamed; no package is held in memory as a whole.

The manifest is a JSON document::

    {
      "package": {"length": <int>, "sha256": "sha256:<hex>"},
      "volumes": [
        {"index": 0, "length": <int>, "sha256": "sha256:<hex>"},
        ...
      ]
    }

Data volumes are numbered ``0 .. N-1`` and concatenated in that order.  The
parity volume has the highest number and is exactly as long as the longest
data volume.  Every volume is at most ``volume_limit`` bytes.

Restore rules (they are deliberately strict):

* the volume number comes from the file name (``volume-<n>.bin``); a file
  counts only if its length **and** SHA-256 also match that number's entry
  in the manifest, otherwise it is treated as missing.  Files whose name
  carries no number are not attributed to any volume;
* volumes carrying the same number are folded into one -- a number counts
  if at least one copy is valid, and a duplicate never fills another
  number's slot;
* zero or one missing volumes are tolerated (the parity volume rebuilds one
  missing data volume; a missing parity volume needs no rebuild);
* two or more missing volumes, or a rebuilt package whose length or SHA-256
  differs from the manifest, is an error and nothing is returned.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil

from .unpacker import CHUNK, UnpackError

MANIFEST_NAME = "manifest.json"
VOLUME_PREFIX = "volume-"
VOLUME_SUFFIX = ".bin"


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def digest_hex(value, what="digest"):
    """Accept ``sha256:<hex>`` or bare hex; return lowercase hex."""
    if not isinstance(value, str):
        raise UnpackError(f"{what}: unsupported or missing digest: {value!r}")
    text = value[len("sha256:"):] if value.startswith("sha256:") else value
    text = text.lower()
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise UnpackError(f"{what}: malformed sha256 digest: {value!r}")
    return text


def check_volume_limit(value):
    if not _is_int(value) or value <= 0:
        raise UnpackError("volume limit must be a positive integer number of bytes")
    return value


# ---------------------------------------------------------------------------
# manifest
# ---------------------------------------------------------------------------


def _reject_constant(value):
    raise ValueError(f"non-finite number {value}")


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise UnpackError(f"manifest: duplicate key {key!r}")
        obj[key] = value
    return obj


def parse_manifest(raw):
    """Strictly parse manifest bytes: UTF-8, unique keys, finite numbers."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise UnpackError(f"invalid manifest: not UTF-8: {e}")
    try:
        return json.loads(
            text, object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except (json.JSONDecodeError, ValueError) as e:
        raise UnpackError(f"invalid manifest: {e}")


class Volume:
    __slots__ = ("index", "length", "sha256")

    def __init__(self, index, length, sha256_hex):
        self.index = index
        self.length = length
        self.sha256 = sha256_hex


class Manifest:
    """Validated manifest: data volumes (in order) plus the parity volume."""

    __slots__ = ("package_length", "package_sha256", "data", "parity")

    def __init__(self, package_length, package_sha256, data, parity):
        self.package_length = package_length
        self.package_sha256 = package_sha256
        self.data = data
        self.parity = parity

    @property
    def volumes(self):
        return list(self.data) + [self.parity]


def _pick(mapping, *names):
    for name in names:
        if name in mapping:
            return mapping[name]
    return None


def validate_manifest(doc, volume_limit=None):
    """Check the manifest is internally consistent; return :class:`Manifest`."""
    if not isinstance(doc, dict):
        raise UnpackError("manifest: not a JSON object")
    package = _pick(doc, "package", "archive")
    if not isinstance(package, dict):
        raise UnpackError("manifest: missing 'package'")
    package_length = _pick(package, "length", "size")
    if not _is_int(package_length) or package_length <= 0:
        raise UnpackError("manifest: package length must be a positive integer")
    package_sha = digest_hex(
        _pick(package, "sha256", "digest"), "package"
    )

    raw_volumes = doc.get("volumes")
    if not isinstance(raw_volumes, list) or len(raw_volumes) < 2:
        raise UnpackError(
            "manifest: need at least one data volume and one check volume"
        )

    volumes = {}
    for entry in raw_volumes:
        if not isinstance(entry, dict):
            raise UnpackError("manifest: invalid volume entry")
        index = _pick(entry, "index", "number")
        if not _is_int(index) or index < 0:
            raise UnpackError(f"manifest: invalid volume number {index!r}")
        if index in volumes:
            raise UnpackError(f"manifest: duplicate volume number {index}")
        length = entry.get("length")
        if not _is_int(length) or length <= 0:
            raise UnpackError(f"manifest: volume {index} has invalid length")
        if volume_limit is not None and length > volume_limit:
            raise UnpackError(
                f"manifest: volume {index} is {length} bytes, over the "
                f"{volume_limit}-byte limit"
            )
        volumes[index] = Volume(
            index, length, digest_hex(entry.get("sha256"), f"volume {index}")
        )

    parity_index = max(volumes)
    parity = volumes[parity_index]
    data = [volumes[i] for i in sorted(volumes) if i != parity_index]

    if sum(v.length for v in data) != package_length:
        raise UnpackError(
            "manifest: data volume lengths do not add up to the package length"
        )
    longest = max(v.length for v in data)
    if parity.length != longest:
        raise UnpackError(
            "manifest: check volume must be as long as the longest data volume"
        )
    # Identical volumes (e.g. runs of zero padding in the package) are legal:
    # a file is matched by its name first, so it can only fill the one number
    # it is labelled with.
    return Manifest(package_length, package_sha, data, parity)


def build_manifest(package_length, package_sha_hex, volumes):
    """Serialize a manifest for the given volume list (data then parity)."""
    doc = {
        "package": {
            "length": package_length,
            "sha256": "sha256:" + package_sha_hex,
        },
        "volumes": [
            {
                "index": v.index,
                "length": v.length,
                "sha256": "sha256:" + v.sha256,
            }
            for v in volumes
        ],
    }
    return json.dumps(doc, sort_keys=True).encode()


# ---------------------------------------------------------------------------
# block I/O helpers
# ---------------------------------------------------------------------------


def _hash_file(path):
    h = hashlib.sha256()
    length = 0
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(CHUNK), b""):
            length += len(blk)
            h.update(blk)
    return length, h.hexdigest()


def _xor_files_into(dst_path, src_path):
    """XOR *src_path* into *dst_path* in place, block by block.

    Bytes past the end of the shorter file are treated as zero, so *dst_path*
    keeps its length.  Only ``CHUNK``-sized buffers are held at a time.
    """
    with open(dst_path, "r+b") as dst, open(src_path, "rb") as src:
        offset = 0
        while True:
            dst.seek(offset)
            cur = dst.read(CHUNK)
            if not cur:
                break
            add = src.read(len(cur))
            if len(add) < len(cur):
                add += b"\x00" * (len(cur) - len(add))
            # int.from_bytes/to_bytes is much faster than a per-byte loop on
            # a block this size; the block itself is still bounded by CHUNK.
            mixed = (
                int.from_bytes(cur, "little") ^ int.from_bytes(add, "little")
            ).to_bytes(len(cur), "little")
            dst.seek(offset)
            dst.write(mixed)
            offset += len(cur)


def _copy_blockwise(src_path, dst_path):
    with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
        shutil.copyfileobj(src, dst, CHUNK)
    return os.path.getsize(dst_path)


# ---------------------------------------------------------------------------
# splitting
# ---------------------------------------------------------------------------


def _volume_path(directory, index):
    return os.path.join(directory, f"{VOLUME_PREFIX}{index}{VOLUME_SUFFIX}")


def split_package(archive_path, archive_length, archive_sha_hex, out_dir,
                  volume_limit):
    """Write data volumes, one parity volume and ``manifest.json``.

    Returns the manifest bytes.  Every volume is at most ``volume_limit``
    bytes; the package is read in blocks and never loaded as a whole.
    """
    check_volume_limit(volume_limit)
    if archive_length <= 0:
        raise UnpackError("input package is empty; nothing to split")

    count = (archive_length + volume_limit - 1) // volume_limit
    data_volumes = []
    written_total = 0
    with open(archive_path, "rb") as src:
        for index in range(count):
            length = min(volume_limit, archive_length - written_total)
            h = hashlib.sha256()
            path = _volume_path(out_dir, index)
            remaining = length
            with open(path, "wb") as out:
                while remaining:
                    blk = src.read(min(CHUNK, remaining))
                    if not blk:
                        raise UnpackError(
                            "input package ended while it was being split"
                        )
                    remaining -= len(blk)
                    h.update(blk)
                    out.write(blk)
            written_total += length
            data_volumes.append(Volume(index, length, h.hexdigest()))
    if written_total != archive_length:
        raise UnpackError("input package length changed while splitting")

    # Exactly one check volume: byte-wise XOR of every data volume, sized to
    # the longest data volume.  Built by XOR-ing one volume at a time, so at
    # most two file handles and one block buffer are live.
    parity_len = max(v.length for v in data_volumes)
    parity_index = count
    parity_path = _volume_path(out_dir, parity_index)
    with open(parity_path, "wb") as out:
        out.truncate(parity_len)
    for volume in data_volumes:
        _xor_files_into(parity_path, _volume_path(out_dir, volume.index))
    actual_len, actual_sha = _hash_file(parity_path)
    if actual_len != parity_len:
        raise UnpackError("internal error: check volume has the wrong length")
    if actual_len > volume_limit:
        raise UnpackError("internal error: check volume exceeds the limit")
    parity = Volume(parity_index, parity_len, actual_sha)

    volumes = data_volumes + [parity]
    manifest = build_manifest(archive_length, archive_sha_hex, volumes)
    with open(os.path.join(out_dir, MANIFEST_NAME), "wb") as f:
        f.write(manifest)
    return manifest


# ---------------------------------------------------------------------------
# restoring
# ---------------------------------------------------------------------------


def _number_from_name(name):
    """Extract the volume number from ``volume-<n>.bin`` (or ``<n>``).

    Returns ``None`` when the name carries no number.  Such a file cannot be
    attributed to a volume number and is ignored.
    """
    if not isinstance(name, str):
        return None
    base = os.path.basename(name)
    stem = base
    for suffix in (VOLUME_SUFFIX, ".tar", ".bin", ".vol"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    if stem.startswith(VOLUME_PREFIX):
        stem = stem[len(VOLUME_PREFIX):]
    if stem.isdigit():
        return int(stem)
    return None


def _identify(received, manifest):
    """Match received files (``(name, path)`` pairs) to manifest volumes.

    The number in the file name identifies the volume; its content must then
    match that volume's length and SHA-256, otherwise it counts as missing
    (it is never re-used for another number).  A number delivered more than
    once counts once: any single valid copy is enough and extra copies are
    ignored.  A file whose name carries no number is not part of any volume.
    """
    known = {v.index: v for v in manifest.volumes}
    accepted = {}
    for name, path in received:
        try:
            length, digest = _hash_file(path)
        except OSError as e:
            raise UnpackError(f"cannot read an uploaded volume: {e}")
        number = _number_from_name(name)
        if number is None or number not in known:
            # Without a manifest number a file cannot be attributed, and a
            # number the manifest does not name is not part of the package.
            continue
        volume = known[number]
        if volume.length == length and volume.sha256 == digest:
            accepted.setdefault(number, path)
        # else: wrong length/digest -- this copy counts as missing.
    return accepted


def missing_volumes(manifest, accepted):
    return sorted(
        v.index for v in manifest.volumes if v.index not in accepted
    )


def _rebuild_data_volume(manifest, accepted, missing_index, out_path):
    """Rebuild one missing data volume from the parity volume and the rest."""
    parity_path = accepted[manifest.parity.index]
    _copy_blockwise(parity_path, out_path)
    for volume in manifest.data:
        if volume.index == missing_index:
            continue
        _xor_files_into(out_path, accepted[volume.index])
    target = next(v for v in manifest.data if v.index == missing_index)
    with open(out_path, "r+b") as f:
        f.truncate(target.length)


def restore_package(manifest, received, out_path):
    """Rebuild the package from received volume files into *out_path*.

    ``received`` is a list of ``(name, path)`` pairs.  Zero or one missing
    volumes are tolerated (the parity volume rebuilds a single missing data
    volume).  Two or more missing volumes, or a rebuilt package whose
    length/SHA-256 differs from the manifest, raises :class:`UnpackError`;
    nothing is left at *out_path* on failure.
    """
    accepted = _identify(received, manifest)
    missing = missing_volumes(manifest, accepted)
    if len(missing) >= 2:
        raise UnpackError(
            "two or more volumes are missing or invalid: "
            + ", ".join(str(i) for i in missing)
        )

    h = hashlib.sha256()
    size = 0
    rebuilt = None

    try:
        with open(out_path, "wb") as out:
            def emit(path):
                nonlocal size
                with open(path, "rb") as src:
                    for blk in iter(lambda: src.read(CHUNK), b""):
                        h.update(blk)
                        size += len(blk)
                        out.write(blk)

            for volume in manifest.data:
                if missing and volume.index == missing[0]:
                    # Rebuild the one missing data volume: the check volume
                    # XOR every *other* data volume, truncated to this
                    # volume's length.
                    rebuilt = out_path + ".volume"
                    _rebuild_data_volume(
                        manifest, accepted, volume.index, rebuilt
                    )
                    emit(rebuilt)
                else:
                    emit(accepted[volume.index])
    except BaseException:
        _quiet_unlink(out_path)
        raise
    finally:
        if rebuilt is not None:
            _quiet_unlink(rebuilt)

    if size != manifest.package_length or h.hexdigest() != manifest.package_sha256:
        _quiet_unlink(out_path)
        details = []
        if size != manifest.package_length:
            details.append(f"length {size} != {manifest.package_length}")
        if h.hexdigest() != manifest.package_sha256:
            details.append("sha256 does not match the manifest")
        raise UnpackError(
            "restored package does not match the manifest: " + ", ".join(details)
        )
    return out_path


def _quiet_unlink(path):
    try:
        os.unlink(path)
    except OSError:
        pass
