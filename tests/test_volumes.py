"""Tests for the package -> volumes -> package transfer protocol."""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.volumes import MANIFEST_NAME


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def bundle_members(content: bytes):
    """Split the /split response into (manifest_bytes, {name: bytes})."""
    manifest = None
    volumes = {}
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as tf:
        for m in tf.getmembers():
            if not m.isreg():
                continue
            data = tf.extractfile(m).read()
            if m.name == MANIFEST_NAME:
                manifest = data
            else:
                volumes[m.name] = data
    assert manifest is not None, "bundle has no manifest"
    return manifest, volumes


def split(client, package: bytes, limit: int):
    r = client.post(
        "/split",
        files={"file": ("package.tar", package, "application/x-tar")},
        data={"volume_limit": str(limit)},
    )
    return r


def restore(client, manifest: bytes, volumes):
    files = [("manifest", ("manifest.json", manifest, "application/json"))]
    for i, (name, data) in enumerate(sorted(volumes.items())):
        files.append(("volumes", (name, data, "application/octet-stream")))
    return client.post("/restore", files=files)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def package(client):
    r = client.get("/sample-image")
    assert r.status_code == 200
    return r.content


# ---------------------------------------------------------------------------
# split: shape and limits
# ---------------------------------------------------------------------------


def test_split_returns_manifest_and_volumes(client, package):
    r = split(client, package, 64 * 1024)
    assert r.status_code == 200, r.text
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    assert doc["package"]["length"] == len(package)
    assert doc["package"]["sha256"] == "sha256:" + sha256(package)
    assert len(volumes) == len(doc["volumes"])
    for entry in doc["volumes"]:
        name = f"volume-{entry['index']}.bin"
        data = volumes[name]
        assert len(data) == entry["length"]
        assert entry["sha256"] == "sha256:" + sha256(data)


def test_every_volume_within_limit(client, package):
    limit = 16 * 1024
    r = split(client, package, limit)
    assert r.status_code == 200, r.text
    _manifest, volumes = bundle_members(r.content)
    assert volumes
    for name, data in volumes.items():
        assert 0 < len(data) <= limit, name


def test_manifest_matches_reconstructed_package(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    # concatenating data volumes in index order yields the original package
    ordered = sorted(doc["volumes"], key=lambda v: v["index"])
    data_volumes = ordered[:-1]
    rebuilt = b"".join(volumes[f"volume-{v['index']}.bin"] for v in data_volumes)
    assert rebuilt == package


def test_limit_too_small_for_tiny_package(client, package):
    # A 1-byte limit means one volume per byte plus one check volume; all
    # of them must still respect the limit.
    r = split(client, package, 1)
    assert r.status_code == 200, r.text
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    assert all(len(d) <= 1 for d in volumes.values())
    assert len(indices) == len(package) + 1


def test_tiny_volumes_recover_one_loss_offline(client, package):
    # Same 200-byte limit as below: small enough for many volumes, large
    # enough that /restore's form parser accepts them all.
    limit = 200
    r = split(client, package, limit)
    assert r.status_code == 200, r.text
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    assert len(indices) == -(-len(package) // limit) + 1
    del volumes[f"volume-{indices[3]}.bin"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 200, r.text
    assert r.content == package


def test_single_data_volume_still_has_a_check_volume(client, package):
    # A package that fits in one volume yields one data volume plus the
    # check volume, so the one-loss rule still holds.
    r = split(client, package, len(package) * 4)
    assert r.status_code == 200, r.text
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    assert len(doc["volumes"]) == 2
    # XOR of a single data volume is the data itself, so the two volumes are
    # identical in length and content; a received file is still pinned to
    # its own number by name.
    assert doc["volumes"][0]["sha256"] == doc["volumes"][1]["sha256"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 200, r.text
    assert r.content == package


@pytest.mark.parametrize("limit", [0, -5])
def test_invalid_limit_rejected(client, package, limit):
    r = split(client, package, limit)
    assert r.status_code == 400


def test_invalid_image_rejected(client, package):
    # Corrupt a layer blob: the sender must refuse and return no volumes.
    from tests.test_unpack import LayoutEditor

    ed = LayoutEditor(package)
    digest = ed.layer_digest(0)
    blob = bytearray(ed.files[f"blobs/sha256/{digest}"])
    blob[0] ^= 0xFF
    ed.set_layer_blob_no_desc_fix(digest, bytes(blob))
    r = split(client, ed.to_bytes(), 16 * 1024)
    assert r.status_code == 400
    assert "sha256 mismatch" in r.json()["detail"]


# ---------------------------------------------------------------------------
# restore: happy path and single-loss recovery
# ---------------------------------------------------------------------------


def test_restore_complete_set(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    r = restore(client, manifest, volumes)
    assert r.status_code == 200, r.text
    assert r.content == package


def test_restore_after_losing_one_data_volume(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    data_indices = sorted(v["index"] for v in doc["volumes"])[:-1]
    lost = data_indices[1]
    del volumes[f"volume-{lost}.bin"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 200, r.text
    assert r.content == package


def test_restore_after_losing_the_check_volume(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    parity = max(v["index"] for v in doc["volumes"])
    del volumes[f"volume-{parity}.bin"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 200, r.text
    assert r.content == package


def test_restore_recovers_smallest_volume_too(client, package):
    r = split(client, package, 8192)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    data = sorted(
        (v for v in doc["volumes"] if v["index"] != max(x["index"] for x in doc["volumes"])),
        key=lambda v: v["index"],
    )
    # remove the shortest data volume (the trailing one) if there is one
    shortest = min(data, key=lambda v: v["length"])
    del volumes[f"volume-{shortest['index']}.bin"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 200, r.text
    assert r.content == package


# ---------------------------------------------------------------------------
# restore: failure rules
# ---------------------------------------------------------------------------


def test_two_missing_volumes_is_an_error(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    assert len(indices) >= 3
    for idx in indices[:2]:
        del volumes[f"volume-{idx}.bin"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 400
    assert "two or more" in r.json()["detail"]


def test_wrong_length_counts_as_missing(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    name = f"volume-{indices[0]}.bin"
    volumes[name] = volumes[name] + b"x"
    # exactly one damaged -> recoverable via the check volume
    r2 = restore(client, manifest, volumes)
    assert r2.status_code == 200, r2.text
    assert r2.content == package

    # damage a second one too -> two missing -> error
    name2 = f"volume-{indices[1]}.bin"
    volumes[name2] = volumes[name2][:-1]
    r3 = restore(client, manifest, volumes)
    assert r3.status_code == 400
    assert "two or more" in r3.json()["detail"]


def test_wrong_digest_same_length_counts_as_missing(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    for idx in indices[:2]:
        name = f"volume-{idx}.bin"
        data = bytearray(volumes[name])
        data[0] ^= 0xFF
        volumes[name] = bytes(data)
    r = restore(client, manifest, volumes)
    assert r.status_code == 400
    assert "two or more" in r.json()["detail"]


def test_same_number_twice_counts_once(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    # Upload volume 0 three times (one bad copy follows the valid one); it
    # must count as a single volume, not cover another missing number.
    first = volumes[f"volume-{indices[0]}.bin"]
    volumes["volume-0.bin"] = first
    volumes["copy-0-a.bin"] = first
    volumes["copy-0-b.bin"] = first + b"junk"
    lost = indices[1]
    del volumes[f"volume-{lost}.bin"]
    r = restore(client, manifest, volumes)
    # exactly one number missing -> rebuilt from the check volume
    assert r.status_code == 200, r.text
    assert r.content == package


def test_wrong_named_volume_does_not_stand_in(client, package):
    # A file named volume-1.bin with the *content* of volume 2 must count as
    # a damaged volume 1 (missing), not as a valid volume 2.  Volume 2 is
    # also absent, so two numbers end up missing.
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    assert len(indices) >= 3
    copies = dict(volumes)
    del volumes["volume-2.bin"]
    volumes["volume-1.bin"] = copies["volume-2.bin"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 400
    assert "two or more" in r.json()["detail"]


def test_unnamed_file_is_ignored(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    copies = dict(volumes)
    # Two manifest numbers missing: a valid volume uploaded under a name
    # without a number cannot fill either slot, so this must fail.
    del volumes[f"volume-{indices[0]}.bin"]
    del volumes[f"volume-{indices[1]}.bin"]
    volumes["unsorted-upload.bin"] = copies[f"volume-{indices[1]}.bin"]
    r = restore(client, manifest, volumes)
    assert r.status_code == 400
    assert "two or more" in r.json()["detail"]


def test_identical_volume_numbers_are_one_volume():
    from app.volumes import Manifest, Volume, _identify
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        a = os.path.join(td, "a")
        with open(a, "wb") as f:
            f.write(b"AAAA")
        # same content, uploaded twice under the same number and as a copy
        manifest = Manifest(
            8,
            "0" * 64,
            [Volume(0, 4, sha256(b"AAAA")), Volume(1, 4, sha256(b"BBBB"))],
            Volume(2, 4, sha256(b"CCCC")),
        )
        accepted = _identify(
            [("volume-0.bin", a), ("volume-0.bin", a), ("copy-0.bin", a)], manifest
        )
        assert set(accepted) == {0}


def test_bad_copy_does_not_hide_a_good_copy(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    good = volumes[f"volume-{indices[0]}.bin"]
    bad = b"\x00" * len(good)
    # the first uploaded copy is corrupt, the second is fine: the number
    # still counts as present
    files = [("manifest", ("manifest.json", manifest, "application/json"))]
    for name, data in sorted(volumes.items()):
        if name == f"volume-{indices[0]}.bin":
            files.append(("volumes", ("damaged.bin", bad, "application/octet-stream")))
            files.append(("volumes", (name, good, "application/octet-stream")))
        else:
            files.append(("volumes", (name, data, "application/octet-stream")))
    r = client.post("/restore", files=files)
    assert r.status_code == 200, r.text
    assert r.content == package


def test_duplicate_of_missing_number_alone_does_not_help(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    indices = sorted(v["index"] for v in doc["volumes"])
    # remove the check volume and one data volume, then upload garbage twice
    parity = indices[-1]
    lost = indices[0]
    del volumes[f"volume-{parity}.bin"]
    del volumes[f"volume-{lost}.bin"]
    volumes["dup-a.bin"] = b"garbage"
    volumes["dup-b.bin"] = b"garbage"
    r = restore(client, manifest, volumes)
    assert r.status_code == 400
    assert "two or more" in r.json()["detail"]


def test_restored_digest_mismatch_rejected(client, package):
    # Manifest that is internally consistent but describes the wrong
    # package digest: restore must fail and return no archive.
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    doc["package"]["sha256"] = "sha256:" + "0" * 64
    bad = json.dumps(doc, sort_keys=True).encode()
    r = restore(client, bad, volumes)
    assert r.status_code == 400
    assert "manifest" in r.json()["detail"]


def test_restored_length_mismatch_rejected(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    # Claim one byte more than the volumes actually hold: the restored bytes
    # are complete and match the digest, but their length does not.
    doc["package"]["length"] = len(b"".join(
        volumes[f"volume-{v['index']}.bin"]
        for v in sorted(doc["volumes"], key=lambda v: v["index"])[:-1]
    )) + 1
    bad = json.dumps(doc, sort_keys=True).encode()
    r = restore(client, bad, volumes)
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert "manifest" in detail or "length" in detail


def test_corrupt_manifest_rejected(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    for bad in (b"", b"{", b"[]", b'{"volumes": []}', b"not json"):
        r = restore(client, bad, volumes)
        assert r.status_code == 400


def test_duplicate_manifest_keys_rejected(client, package):
    r = split(client, package, 16 * 1024)
    _manifest, volumes = bundle_members(r.content)
    bad = b'{"package":{"length":1,"length":1,"sha256":"sha256:' + b"0" * 64 + b'"},"volumes":[]}'
    r = restore(client, bad, volumes)
    assert r.status_code == 400
    assert "duplicate" in r.json()["detail"]


def test_manifest_volume_over_limit_rejected(client, package):
    r = split(client, package, 16 * 1024)
    manifest, volumes = bundle_members(r.content)
    doc = json.loads(manifest)
    doc["volumes"][0]["length"] = 10 ** 9
    bad = json.dumps(doc).encode()
    r = restore(client, bad, volumes)
    assert r.status_code == 400


def test_restored_image_fails_verification(client, package):
    # Split a package that carries a corrupted layer, bypassing the /split
    # image checks, so restore succeeds at the volume level but the rebuilt
    # package fails image verification and only an error is returned.
    from tests.test_unpack import LayoutEditor
    from app.volumes import split_package
    import tempfile

    ed = LayoutEditor(package)
    digest = ed.layer_digest(1)
    ed.files[f"blobs/sha256/{digest}"] = b"definitely not these bytes"
    broken = ed.to_bytes()

    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "broken.tar")
        with open(path, "wb") as f:
            f.write(broken)
        manifest = split_package(path, len(broken), sha256(broken), td, 4096)
        volumes = {}
        for name in sorted(os.listdir(td)):
            if name == MANIFEST_NAME:
                continue
            with open(os.path.join(td, name), "rb") as f:
                volumes[name] = f.read()

    r = restore(client, manifest, volumes)
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert "size mismatch" in detail or "sha256" in detail or "manifest" in detail
