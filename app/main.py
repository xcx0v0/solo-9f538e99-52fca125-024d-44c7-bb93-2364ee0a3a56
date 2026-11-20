"""FastAPI service: split an OCI image package into transfer volumes and
restore it from the volumes received at an isolated site.

Workflow (both steps are available in the Swagger UI at ``/docs``):

1. ``POST /split`` -- upload an uncompressed single-manifest OCI Image
   Layout tar plus the per-file byte limit of the transfer medium.  The
   image is verified (blob presence/size/SHA-256 and config ``diff_ids``)
   and the original package is cut into data volumes, one check (parity)
   volume and a JSON manifest.  The response is one archive containing all
   of them; every volume is within the limit.
2. ``POST /restore`` -- upload the manifest and the volumes that arrived
   (names kept as ``volume-<n>.bin``).  A number delivered several times
   counts once; a volume whose length or SHA-256 does not match the
   manifest is treated as missing.  One missing volume is rebuilt from the
   parity volume, and the restored original package is returned.  Two or
   more missing volumes, or a restored package that does not match the
   manifest, is an error and nothing is returned.  The restored package is
   verified again with the same image checks.
"""

from __future__ import annotations

import io
import logging
import os
import shutil
import tarfile
import tempfile
from contextlib import asynccontextmanager
from functools import partial

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from .sample_image import build_sample_image
from .unpacker import (
    CHUNK,
    UnpackError,
    pack_image,
    unpack_image,
    verify_image,
)
from .volumes import (
    MANIFEST_NAME,
    check_volume_limit,
    parse_manifest,
    restore_package,
    split_package,
    validate_manifest,
)

logger = logging.getLogger("oci-unpacker")

WORK_ROOT = os.environ.get(
    "UNPACK_WORKDIR", os.path.join(tempfile.gettempdir(), "oci-unpacker")
)
SAMPLE_IMAGE_PATH = os.path.join(WORK_ROOT, "sample-image.tar")

MAX_MANIFEST_BYTES = 1 * 1024 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI):
    os.makedirs(WORK_ROOT, exist_ok=True)
    # Drop leftovers from previous runs so a crash never leaks state between
    # requests.
    for name in os.listdir(WORK_ROOT):
        if name.startswith("req-"):
            shutil.rmtree(os.path.join(WORK_ROOT, name), ignore_errors=True)
    build_sample_image(SAMPLE_IMAGE_PATH)
    yield


app = FastAPI(
    title="OCI Image Volumes",
    version="2.0.0",
    description=(
        "Move a single-manifest OCI Image Layout through media with a "
        "per-file size limit.\n\n"
        "1. `POST /split` with the layout tar and the per-volume byte "
        "limit: verifies the image (blob size/SHA-256 and `diff_ids`) and "
        "returns one archive holding the data volumes, one check volume and "
        "`manifest.json` (volume numbers, lengths, SHA-256; package length "
        "and SHA-256).\n"
        "2. `POST /restore` with the manifest and the received volumes "
        "(keep the volume-<n>.bin names): matching numbers count once, a "
        "wrong length/digest counts as missing, and one missing volume is "
        "recovered from the check volume. The restored original package is "
        "returned and verified again with the same image checks.\n\n"
        "Any verification failure -- at either end -- returns only an "
        "error. Two or more missing volumes, or a restored package whose "
        "length/SHA-256 disagrees with the manifest, also returns only an "
        "error."
    ),
    lifespan=lifespan,
)


@app.get("/", include_in_schema=False)
def root():
    return {
        "service": "oci-image-volumes",
        "docs": "/docs",
        "endpoints": {
            "split": "POST /split",
            "restore": "POST /restore",
            "unpack": "POST /unpack",
            "sample_image": "GET /sample-image",
            "healthz": "GET /healthz",
        },
    }


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok"}


@app.get(
    "/sample-image",
    summary="Download a sample OCI Image Layout tar",
    response_description="sample-image.tar -- a single-manifest OCI Image Layout "
    "with deletions, an opaque directory and a hardlink overwrite",
    responses={200: {"content": {"application/x-tar": {}}}},
)
def sample_image():
    if not os.path.isfile(SAMPLE_IMAGE_PATH):
        raise HTTPException(status_code=404, detail="sample image not available")
    return FileResponse(
        SAMPLE_IMAGE_PATH, media_type="application/x-tar", filename="sample-image.tar"
    )


def _new_workdir():
    os.makedirs(WORK_ROOT, exist_ok=True)
    return tempfile.mkdtemp(prefix="req-", dir=WORK_ROOT)


def _save_upload(upload, path, limit=None):
    """Copy an upload to *path* in blocks; enforce an optional byte limit."""
    written = 0
    with open(path, "wb") as out:
        while True:
            blk = upload.file.read(CHUNK)
            if not blk:
                break
            written += len(blk)
            if limit is not None and written > limit:
                raise UnpackError(f"upload exceeds the {limit}-byte limit")
            out.write(blk)
    return written


def _write_manifest_file(tf, raw, name):
    ti = tarfile.TarInfo(name)
    ti.size = len(raw)
    ti.mtime = 0
    ti.mode = 0o644
    tf.addfile(ti, io.BytesIO(raw))


def _add_file(tf, path, name):
    ti = tarfile.TarInfo(name)
    ti.size = os.path.getsize(path)
    ti.mtime = 0
    ti.mode = 0o644
    with open(path, "rb") as f:
        tf.addfile(ti, f)


@app.post(
    "/split",
    summary="Split an OCI layout tar into transfer volumes",
    response_description="One tar archive with the data volumes, the check "
    "volume and manifest.json (every volume within the given limit)",
    responses={
        200: {"content": {"application/x-tar": {}}},
        400: {
            "description": "Invalid image, invalid limit or an archive too "
            "small to split -- nothing is returned."
        },
    },
)
def split(
    file: UploadFile = File(
        ..., description="Uncompressed single-manifest OCI Image Layout tar"
    ),
    volume_limit: int = Form(
        ...,
        description="Per-volume byte limit of the transfer medium "
        "(no volume in the response will exceed it)",
    ),
):
    work = _new_workdir()
    try:
        check_volume_limit(volume_limit)
        package_path = os.path.join(work, "package.tar")
        _save_upload(file, package_path)
        # Same image checks as the receiving end: blob presence/size/SHA-256
        # and config diff_ids.  A failure returns only an error.
        verify_image(package_path, os.path.join(work, "verify"))
        archive = pack_image(package_path, work)

        vol_dir = os.path.join(work, "volumes")
        os.makedirs(vol_dir)
        manifest = split_package(
            archive.path, archive.length, archive.sha256, vol_dir, volume_limit
        )

        bundle_path = os.path.join(work, "volumes.tar")
        with tarfile.open(bundle_path, "w", format=tarfile.PAX_FORMAT) as tf:
            _write_manifest_file(tf, manifest, MANIFEST_NAME)
            for name in sorted(os.listdir(vol_dir)):
                if name == MANIFEST_NAME:
                    continue
                _add_file(tf, os.path.join(vol_dir, name), name)
    except UnpackError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        logger.exception("unexpected error while splitting")
        raise HTTPException(status_code=500, detail="internal error")
    return FileResponse(
        bundle_path,
        media_type="application/x-tar",
        filename="volumes.tar",
        background=BackgroundTask(partial(shutil.rmtree, work, ignore_errors=True)),
    )


@app.post(
    "/restore",
    summary="Restore the original package from received volumes",
    response_description="The restored original OCI Image Layout tar",
    responses={
        200: {"content": {"application/x-tar": {}}},
        400: {
            "description": "Two or more volumes missing/invalid, a restored "
            "package that disagrees with the manifest, or an image that "
            "fails blob/diff_id verification -- nothing is returned."
        },
    },
)
def restore(
    manifest: UploadFile = File(..., description="The JSON manifest from /split"),
    volumes: list[UploadFile] = File(
        default=[],
        description="The volume files that arrived, keeping their volume-<n>.bin "
        "names (each is checked against the manifest's length and SHA-256)",
    ),
):
    work = _new_workdir()
    try:
        raw = manifest.file.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise UnpackError("manifest is too large")
        doc = parse_manifest(raw)
        plan = validate_manifest(doc)

        recv_dir = os.path.join(work, "received")
        os.makedirs(recv_dir)
        received = []
        for i, upload in enumerate(volumes):
            path = os.path.join(recv_dir, f"upload-{i}.bin")
            _save_upload(upload, path)
            received.append((upload.filename or "", path))

        restored = restore_package(plan, received, os.path.join(work, "package.tar"))
        # The receiving end applies the same image checks before handing the
        # package over; a failure returns only an error.
        verify_image(restored, os.path.join(work, "verify"))
    except UnpackError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        logger.exception("unexpected error while restoring")
        raise HTTPException(status_code=500, detail="internal error")
    return FileResponse(
        restored,
        media_type="application/x-tar",
        filename="package.tar",
        background=BackgroundTask(partial(shutil.rmtree, work, ignore_errors=True)),
    )


@app.post(
    "/unpack",
    summary="Unpack an OCI Image Layout tar into rootfs.tar",
    response_description="The reconstructed root filesystem as rootfs.tar",
    responses={
        200: {"content": {"application/x-tar": {}}},
        400: {
            "description": "Missing blobs, corrupt data, digest/diff_id mismatch "
            "or illegal paths -- nothing is returned."
        },
    },
)
def unpack(
    file: UploadFile = File(
        ..., description="OCI Image Layout tar containing exactly one manifest"
    ),
):
    # Every request gets its own scratch directory: requests never interfere
    # with each other, and a failed request leaves nothing behind.
    work = _new_workdir()
    try:
        upload_path = os.path.join(work, "upload.tar")
        with open(upload_path, "wb") as out:
            shutil.copyfileobj(file.file, out, CHUNK)
        archive = unpack_image(upload_path, work)
    except UnpackError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        shutil.rmtree(work, ignore_errors=True)
        logger.exception("unexpected error while unpacking")
        raise HTTPException(status_code=500, detail="internal error")
    return FileResponse(
        archive.path,
        media_type="application/x-tar",
        filename="rootfs.tar",
        background=BackgroundTask(partial(shutil.rmtree, work, ignore_errors=True)),
    )
