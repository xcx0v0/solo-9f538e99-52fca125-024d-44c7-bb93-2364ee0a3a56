"""Reconstruct an OCI image rootfs from a single-manifest OCI Image Layout tar.

Guarantees provided by this module:

* every blob referenced by index.json / the manifest is checked for
  presence, exact size and SHA-256;
* every layer's ``diff_id`` from the image config is verified against the
  (decompressed) layer tar bytes;
* layers are applied in manifest order, restoring regular files,
  directories, symlinks, hardlinks and permission bits;
* whiteouts (``.wh.<name>``) and opaque markers (``.wh..wh..opq``) only
  remove *lower*-layer content.  A marker never deletes content that is
  added by the same layer, no matter where the marker sits inside the
  layer tar (deletions are computed for the whole layer first, then
  applied to the lower filesystem state, then new entries are written);
* overwriting one end of a hardlink pair never changes the other end,
  because files are replaced by rename, never truncated in place;
* no entry path, symlink target or hardlink target can cause a write
  outside the per-request rootfs directory;
* any missing blob, corruption or illegal path raises :class:`UnpackError`
  and the whole request fails -- no partial filesystem is produced.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import tarfile
import tempfile

CHUNK = 1024 * 1024
MAX_SYMLINK_DEPTH = 255

TAR_MEDIA_TYPES = {
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.docker.image.rootfs.diff.tar",
}
GZIP_MEDIA_TYPES = {
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
}

WHITEOUT_PREFIX = ".wh."
OPAQUE_MARKER = ".wh..wh..opq"


class UnpackError(Exception):
    """Any invalid, missing or corrupt input. Aborts the whole request."""


# ---------------------------------------------------------------------------
# generic helpers
# ---------------------------------------------------------------------------


def _parse_digest(value, _what=""):
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise UnpackError(f"unsupported or missing digest: {value!r}")
    hexd = value[len("sha256:"):]
    if len(hexd) != 64 or any(c not in "0123456789abcdef" for c in hexd):
        raise UnpackError(f"malformed sha256 digest: {value!r}")
    return hexd


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(CHUNK), b""):
            h.update(blk)
    return h.hexdigest()


def _read_json(path, what):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    except FileNotFoundError:
        raise UnpackError(f"missing {what}")
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise UnpackError(f"invalid {what}: {e}")


# ---------------------------------------------------------------------------
# outer tar (the uploaded OCI Image Layout archive)
# ---------------------------------------------------------------------------


def _normalize_archive_name(name, what):
    """Lexically normalize a tar member name; reject anything unsafe."""
    if not isinstance(name, str) or "\x00" in name:
        raise UnpackError(f"{what}: invalid name {name!r}")
    if name.startswith("/"):
        raise UnpackError(f"{what}: absolute path not allowed: {name!r}")
    parts = []
    for p in name.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            raise UnpackError(f"{what}: '..' not allowed: {name!r}")
        parts.append(p)
    return parts


def extract_layout(upload_path, dest):
    """Extract the uploaded layout tar into *dest* (regular files/dirs only)."""
    try:
        tf = tarfile.open(upload_path, "r:*")
    except (tarfile.TarError, OSError) as e:
        raise UnpackError(f"cannot read uploaded tar: {e}")
    with tf:
        for member in tf:
            parts = _normalize_archive_name(member.name, "image layout tar")
            if not parts:
                continue
            target = os.path.join(dest, *parts)
            if member.isdir():
                os.makedirs(target, exist_ok=True)
            elif member.isreg():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    raise UnpackError(f"cannot read {member.name!r} from upload")
                with open(target, "wb") as out:
                    shutil.copyfileobj(src, out, CHUNK)
            else:
                raise UnpackError(
                    f"image layout tar: unsupported entry type for {member.name!r}"
                )


# ---------------------------------------------------------------------------
# descriptor / blob / diff_id verification
# ---------------------------------------------------------------------------


def _verify_blob(path, descriptor, what):
    """Check presence, size and sha256 of one blob. Returns its hex digest.

    The blob is streamed through a bounded in-memory buffer: bytes are
    hashed as they arrive and never assembled as one in-memory copy.
    """
    if not isinstance(descriptor, dict):
        raise UnpackError(f"{what}: invalid descriptor")
    expected = _parse_digest(descriptor.get("digest"), what)
    if not os.path.isfile(path):
        raise UnpackError(f"{what}: missing blob sha256:{expected}")
    size = descriptor.get("size")
    if not isinstance(size, int) or isinstance(size, bool):
        raise UnpackError(f"{what}: descriptor missing size")
    h = hashlib.sha256()
    seen = 0
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(CHUNK), b""):
            seen += len(blk)
            h.update(blk)
    if seen != size:
        raise UnpackError(
            f"{what}: size mismatch for sha256:{expected} "
            f"(expected {size}, got {seen})"
        )
    actual = h.hexdigest()
    if actual != expected:
        raise UnpackError(f"{what}: sha256 mismatch for blob sha256:{expected}")
    return actual


def _prepare_layer(blob_path, media_type, expected_diff_id, workdir, index):
    """Verify one layer blob, decompress if needed, verify its diff_id.

    The plain layer tar is returned as a seekable in-memory buffer
    (:class:`io.BytesIO`); gzip data is decompressed through memory in
    bounded blocks.  Uncompressed layers are returned as their path, with the
    digest already checked against the blob descriptor.

    Returns ``(source, is_fileobj)`` where source is a path or a file object.
    """
    if media_type in TAR_MEDIA_TYPES:
        digest = _sha256_file(blob_path)
        source = blob_path
    elif media_type in GZIP_MEDIA_TYPES:
        buf = io.BytesIO()
        h = hashlib.sha256()
        try:
            with open(blob_path, "rb") as src, gzip.GzipFile(
                fileobj=src, mode="rb"
            ) as gz:
                for blk in iter(lambda: gz.read(CHUNK), b""):
                    h.update(blk)
                    buf.write(blk)
        except (OSError, EOFError) as e:
            buf.close()
            raise UnpackError(f"layer {index}: gzip decompression failed: {e}")
        digest = h.hexdigest()
        source = buf
    else:
        raise UnpackError(f"layer {index}: unsupported mediaType {media_type!r}")
    if digest != expected_diff_id:
        if hasattr(source, "close"):
            source.close()
        raise UnpackError(
            f"layer {index}: diff_id mismatch "
            f"(config says sha256:{expected_diff_id}, got sha256:{digest})"
        )
    if hasattr(source, "seek"):
        source.seek(0)
        return source, True
    return source, False


def load_and_verify(layout_dir, workdir):
    """Verify the whole layout; return ordered list of plain layer tar paths."""
    _read_json(os.path.join(layout_dir, "oci-layout"), "oci-layout")
    index = _read_json(os.path.join(layout_dir, "index.json"), "index.json")
    manifests = index.get("manifests") if isinstance(index, dict) else None
    if not isinstance(manifests, list) or not manifests:
        raise UnpackError("index.json: no manifests")
    if len(manifests) != 1:
        raise UnpackError(
            f"only single-manifest layouts are supported (got {len(manifests)})"
        )

    mdesc = manifests[0]
    mhex = _parse_digest(mdesc.get("digest") if isinstance(mdesc, dict) else None)
    mpath = os.path.join(layout_dir, "blobs", "sha256", mhex)
    _verify_blob(mpath, mdesc, "manifest")
    manifest = _read_json(mpath, "manifest")
    if not isinstance(manifest, dict):
        raise UnpackError("manifest is not a JSON object")

    cdesc = manifest.get("config")
    chex = _parse_digest(cdesc.get("digest") if isinstance(cdesc, dict) else None)
    cpath = os.path.join(layout_dir, "blobs", "sha256", chex)
    _verify_blob(cpath, cdesc, "config")
    config = _read_json(cpath, "config")

    rootfs_cfg = config.get("rootfs") if isinstance(config, dict) else None
    diff_ids = rootfs_cfg.get("diff_ids") if isinstance(rootfs_cfg, dict) else None
    if not isinstance(diff_ids, list):
        raise UnpackError("config: missing rootfs.diff_ids")
    diff_ids = [_parse_digest(d) for d in diff_ids]

    layers = manifest.get("layers")
    if not isinstance(layers, list):
        raise UnpackError("manifest: missing layers")
    if len(layers) != len(diff_ids):
        raise UnpackError(
            f"manifest has {len(layers)} layers but config has "
            f"{len(diff_ids)} diff_ids"
        )

    sources = []
    try:
        for i, ldesc in enumerate(layers):
            if not isinstance(ldesc, dict):
                raise UnpackError(f"layer {i}: invalid descriptor")
            lhex = _parse_digest(ldesc.get("digest"))
            lpath = os.path.join(layout_dir, "blobs", "sha256", lhex)
            _verify_blob(lpath, ldesc, f"layer {i}")
            sources.append(
                _prepare_layer(lpath, ldesc.get("mediaType"), diff_ids[i], workdir, i)
            )
    except BaseException:
        for source, is_buf in sources:
            if is_buf:
                source.close()
        raise
    return sources


def _close_sources(sources):
    for item in sources:
        source, is_buf = item
        if is_buf:
            try:
                source.close()
            except OSError:
                pass


def verify_image(upload_path, workdir):
    """Run the full image verification without producing a rootfs.

    Extracts the layout, checks the manifest/config/layer blobs (presence,
    size, SHA-256) and every layer's ``diff_id``.  Raises
    :class:`UnpackError` on any failure; nothing is returned.
    """
    layout_dir = os.path.join(workdir, "layout")
    os.makedirs(layout_dir)
    extract_layout(upload_path, layout_dir)
    sources = load_and_verify(layout_dir, workdir)
    _close_sources(sources)


# ---------------------------------------------------------------------------
# path safety
# ---------------------------------------------------------------------------


def _resolve_within(root, relpath):
    """Resolve *relpath* against *root*, following existing symlinks.

    The returned absolute path is guaranteed to live inside *root*.
    The final component is never dereferenced (writes operate on it, not
    through it).  Raises UnpackError if the path would escape.
    """
    parts = []  # resolved components so far, relative to root
    todo = [p for p in relpath.split("/") if p not in ("", ".")]
    depth = 0
    while todo:
        comp = todo.pop(0)
        if comp == "..":
            if not parts:
                raise UnpackError(f"path escapes rootfs: {relpath!r}")
            parts.pop()
            continue
        candidate = os.path.join(root, *parts, comp)
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            parts.append(comp)
            continue
        except OSError as e:
            raise UnpackError(f"cannot inspect {relpath!r}: {e}")
        if stat.S_ISLNK(st.st_mode) and todo:
            depth += 1
            if depth > MAX_SYMLINK_DEPTH:
                raise UnpackError(f"too many symlinks resolving {relpath!r}")
            target = os.readlink(candidate)
            tparts = [p for p in target.split("/") if p not in ("", ".")]
            if target.startswith("/"):
                parts = []  # absolute symlink: relative to rootfs root
            todo = tparts + todo
        else:
            parts.append(comp)
    return os.path.join(root, *parts)


def _check_link_target(root, dest_dir_abs, linkname):
    """A symlink created in *dest_dir_abs* with target *linkname* must stay
    inside *root* (absolute targets are rootfs-relative, as in containers)."""
    if not isinstance(linkname, str) or not linkname or "\x00" in linkname:
        raise UnpackError(f"invalid symlink target: {linkname!r}")
    if linkname.startswith("/"):
        parts = []
    else:
        rel = os.path.relpath(dest_dir_abs, root)
        parts = [] if rel == "." else rel.split(os.sep)
    for p in linkname.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if not parts:
                raise UnpackError(f"symlink target escapes rootfs: {linkname!r}")
            parts.pop()
        else:
            parts.append(p)


# ---------------------------------------------------------------------------
# filesystem mutation helpers
# ---------------------------------------------------------------------------


def _remove_existing(path):
    """Delete *path* (file/symlink/dir tree) if it exists."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        shutil.rmtree(path)
    else:
        os.unlink(path)


def _drop_dir_meta(dir_meta, path, include_self):
    prefix = path + os.sep
    for key in [k for k in dir_meta if k.startswith(prefix) or (include_self and k == path)]:
        dir_meta.pop(key, None)


def _apply_meta(path, member, is_link):
    if not is_link:
        os.chmod(path, member.mode & 0o7777)
    if os.geteuid() == 0:
        try:
            os.chown(path, member.uid, member.gid, follow_symlinks=False)
        except OSError:
            pass
    try:
        os.utime(path, (member.mtime, member.mtime), follow_symlinks=False)
    except (OSError, ValueError):
        pass


def _apply_entry(tf, member, rel, rootfs, dir_meta):
    dest = _resolve_within(rootfs, rel)
    parent = os.path.dirname(dest)

    if member.isdir():
        if os.path.islink(dest) or (os.path.lexists(dest) and not os.path.isdir(dest)):
            _remove_existing(dest)
        os.makedirs(dest, exist_ok=True)
        # Directory metadata is applied only after all layers are unpacked,
        # so restrictive modes cannot break writes into this directory and
        # later entries still update its mtime.
        dir_meta[dest] = (member.mode & 0o7777, member.mtime, member.uid, member.gid)
        return

    os.makedirs(parent, exist_ok=True)

    if member.isreg():
        src = tf.extractfile(member)
        if src is None:
            raise UnpackError(f"cannot read file entry {rel!r}")
        if os.path.isdir(dest) and not os.path.islink(dest):
            _remove_existing(dest)
        # Write to a temp file and rename: replacing one end of a hardlink
        # pair must leave the other end's bytes untouched.
        fd, tmp = tempfile.mkstemp(dir=parent, prefix=".unpack-")
        try:
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(src, out, CHUNK)
            os.replace(tmp, dest)
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        _apply_meta(dest, member, is_link=False)
    elif member.issym():
        _check_link_target(rootfs, parent, member.linkname)
        _remove_existing(dest)
        os.symlink(member.linkname, dest)
        _apply_meta(dest, member, is_link=True)
    elif member.islnk():
        tparts = _normalize_archive_name(member.linkname, f"hardlink target of {rel!r}")
        if not tparts:
            raise UnpackError(f"hardlink {rel!r}: empty target")
        src = _resolve_within(rootfs, "/".join(tparts))
        if not os.path.lexists(src):
            raise UnpackError(
                f"hardlink {rel!r}: target {member.linkname!r} not found in rootfs"
            )
        _remove_existing(dest)
        try:
            os.link(src, dest, follow_symlinks=False)
        except OSError as e:
            raise UnpackError(f"hardlink {rel!r}: {e}")
        _apply_meta(dest, member, is_link=False)
    elif member.isfifo():
        _remove_existing(dest)
        os.mkfifo(dest, member.mode & 0o7777)
        _apply_meta(dest, member, is_link=False)
    elif member.ischr() or member.isblk():
        _remove_existing(dest)
        mode = (stat.S_IFCHR if member.ischr() else stat.S_IFBLK) | (member.mode & 0o7777)
        try:
            os.mknod(dest, mode, os.makedev(member.devmajor, member.devminor))
        except PermissionError:
            return  # device nodes need privileges; skip when unprivileged
        _apply_meta(dest, member, is_link=False)
    else:
        raise UnpackError(f"unsupported entry type {member.type!r} for {rel!r}")


# ---------------------------------------------------------------------------
# layer application (whiteout / opaque handling)
# ---------------------------------------------------------------------------


def apply_layer(tar_source, rootfs, dir_meta):
    """Apply one layer.

    ``tar_source`` is either a plain-tar path or ``(source, is_buf)`` as
    returned by :func:`load_and_verify`.
    """
    if isinstance(tar_source, str):
        source, is_buf = tar_source, False
    else:
        source, is_buf = tar_source
    try:
        if is_buf:
            tf = tarfile.open(fileobj=source, mode="r:")
        else:
            tf = tarfile.open(source, mode="r:")
    except (tarfile.TarError, OSError) as e:
        raise UnpackError(f"corrupt layer tar: {e}")
    with tf:
        try:
            members = tf.getmembers()
        except tarfile.TarError as e:
            raise UnpackError(f"corrupt layer tar: {e}")

        entries = []
        deletions = []
        opaque_dirs = []
        for m in members:
            parts = _normalize_archive_name(m.name, "layer entry")
            if not parts:
                continue
            base = parts[-1]
            if base == OPAQUE_MARKER:
                opaque_dirs.append(parts[:-1])
            elif base.startswith(WHITEOUT_PREFIX):
                target_name = base[len(WHITEOUT_PREFIX):]
                if not target_name:
                    raise UnpackError(f"invalid whiteout entry: {m.name!r}")
                deletions.append(parts[:-1] + [target_name])
            else:
                entries.append((m, parts))

        # Phase 1: deletions apply to the *lower* filesystem state only.
        # They are all executed before anything from this layer is written,
        # so a marker can never delete same-layer content regardless of its
        # position inside the layer tar.
        for target in deletions:
            p = _resolve_within(rootfs, "/".join(target))
            _remove_existing(p)
            _drop_dir_meta(dir_meta, p, include_self=True)
        for d in opaque_dirs:
            p = _resolve_within(rootfs, "/".join(d)) if d else rootfs
            if os.path.isdir(p):
                for child in os.listdir(p):
                    _remove_existing(os.path.join(p, child))
            _drop_dir_meta(dir_meta, p, include_self=False)

        # Phase 2: write this layer's new content in tar order.
        for m, parts in entries:
            try:
                _apply_entry(tf, m, "/".join(parts), rootfs, dir_meta)
            except UnpackError:
                raise
            except (OSError, ValueError, tarfile.TarError) as e:
                raise UnpackError(f"failed to apply entry {m.name!r}: {e}")


def _apply_deferred_dir_meta(dir_meta):
    # Deepest directories first so a restrictive parent mode cannot lock us
    # out of still-pending children.
    for path in sorted(dir_meta, key=lambda p: -p.count(os.sep)):
        mode, mtime, uid, gid = dir_meta[path]
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        if os.geteuid() == 0:
            try:
                os.chown(path, uid, gid)
            except OSError:
                pass
        try:
            os.chmod(path, mode)
        except OSError:
            pass
        try:
            os.utime(path, (mtime, mtime))
        except (OSError, ValueError):
            pass


# ---------------------------------------------------------------------------
# rootfs.tar output
# ---------------------------------------------------------------------------


def _tar_add(tf, rootfs, rel, inode_map):
    full = os.path.join(rootfs, rel)
    st = os.lstat(full)
    ti = tarfile.TarInfo(rel)
    ti.mode = stat.S_IMODE(st.st_mode)
    ti.mtime = int(st.st_mtime)
    ti.uid = st.st_uid
    ti.gid = st.st_gid
    if stat.S_ISDIR(st.st_mode):
        ti.type = tarfile.DIRTYPE
        tf.addfile(ti)
        for child in sorted(os.listdir(full)):
            _tar_add(tf, rootfs, rel + "/" + child, inode_map)
    elif stat.S_ISLNK(st.st_mode):
        ti.type = tarfile.SYMTYPE
        ti.linkname = os.readlink(full)
        tf.addfile(ti)
    elif stat.S_ISREG(st.st_mode):
        key = (st.st_dev, st.st_ino)
        if st.st_nlink > 1 and key in inode_map:
            ti.type = tarfile.LNKTYPE
            ti.linkname = inode_map[key]
            tf.addfile(ti)
        else:
            if st.st_nlink > 1:
                inode_map[key] = rel
            ti.type = tarfile.REGTYPE
            ti.size = st.st_size
            with open(full, "rb") as f:
                tf.addfile(ti, f)
    elif stat.S_ISFIFO(st.st_mode):
        ti.type = tarfile.FIFOTYPE
        tf.addfile(ti)
    elif stat.S_ISCHR(st.st_mode):
        ti.type = tarfile.CHRTYPE
        ti.devmajor = os.major(st.st_rdev)
        ti.devminor = os.minor(st.st_rdev)
        tf.addfile(ti)
    elif stat.S_ISBLK(st.st_mode):
        ti.type = tarfile.BLKTYPE
        ti.devmajor = os.major(st.st_rdev)
        ti.devminor = os.minor(st.st_rdev)
        tf.addfile(ti)
    else:
        raise UnpackError(f"unsupported file type in rootfs: {rel}")


def build_rootfs_tar(rootfs, out_path):
    """Write the rootfs as a tar.

    Returns ``(path, length, sha256 hex)``; the digest is computed from the
    bytes actually written, so the caller never re-reads the archive.
    """
    tmp = out_path + ".tmp"
    h = hashlib.sha256()
    length = 0

    class _HashingWriter:
        def __init__(self, fh):
            self._fh = fh

        def write(self, data):
            nonlocal length
            h.update(data)
            self._fh.write(data)
            length += len(data)
            return len(data)

        def tell(self):
            return length

    with open(tmp, "wb") as raw, tarfile.open(
        fileobj=_HashingWriter(raw), mode="w", format=tarfile.PAX_FORMAT
    ) as tf:
        for child in sorted(os.listdir(rootfs)):
            _tar_add(tf, rootfs, child, {})
    os.replace(tmp, out_path)
    return out_path, length, h.hexdigest()


def _hash_archive(path):
    h = hashlib.sha256()
    length = 0
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(CHUNK), b""):
            length += len(blk)
            h.update(blk)
    return length, h.hexdigest()


# ---------------------------------------------------------------------------
# top level
# ---------------------------------------------------------------------------


class Archive:
    """A finished package plus its length and SHA-256 (in memory only)."""

    __slots__ = ("path", "length", "sha256")

    def __init__(self, path, length, sha256_hex):
        self.path = path
        self.length = length
        self.sha256 = sha256_hex


def pack_image(upload_path, workdir):
    """Finish the uploaded layout tar as the package to be split.

    The caller has already run :func:`verify_image`; this only measures the
    package in blocks (no whole-file read).
    """
    length, sha = _hash_archive(upload_path)
    return Archive(upload_path, length, sha)


def unpack_image(upload_path, workdir):
    """Unpack the uploaded layout tar; return an :class:`Archive`.

    Verifies the whole layout once, applies the layers and writes the
    reconstructed rootfs tar.  Raises UnpackError on any problem; nothing is
    returned in that case.
    """
    layout_dir = os.path.join(workdir, "layout")
    os.makedirs(layout_dir)
    extract_layout(upload_path, layout_dir)
    layer_tars = load_and_verify(layout_dir, workdir)
    try:
        rootfs = os.path.join(workdir, "rootfs")
        os.makedirs(rootfs)
        dir_meta = {}
        for tar_source in layer_tars:
            apply_layer(tar_source, rootfs, dir_meta)
        _apply_deferred_dir_meta(dir_meta)
        out_path, length, sha = build_rootfs_tar(
            rootfs, os.path.join(workdir, "rootfs.tar")
        )
    finally:
        _close_sources(layer_tars)
    return Archive(out_path, length, sha)
