from __future__ import annotations

import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Tuple


TEXT_EXTENSIONS = {".js", ".cjs", ".mjs", ".ts", ".jsx", ".tsx", ".json", ".html"}
MAX_TEXT_FILE_BYTES = 4 * 1024 * 1024


class AsarFormatError(ValueError):
    """Raised when an ASAR header or entry offset is malformed or out of bounds."""


@dataclass(frozen=True)
class BundleSourceFile:
    logical_path: str
    content: str


def _align4(length: int) -> int:
    remainder = length % 4
    return length if remainder == 0 else length + (4 - remainder)


def build_asar_bytes(files: Dict[str, bytes]) -> bytes:
    """Construct a valid Chromium-pickle-framed ASAR archive in memory (used for tests)."""
    header_root: Dict[str, object] = {"files": {}}
    payload_chunks: List[bytes] = []
    running_offset = 0

    for rel_path, raw in sorted(files.items()):
        parts = [p for p in rel_path.strip("/\\").replace("\\", "/").split("/") if p]
        if not parts or any(p in {".", ".."} for p in parts):
            raise AsarFormatError(f"Unsafe archive entry path: {rel_path!r}")

        cursor = header_root["files"]
        assert isinstance(cursor, dict)
        for segment in parts[:-1]:
            node = cursor.setdefault(segment, {"files": {}})
            assert isinstance(node, dict)
            cursor = node["files"]
            assert isinstance(cursor, dict)

        cursor[parts[-1]] = {"offset": str(running_offset), "size": len(raw)}
        payload_chunks.append(raw)
        running_offset += len(raw)

    json_bytes = json.dumps(header_root, separators=(",", ":")).encode("utf-8")
    aligned_json_len = _align4(len(json_bytes))
    padded_json = json_bytes.ljust(aligned_json_len, b"\x00")

    inner_pickle_payload_size = 4 + aligned_json_len
    outer_header_size = 4 + inner_pickle_payload_size

    prefix = struct.pack(
        "<IIII",
        4,
        outer_header_size,
        inner_pickle_payload_size,
        len(json_bytes),
    )
    return prefix + padded_json + b"".join(payload_chunks)


def iter_asar_text_files(asar_path: Path) -> Iterator[BundleSourceFile]:
    """Read JavaScript, HTML, and JSON text entries from a binary .asar archive safely in memory."""
    data = asar_path.read_bytes()
    if len(data) < 16:
        raise AsarFormatError("ASAR file is truncated (< 16 bytes)")

    size_pickle_payload, header_size, inner_size, string_len = struct.unpack_from("<IIII", data, 0)
    if size_pickle_payload != 4:
        raise AsarFormatError(f"Unexpected outer Chromium pickle payload size: {size_pickle_payload}")

    data_base = 8 + header_size
    json_start = 16
    json_end = json_start + string_len

    if string_len <= 0 or json_end > len(data) or data_base > len(data) or inner_size > header_size:
        raise AsarFormatError("ASAR header lengths exceed archive bounds")

    try:
        header = json.loads(data[json_start:json_end].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AsarFormatError(f"Invalid ASAR header JSON: {exc}") from exc

    if not isinstance(header, dict) or not isinstance(header.get("files"), dict):
        raise AsarFormatError("ASAR header root lacks 'files' dictionary")

    def walk_tree(tree: Dict[str, object], prefix: Tuple[str, ...]) -> Iterator[BundleSourceFile]:
        for name, meta in tree.items():
            if "/" in name or "\\" in name or name in {".", ".."}:
                raise AsarFormatError(f"Path traversal segment in ASAR header: {name!r}")
            if not isinstance(meta, dict):
                continue

            current = prefix + (name,)
            child_files = meta.get("files")
            if isinstance(child_files, dict):
                yield from walk_tree(child_files, current)
                continue

            if meta.get("unpacked"):
                continue

            ext = os.path.splitext(name)[1].lower()
            if ext not in TEXT_EXTENSIONS:
                continue

            raw_offset = meta.get("offset")
            raw_size = meta.get("size")
            if raw_offset is None or raw_size is None:
                continue

            try:
                offset = int(str(raw_offset))
                size = int(str(raw_size))
            except ValueError as exc:
                raise AsarFormatError(f"Non-integer offset/size on {'/'.join(current)}") from exc

            if offset < 0 or size < 0 or size > MAX_TEXT_FILE_BYTES:
                continue

            slice_start = data_base + offset
            slice_end = slice_start + size
            if slice_end > len(data):
                raise AsarFormatError(f"Entry {'/'.join(current)} points past archive EOF")

            logical = "/".join(current)
            if "/node_modules/" in f"/{logical}/":
                continue

            text = data[slice_start:slice_end].decode("utf-8", errors="replace")
            yield BundleSourceFile(logical_path=logical, content=text)

    yield from walk_tree(header["files"], ())


def iter_directory_text_files(root_dir: Path) -> Iterator[BundleSourceFile]:
    """Walk an unpacked Electron application directory while skipping third-party node_modules."""
    root_resolved = root_dir.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirnames[:] = [
            d for d in dirnames
            if d not in {"node_modules", ".git", "dist-installer"}
            and not os.path.islink(os.path.join(dirpath, d))
        ]
        for fname in sorted(filenames):
            ext = os.path.splitext(fname)[1].lower()
            if ext not in TEXT_EXTENSIONS:
                continue
            full_path = Path(dirpath) / fname
            if full_path.is_symlink():
                continue
            try:
                if full_path.stat().st_size > MAX_TEXT_FILE_BYTES:
                    continue
                rel = full_path.resolve().relative_to(root_resolved).as_posix()
                yield BundleSourceFile(
                    logical_path=rel,
                    content=full_path.read_text(encoding="utf-8", errors="replace"),
                )
            except OSError:
                continue


def load_target_sources(target: Path) -> List[BundleSourceFile]:
    if target.is_file():
        return list(iter_asar_text_files(target))
    if target.is_dir():
        return list(iter_directory_text_files(target))
    raise FileNotFoundError(f"Target path does not exist: {target}")
