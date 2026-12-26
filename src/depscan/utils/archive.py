# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Reads single files from archives in memory, with limits for their size."""

import gzip
import io
import re
import tarfile
import zipfile

MAX_UNPACKED_SIZE = 256 * 1024 * 1024
MAX_METADATA_SIZE = 4 * 1024 * 1024


class LimitedReader(io.RawIOBase):
    """Decompresses gzip data up to a maximum size"""

    def __init__(self, content: bytes, limit: int) -> None:
        super().__init__()
        self._stream = gzip.GzipFile(fileobj=io.BytesIO(content))
        self._remaining = limit

    def readable(self) -> bool:
        """Whether the stream can be read"""
        return True

    def read(self, size: int = -1) -> bytes:
        """Read data, raising ValueError if the limit is exceeded"""
        if size < 0 or size > self._remaining:
            size = self._remaining + 1
        data = self._stream.read(size)
        self._remaining -= len(data)
        if self._remaining < 0:
            raise ValueError("archive is too large")
        return data


def read_zip_file(content: bytes, pattern: "re.Pattern[str]") -> bytes | None:
    """
    Read a file from a ZIP archive

    Args:
        content: Archive
        pattern: Pattern for the whole path of the file

    Returns:
        Content of the first matching file or None if there is none

    Raises:
        ValueError: If the archive is invalid or the file is too large
    """
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            for info in archive.infolist():
                if not pattern.fullmatch(info.filename):
                    continue
                # Other methods ignore the limit when reading
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise ValueError("unsupported compression")
                with archive.open(info) as file:
                    data = file.read(MAX_METADATA_SIZE + 1)
                if len(data) > MAX_METADATA_SIZE:
                    raise ValueError(f"{info.filename} is too large")
                return data
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as e:
        raise ValueError(f"invalid archive: {e}") from e
    return None


def read_tar_file(content: bytes, pattern: "re.Pattern[str]") -> bytes | None:
    """
    Read a file from a tar archive compressed with gzip

    Args:
        content: Archive
        pattern: Pattern for the whole path of the file

    Returns:
        Content of the first matching file or None if there is none

    Raises:
        ValueError: If the archive is invalid or the file is too large
    """
    try:
        with tarfile.open(fileobj=LimitedReader(content, MAX_UNPACKED_SIZE), mode="r|") as archive:
            for member in archive:
                if member.isfile() and pattern.fullmatch(member.name):
                    if member.size > MAX_METADATA_SIZE:
                        raise ValueError(f"{member.name} is too large")
                    file = archive.extractfile(member)
                    return file.read() if file else None
    except (tarfile.TarError, OSError, EOFError) as e:
        raise ValueError(f"invalid archive: {e}") from e
    return None
