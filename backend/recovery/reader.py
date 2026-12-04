from pathlib import Path
from typing import Callable


class ResilientSectorReader:
    """
    Read-only sector/chunk reader with fault-tolerant bad-sector fallback (zero-fill + logging)
    for corrupted/damaged evidence image recovery.
    """

    def __init__(
        self,
        image_path: Path,
        sector_size: int = 512,
        fault_inject_sectors: set[int] | None = None,
    ) -> None:
        self.image_path = image_path
        self.sector_size = sector_size
        self.fault_inject_sectors = fault_inject_sectors or set()
        self.bad_sectors: list[int] = []
        self.image_size = image_path.stat().st_size

    def read_range(self, offset: int, length: int) -> bytes:
        out = bytearray()
        with open(self.image_path, "rb") as fh:
            pos = offset
            remaining = length
            while remaining > 0 and pos < self.image_size:
                sec_idx = pos // self.sector_size
                sec_off = pos % self.sector_size
                to_read = min(remaining, self.sector_size - sec_off, self.image_size - pos)
                if sec_idx in self.fault_inject_sectors:
                    if sec_idx not in self.bad_sectors:
                        self.bad_sectors.append(sec_idx)
                    out.extend(b"\x00" * to_read)
                else:
                    try:
                        fh.seek(pos)
                        chunk = fh.read(to_read)
                        if len(chunk) < to_read:
                            chunk = chunk + (b"\x00" * (to_read - len(chunk)))
                            if sec_idx not in self.bad_sectors:
                                self.bad_sectors.append(sec_idx)
                        out.extend(chunk)
                    except OSError:
                        if sec_idx not in self.bad_sectors:
                            self.bad_sectors.append(sec_idx)
                        out.extend(b"\x00" * to_read)
                pos += to_read
                remaining -= to_read
        return bytes(out)

    def stream_sectors(
        self,
        chunk_sectors: int = 128,
        progress_cb: Callable[[int, str], None] | None = None,
    ):
        block_bytes = self.sector_size * chunk_sectors
        pos = 0
        while pos < self.image_size:
            to_read = min(block_bytes, self.image_size - pos)
            data = self.read_range(pos, to_read)
            if progress_cb and self.image_size > 0:
                pct = min(99, int((pos / self.image_size) * 100))
                progress_cb(pct, f"Reading sector {pos // self.sector_size}...")
            yield pos, data
            pos += to_read
