from dataclasses import asdict, dataclass
import os
from pathlib import Path, PureWindowsPath

from backend.core.errors import InvalidInput, NotFound, SafetyViolation

SSD_DISCLOSURE_TEXT = (
    "DISCLOSURE: Software-based file overwriting inside sandbox_workspace demonstrates controlled "
    "sanitization semantics only. On SSDs/NVMe drives with wear-leveling, FTL remapping, or TRIM, "
    "software overwrites do NOT guarantee physical erasure of all NAND blocks."
)


@dataclass(frozen=True)
class SandboxStatus:
    sandbox_root: str
    wipe_targets_dir: str
    evidence_images_dir: str
    exports_dir: str
    physical_drive_access_blocked: bool
    admin_elevation_disabled: bool
    ssd_disclosure: str

    def to_dict(self) -> dict:
        return asdict(self)


def display_path(path: Path) -> str:
    raw = str(path)
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


class SandboxGuard:
    """Enforces strict sandbox_workspace containment and read-only/export isolation."""

    def __init__(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        wipe_targets = root / "wipe_targets"
        evidence_images = root / "evidence_images"
        exports = root / "exports"

        wipe_targets.mkdir(parents=True, exist_ok=True)
        evidence_images.mkdir(parents=True, exist_ok=True)
        exports.mkdir(parents=True, exist_ok=True)

        self.sandbox_root = root.resolve(strict=True)
        self.wipe_targets_dir = wipe_targets.resolve(strict=True)
        self.evidence_images_dir = evidence_images.resolve(strict=True)
        self.exports_dir = exports.resolve(strict=True)

    def status(self) -> SandboxStatus:
        return SandboxStatus(
            sandbox_root=display_path(self.sandbox_root),
            wipe_targets_dir=display_path(self.wipe_targets_dir),
            evidence_images_dir=display_path(self.evidence_images_dir),
            exports_dir=display_path(self.exports_dir),
            physical_drive_access_blocked=True,
            admin_elevation_disabled=True,
            ssd_disclosure=SSD_DISCLOSURE_TEXT,
        )

    @staticmethod
    def _reject_dangerous_patterns(raw: str) -> None:
        trimmed = raw.strip()
        if not trimmed:
            raise InvalidInput("Path cannot be empty")

        normalized = trimmed.lower().replace("/", "\\")
        if (
            normalized.startswith("\\\\.\\")
            or normalized.startswith("\\\\?\\physicaldrive")
            or normalized.startswith("\\\\?\\harddiskvolume")
            or "physicaldrive" in normalized
            or "harddiskvolume" in normalized
        ):
            raise SafetyViolation(
                "Physical drive and raw device paths are strictly prohibited"
            )

    def _anchor_candidate(self, candidate: str) -> Path:
        self._reject_dangerous_patterns(candidate)
        p = Path(candidate.strip())
        if not p.is_absolute():
            return self.sandbox_root / p
        return p

    @staticmethod
    def _ensure_no_symlink_chain(anchored: Path, boundary: Path) -> None:
        """Rejects symlinks and NTFS junctions at the target or intermediate components."""
        cur = anchored
        while True:
            is_junction = getattr(cur, "is_junction", lambda: False)()
            if cur.is_symlink() or is_junction:
                raise SafetyViolation("Symlinks and junctions are not permitted inside sandbox paths")
            if cur == boundary or cur.parent == cur:
                break
            cur = cur.parent

    def resolve_wipe_target_file(self, candidate: str) -> Path:
        anchored = self._anchor_candidate(candidate)
        if not anchored.exists():
            raise NotFound(f"Target file does not exist: {candidate}")

        canon = anchored.resolve(strict=True)
        if not canon.is_relative_to(self.wipe_targets_dir) or canon == self.wipe_targets_dir:
            raise SafetyViolation(
                f"Wipe target must be a file strictly inside {display_path(self.wipe_targets_dir)}"
            )

        self._ensure_no_symlink_chain(anchored, self.wipe_targets_dir)

        if not canon.is_file():
            raise InvalidInput("Wipe target must be a regular file, not a directory")

        return canon

    def resolve_wipe_target_dir(self, candidate: str) -> Path:
        anchored = self._anchor_candidate(candidate)
        pre_resolved = anchored.resolve(strict=False)
        if not pre_resolved.is_relative_to(self.wipe_targets_dir) or pre_resolved == self.wipe_targets_dir:
            raise SafetyViolation(
                f"Wipe folder must be strictly inside {display_path(self.wipe_targets_dir)}"
            )
        if not anchored.exists():
            raise NotFound(f"Target folder does not exist: {candidate}")

        canon = anchored.resolve(strict=True)
        if not canon.is_relative_to(self.wipe_targets_dir) or canon == self.wipe_targets_dir:
            raise SafetyViolation(
                f"Wipe folder must be strictly inside {display_path(self.wipe_targets_dir)}"
            )

        self._ensure_no_symlink_chain(anchored, self.wipe_targets_dir)

        if not canon.is_dir():
            raise InvalidInput("Wipe folder target must be a directory")

        return canon

    def resolve_evidence_file_readonly(self, candidate: str) -> Path:
        anchored = self._anchor_candidate(candidate)
        if not anchored.exists():
            raise NotFound(f"Evidence file does not exist: {candidate}")

        canon = anchored.resolve(strict=True)
        if not canon.is_relative_to(self.sandbox_root) or canon == self.sandbox_root:
            raise SafetyViolation(
                f"Evidence file must reside strictly inside {display_path(self.sandbox_root)}"
            )

        self._ensure_no_symlink_chain(anchored, self.sandbox_root)

        if not canon.is_file():
            raise InvalidInput("Evidence path must point to a regular file")

        return canon

    def resolve_export_destination(
        self, candidate_dir: str, evidence_file: str | None = None
    ) -> Path:
        anchored = self._anchor_candidate(candidate_dir)
        resolved = _resolve_possibly_new_path(self.exports_dir, anchored)

        if evidence_file is not None:
            ev_canon = self.resolve_evidence_file_readonly(evidence_file)
            if resolved == ev_canon or resolved == ev_canon.parent:
                raise SafetyViolation(
                    "Export destination must be separate from the evidence source location"
                )

        return resolved

    def resolve_any_sandbox_file_readonly(self, candidate: str) -> Path:
        return self.resolve_evidence_file_readonly(candidate)

    def list_sandbox_files(self) -> dict[str, list[str]]:
        return {
            "wipe_targets": _list_relative_files(self.wipe_targets_dir, self.sandbox_root),
            "evidence_images": _list_relative_files(self.evidence_images_dir, self.sandbox_root),
            "exports": _list_relative_files(self.exports_dir, self.sandbox_root),
        }


def _resolve_possibly_new_path(required_base: Path, candidate: Path) -> Path:
    existing = candidate
    tail: list[str] = []

    while not existing.exists():
        name = existing.name
        if not name or name in (".", ".."):
            raise SafetyViolation(
                f"Export destination must reside strictly inside {display_path(required_base)}"
            )
        tail.append(name)
        parent = existing.parent
        if parent == existing:
            raise SafetyViolation(
                f"Export destination must reside strictly inside {display_path(required_base)}"
            )
        existing = parent

    canon = existing.resolve(strict=True)
    if not canon.is_relative_to(required_base):
        raise SafetyViolation(
            f"Export destination must reside strictly inside {display_path(required_base)}"
        )

    for seg in reversed(tail):
        win_parts = PureWindowsPath(seg).parts
        if len(win_parts) != 1 or seg in (".", ".."):
            raise SafetyViolation("Disallowed path traversal component in export destination")
        canon = canon / seg

    if not canon.is_relative_to(required_base):
        raise SafetyViolation(
            f"Export destination must reside strictly inside {display_path(required_base)}"
        )

    return canon


def _list_relative_files(folder: Path, sandbox_root: Path) -> list[str]:
    files: list[str] = []
    for root, dirs, filenames in os.walk(folder, followlinks=False):
        dirs[:] = [d for d in sorted(dirs) if not (Path(root) / d).is_symlink()]
        for fname in sorted(filenames):
            if fname == ".gitkeep":
                continue
            full = Path(root) / fname
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.resolve().relative_to(sandbox_root)
            files.append(str(rel).replace("\\", "/"))
    return files

