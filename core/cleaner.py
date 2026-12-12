from dataclasses import dataclass
import os
from typing import Callable, Optional
from send2trash import send2trash

from core.models import CleanStrategy, ScanItem
from core.utils import expand_home, get_project_roots, record_cleaning_event


@dataclass
class CleanResult:
    succeeded_ids: list[str]
    bytes_freed: int
    errors_skipped: int


class SafeCleaner:
    """Executes safe deletions on macOS exclusively via Send2Trash.

    Enforces strict guards so root directories (`~/Library/Caches`, `~/Library/Logs`,
    `~/Library/Application Support`, `~/Library/Containers`, `~/Downloads`, `~/Library/LaunchAgents`)
    can never be trashed directly.
    """

    STATIC_PROTECTED_PATHS = (
        "~",
        "~/.cache",
        "~/.npm",
        "~/.local",
        "~/.local/share",
        "~/.gemini",
        "~/.gemini/antigravity",
        "~/.gemini/antigravity/playground",
        "~/.gemini/antigravity/browser_recordings",
        "~/Proyectos",
        "~/Projects",
        "~/Developer",
        "~/Code",
        "~/Workspace",
        "~/.Trash",
        "~/Desktop",
        "~/Documents",
        "~/Library",
        "~/Library/Caches",
        "~/Library/Logs",
        "~/Library/Java",
        "~/Library/Java/JavaVirtualMachines",
        "~/Library/Application Support",
        "~/Library/Application Support/MobileSync",
        "~/Library/Application Support/MobileSync/Backup",
        "~/Library/Application Support/com.apple.wallpaper",
        "~/Library/Application Support/com.apple.wallpaper/aerials",
        "~/Library/Application Support/com.apple.wallpaper/aerials/videos",
        "~/Library/Containers",
        "~/Library/Developer",
        "~/Library/Developer/Xcode",
        "~/Library/LaunchAgents",
        "~/Library/Saved Application State",
        "~/Downloads",
    )

    PROTECTED_ROOTS = {os.path.realpath(expand_home(p)) for p in STATIC_PROTECTED_PATHS}

    @classmethod
    def get_protected_roots(cls) -> set[str]:
        roots = set(cls.PROTECTED_ROOTS) | {os.path.realpath(expand_home(p)) for p in cls.STATIC_PROTECTED_PATHS}
        for proj_root in get_project_roots():
            roots.add(os.path.realpath(proj_root))
        return roots

    @classmethod
    def clean_items(
        cls,
        items: list[ScanItem],
        progress_callback: Optional[Callable[[str, float], None]] = None,
    ) -> CleanResult:
        succeeded_ids: list[str] = []
        bytes_freed = 0
        errors_skipped = 0
        total = max(len(items), 1)
        protected_roots = cls.get_protected_roots()

        for idx, item in enumerate(items):
            if progress_callback:
                progress_callback(f"Enviando a la Papelera: {item.name}...", (idx + 1) / total)

            real_target = os.path.realpath(item.path)

            # Safety guard: Never allow trashing a root system directory directly
            if real_target in protected_roots and item.clean_strategy == CleanStrategy.DELETE_ITEM:
                errors_skipped += 1
                continue

            if not os.path.exists(item.path):
                succeeded_ids.append(item.id)
                continue

            if item.clean_strategy == CleanStrategy.DELETE_CONTENTS and os.path.isdir(item.path):
                freed_any, errs = cls._trash_directory_contents(item.path)
                errors_skipped += errs
                if freed_any or errs == 0:
                    succeeded_ids.append(item.id)
                    bytes_freed += item.size_bytes
            else:
                try:
                    send2trash(item.path)
                    succeeded_ids.append(item.id)
                    bytes_freed += item.size_bytes
                except (PermissionError, FileNotFoundError, OSError):
                    if os.path.isdir(item.path):
                        freed_any, errs = cls._trash_directory_contents(item.path)
                        errors_skipped += errs
                        if freed_any:
                            succeeded_ids.append(item.id)
                            bytes_freed += item.size_bytes
                    else:
                        errors_skipped += 1
                except Exception:
                    errors_skipped += 1

        if succeeded_ids:
            record_cleaning_event(bytes_freed, len(succeeded_ids), action="Limpieza segura a Papelera")

        return CleanResult(
            succeeded_ids=succeeded_ids,
            bytes_freed=bytes_freed,
            errors_skipped=errors_skipped,
        )

    @staticmethod
    def _trash_directory_contents(dir_path: str) -> tuple[bool, int]:
        """Sends all internal children of `dir_path` to the macOS Trash while keeping `dir_path` intact."""
        freed_any = False
        errors = 0
        try:
            with os.scandir(dir_path) as entries:
                children = [e.path for e in entries]
        except (PermissionError, FileNotFoundError, OSError):
            return False, 1

        for child_path in children:
            try:
                send2trash(child_path)
                freed_any = True
            except (PermissionError, FileNotFoundError, OSError, Exception):
                errors += 1
                continue

        return freed_any, errors
