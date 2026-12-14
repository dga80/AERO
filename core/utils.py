from __future__ import annotations

import ctypes
from ctypes import byref, c_bool, c_char_p, c_int64, c_long, c_void_p, POINTER
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import time
from typing import Callable, Optional


@dataclass
class DiskUsageInfo:
    total_bytes: int
    used_bytes: int
    free_bytes: int
    used_ratio: float


def get_aero_data_dir() -> Path:
    """Returns the user-space AERO data directory (overridable via AERO_DATA_DIR for testing)."""
    override = os.environ.get("AERO_DATA_DIR")
    if override:
        p = Path(override)
    else:
        p = Path.home() / "Library" / "Application Support" / "AERO"
    p.mkdir(parents=True, exist_ok=True)
    return p


@lru_cache(maxsize=1)
def get_chip_name() -> str:
    """Returns a concise name for the Mac processor (e.g. 'Apple M1', 'Apple M3 Pro', 'Intel Core i7')."""
    try:
        brand = subprocess.check_output(
            ["sysctl", "-n", "machdep.cpu.brand_string"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        ).strip()
        if brand:
            if "Intel" in brand:
                brand = brand.replace("(R)", "").replace("(TM)", "")
                brand = brand.split("@")[0].replace("CPU", "").strip()
                brand = " ".join(brand.split())
            return brand
    except Exception:
        pass
    return "macOS"


@lru_cache(maxsize=1)
def is_apple_silicon() -> bool:
    """Returns True when running on Apple Silicon (M-series ARM64)."""
    if platform.machine().lower() in ("arm64", "aarch64"):
        return True
    return "apple" in get_chip_name().lower()


@lru_cache(maxsize=1)
def get_total_ram_bytes() -> int:
    """Returns total physical RAM in bytes via `sysctl -n hw.memsize`."""
    try:
        out = subprocess.check_output(
            ["sysctl", "-n", "hw.memsize"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=2,
        ).strip()
        return int(out)
    except Exception:
        return 8 * (1024 ** 3)


def get_total_ram_label() -> str:
    """Returns a clean RAM capacity label like '8 GB' or '16 GB'."""
    gb = round(get_total_ram_bytes() / (1024 ** 3))
    return f"{max(1, gb)} GB"


def _get_macos_volume_capacities(path: str) -> Optional[tuple[int, int]]:
    """Queries macOS CoreFoundation for total and 'important usage' available bytes (matches Finder/Settings)."""
    if platform.system() != "Darwin":
        return None
    try:
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cf.CFURLCreateFromFileSystemRepresentation.argtypes = [c_void_p, c_char_p, c_long, c_bool]
        cf.CFURLCreateFromFileSystemRepresentation.restype = c_void_p
        cf.CFURLCopyResourcePropertyForKey.argtypes = [
            c_void_p,
            c_void_p,
            POINTER(c_void_p),
            POINTER(c_void_p),
        ]
        cf.CFURLCopyResourcePropertyForKey.restype = c_bool
        cf.CFNumberGetValue.argtypes = [c_void_p, c_long, POINTER(c_int64)]
        cf.CFNumberGetValue.restype = c_bool
        cf.CFRelease.argtypes = [c_void_p]

        encoded = path.encode("utf-8")
        url = cf.CFURLCreateFromFileSystemRepresentation(None, encoded, len(encoded), True)
        if not url:
            return None

        kCFNumberSInt64Type = 4
        try:
            def _read_int_key(key_name: str) -> Optional[int]:
                key = c_void_p.in_dll(cf, key_name)
                val_ref = c_void_p()
                err_ref = c_void_p()
                ok = cf.CFURLCopyResourcePropertyForKey(url, key, byref(val_ref), byref(err_ref))
                if ok and val_ref.value:
                    num = c_int64()
                    got = cf.CFNumberGetValue(val_ref, kCFNumberSInt64Type, byref(num))
                    cf.CFRelease(val_ref)
                    if got:
                        return int(num.value)
                if err_ref.value:
                    cf.CFRelease(err_ref)
                return None

            total = _read_int_key("kCFURLVolumeTotalCapacityKey")
            avail = _read_int_key("kCFURLVolumeAvailableCapacityForImportantUsageKey")
            if total is not None and avail is not None and total > 0:
                return total, avail
        finally:
            cf.CFRelease(url)
    except Exception:
        pass
    return None


def get_apfs_disk_usage(path: str = "/") -> DiskUsageInfo:
    """Returns disk capacity, used bytes, and available bytes matching macOS System Settings."""
    try:
        macos_caps = _get_macos_volume_capacities(path)
        if macos_caps is not None:
            total, free = macos_caps
        else:
            usage = shutil.disk_usage(path)
            total = usage.total
            free = usage.free

        total = max(1, total)
        free = max(0, min(total, free))
        used = max(0, total - free)
        ratio = min(1.0, max(0.0, used / total))
        return DiskUsageInfo(
            total_bytes=total,
            used_bytes=used,
            free_bytes=free,
            used_ratio=ratio,
        )
    except Exception:
        return DiskUsageInfo(total_bytes=0, used_bytes=0, free_bytes=0, used_ratio=0.0)


def check_full_disk_access() -> bool:
    """Detects whether macOS TCC is blocking Full Disk Access on protected user folders."""
    if platform.system() != "Darwin":
        return True
    sentinel_dirs = [
        expand_home("~/Library/Safari"),
        expand_home("~/Library/Messages"),
        expand_home("~/.Trash"),
    ]
    for d in sentinel_dirs:
        if os.path.exists(d):
            try:
                os.listdir(d)
                return True
            except PermissionError:
                return False
            except OSError:
                continue
    return True


def open_full_disk_access_settings() -> None:
    """Opens macOS System Settings directly on Privacy & Security -> Full Disk Access."""
    try:
        subprocess.Popen(
            ["open", "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def expand_home(path: str) -> str:
    """Expands '~' to the active user's home directory."""
    return os.path.expanduser(path)


def abbreviate_path(path: str) -> str:
    """Replaces the user's home directory prefix with '~' for clean UI display."""
    home = os.path.expanduser("~")
    if path.startswith(home):
        return "~" + path[len(home):]
    return path


def format_size(size_bytes: int, decimal: bool = False) -> str:
    """Formats bytes into human-readable KB, MB, or GB strings (binary by default, decimal for macOS disk display)."""
    if size_bytes <= 0:
        return "0 B"
    base = 1000 if decimal else 1024
    gb = size_bytes / (base ** 3)
    if gb >= 1.0:
        return f"{gb:.2f} GB"
    mb = size_bytes / (base ** 2)
    if mb >= 0.1:
        return f"{mb:.1f} MB"
    kb = size_bytes / base
    if kb >= 1.0:
        return f"{kb:.0f} KB"
    return f"{size_bytes} B"


def get_entry_mtime(path: str) -> float:
    """Safely returns the modification timestamp of a file or directory."""
    try:
        return os.stat(path, follow_symlinks=False).st_mtime
    except (PermissionError, FileNotFoundError, OSError):
        return 0.0


def format_age(mtime: float) -> str:
    """Formats a UNIX timestamp into a concise Spanish relative time label."""
    if mtime <= 0:
        return ""
    delta_sec = max(0.0, time.time() - mtime)
    days = int(delta_sec // 86400)
    if days <= 0:
        return "hoy"
    if days == 1:
        return "ayer"
    if days < 30:
        return f"hace {days}d"
    months = days // 30
    if months < 12:
        return f"hace {months} mes" if months == 1 else f"hace {months} meses"
    years = days // 365
    return f"hace {years} año" if years == 1 else f"hace {years} años"


def _stat_physical_bytes(st: os.stat_result) -> int:
    """Returns real physical bytes allocated on APFS (`st_blocks * 512`) when available.

    Crucial on macOS because sparse files like `Docker.raw` report 60 GB logical `st_size`
    while physically consuming only ~7.4 GB on disk.
    """
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None and blocks >= 0:
        physical = blocks * 512
        if physical == 0 and 0 < st.st_size <= 4096:
            return st.st_size
        return physical
    return st.st_size


def fast_dir_size(path: str, cancel_check: Optional[Callable[[], bool]] = None) -> int:
    """Recursively calculates real physical directory size on disk using os.scandir.

    Tracks seen `(st_dev, st_ino)` pairs to avoid double-counting hard links across
    volumes/firmlinks and uses `st_blocks * 512` to report accurate APFS physical space.
    Silently ignores PermissionError, FileNotFoundError, and OSError (SIP protected files).
    """
    total = 0
    seen_inodes: set[tuple[int, int]] = set()
    stack = [path]
    while stack:
        if cancel_check and cancel_check():
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            if st.st_nlink > 1:
                                inode_key = (st.st_dev, st.st_ino)
                                if inode_key in seen_inodes:
                                    continue
                                seen_inodes.add(inode_key)
                            total += _stat_physical_bytes(st)
                    except (PermissionError, FileNotFoundError, OSError):
                        continue
        except (PermissionError, FileNotFoundError, OSError):
            continue
    return total


def get_entry_size(path: str, cancel_check: Optional[Callable[[], bool]] = None) -> int:
    """Gets real physical size on disk of either a file or directory safely."""
    try:
        if os.path.islink(path):
            return 0
        if os.path.isfile(path):
            st = os.stat(path, follow_symlinks=False)
            return _stat_physical_bytes(st)
        if os.path.isdir(path):
            return fast_dir_size(path, cancel_check)
    except (PermissionError, FileNotFoundError, OSError):
        return 0
    return 0


def get_macos_trash_size() -> int:
    """Calculates the current physical size of ~/.Trash (with Finder AppleScript fallback if TCC restricts ~/.Trash)."""
    trash_dir = expand_home("~/.Trash")
    if os.path.isdir(trash_dir):
        try:
            os.listdir(trash_dir)
            return fast_dir_size(trash_dir)
        except (PermissionError, OSError):
            pass

    try:
        out = subprocess.check_output(
            [
                "osascript",
                "-e",
                'tell application "Finder" to if (count items of trash) > 0 then get physical size of trash else return 0',
            ],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=4,
        ).strip()
        if out and out.isdigit():
            return int(out)
    except Exception:
        pass
    return 0


def open_macos_trash() -> None:
    """Opens the user's macOS Trash folder in Finder."""
    try:
        subprocess.Popen(
            ["osascript", "-e", 'tell application "Finder" to open trash', "-e", 'tell application "Finder" to activate'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def empty_macos_trash() -> tuple[bool, str]:
    """Empties the user's macOS Trash safely.

    First attempts Finder AppleScript so Finder updates its Trash icon immediately;
    falls back to removing children inside ~/.Trash directly.
    """
    trash_dir = expand_home("~/.Trash")
    if not os.path.isdir(trash_dir):
        return True, "La Papelera ya está vacía."

    try:
        proc = subprocess.run(
            ["osascript", "-e", 'tell application "Finder" to empty the trash'],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and get_macos_trash_size() == 0:
            return True, "Papelera vaciada correctamente. El espacio ya está libre en tu disco APFS."
    except Exception:
        pass

    errors = 0
    try:
        with os.scandir(trash_dir) as it:
            entries = list(it)
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.path, ignore_errors=False)
                else:
                    os.unlink(entry.path)
            except Exception:
                errors += 1
    except (PermissionError, FileNotFoundError, OSError):
        return False, "No se pudo acceder a ~/.Trash (revisa permisos de Acceso Total al Disco)."

    if errors == 0:
        return True, "Papelera vaciada correctamente. El espacio ya está libre en tu disco APFS."
    return True, f"Papelera vaciada ({errors} elemento(s) en uso fueron omitidos)."


def purge_time_machine_snapshots(snapshots: Optional[list[str]] = None) -> tuple[bool, str]:
    """Purges local APFS Time Machine snapshots using administrator privileges via macOS dialog."""
    dates: list[str] = []
    snap_list = snapshots or []
    if not snap_list:
        try:
            proc = subprocess.run(
                ["tmutil", "listlocalsnapshots", "/"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                snap_list = [l.strip() for l in proc.stdout.splitlines() if "com.apple.TimeMachine." in l]
        except Exception:
            pass

    for s in snap_list:
        m = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6})", s)
        if m:
            dates.append(m.group(1))

    if not dates:
        return True, "No hay instantáneas locales de Time Machine pendientes de purgar."

    cmds = [f"/usr/bin/tmutil deletelocalsnapshots {shlex.quote(d)}" for d in dates]
    shell_cmd = " && ".join(cmds)
    applescript = f"do shell script {json.dumps(shell_cmd)} with administrator privileges"
    try:
        res = subprocess.run(
            ["/usr/bin/osascript", "-e", applescript],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if res.returncode == 0:
            record_cleaning_event(0, len(dates), action=f"Purga de {len(dates)} instantánea(s) Time Machine")
            return True, f"Se purgaron {len(dates)} instantánea(s) local(es) de Time Machine."
        err = (res.stderr or "").strip()
        if "User canceled" in err or "-128" in err:
            return False, "Purga cancelada por el usuario."
        return False, f"No se pudieron purgar las instantáneas: {err or 'error de permisos'}"
    except Exception as exc:
        return False, f"Error al ejecutar tmutil: {exc}"


# -------------------------------------------------------------------------
# Global Exclusions (Whitelist), Project Roots & Cleaning History
# -------------------------------------------------------------------------
def _exclusions_file() -> Path:
    return get_aero_data_dir() / "exclusions.json"


def load_excluded_paths() -> set[str]:
    f = _exclusions_file()
    if not f.is_file():
        return set()
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {os.path.realpath(expand_home(str(x))) for x in data if str(x).strip()}
    except Exception:
        pass
    return set()


def add_excluded_path(path: str) -> tuple[bool, str]:
    try:
        real_p = os.path.realpath(expand_home(path))
        current = load_excluded_paths()
        current.add(real_p)
        _exclusions_file().write_text(
            json.dumps(sorted(current), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return True, f"Excluido de futuros escaneos: {abbreviate_path(real_p)}"
    except Exception as exc:
        return False, f"No se pudo guardar la exclusión: {exc}"


def remove_excluded_path(path: str) -> tuple[bool, str]:
    try:
        real_p = os.path.realpath(expand_home(path))
        current = load_excluded_paths()
        current.discard(real_p)
        current.discard(path)
        _exclusions_file().write_text(
            json.dumps(sorted(current), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return True, f"Eliminado de exclusiones: {abbreviate_path(path)}"
    except Exception as exc:
        return False, f"No se pudo actualizar exclusiones: {exc}"


def is_path_excluded(path: str, excluded: Optional[set[str]] = None) -> bool:
    excl = excluded if excluded is not None else load_excluded_paths()
    if not excl:
        return False
    real_p = os.path.realpath(expand_home(path))
    for root in excl:
        if real_p == root or real_p.startswith(root + os.sep):
            return True
    return False


def _config_file() -> Path:
    return get_aero_data_dir() / "config.json"


def load_aero_config() -> dict:
    f = _config_file()
    if f.is_file():
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def save_aero_config(cfg: dict) -> None:
    try:
        _config_file().write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def get_project_roots() -> list[str]:
    """Returns existing developer workspace directories across standard conventions + custom user config."""
    candidates = [
        expand_home("~/Proyectos"),
        expand_home("~/Projects"),
        expand_home("~/Developer"),
        expand_home("~/Code"),
        expand_home("~/Workspace"),
    ]
    cfg = load_aero_config()
    for custom in cfg.get("custom_project_roots", []):
        if isinstance(custom, str) and custom.strip():
            candidates.append(expand_home(custom.strip()))

    seen: set[str] = set()
    existing: list[str] = []
    for c in candidates:
        real_c = os.path.realpath(c)
        if real_c not in seen and os.path.isdir(real_c):
            seen.add(real_c)
            existing.append(c)
    return existing


def add_custom_project_root(path: str) -> list[str]:
    real_p = os.path.realpath(expand_home(path))
    if os.path.isdir(real_p):
        cfg = load_aero_config()
        roots = [str(x) for x in cfg.get("custom_project_roots", []) if isinstance(x, str)]
        if real_p not in roots:
            roots.append(real_p)
            cfg["custom_project_roots"] = roots
            save_aero_config(cfg)
    return get_project_roots()


def _history_file() -> Path:
    return get_aero_data_dir() / "history.json"


def record_cleaning_event(bytes_freed: int, items_count: int, action: str = "Limpieza a Papelera") -> None:
    """Appends an auditable entry to AERO's local cleaning log."""
    f = _history_file()
    data: dict = {"lifetime_bytes_freed": 0, "events": []}
    if f.is_file():
        try:
            loaded = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            pass

    data["lifetime_bytes_freed"] = int(data.get("lifetime_bytes_freed", 0)) + max(0, int(bytes_freed))
    events = list(data.get("events", []))
    events.insert(
        0,
        {
            "timestamp": datetime.now().strftime("%d/%m/%Y %H:%M"),
            "action": action,
            "bytes_freed": max(0, int(bytes_freed)),
            "items_count": max(0, int(items_count)),
        },
    )
    data["events"] = events[:50]
    try:
        f.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def get_cleaning_history() -> tuple[int, list[dict]]:
    f = _history_file()
    if not f.is_file():
        return 0, []
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return int(data.get("lifetime_bytes_freed", 0)), list(data.get("events", []))
    except Exception:
        pass
    return 0, []


# -------------------------------------------------------------------------
# Reversible macOS Tweaks Backup & Restore
# -------------------------------------------------------------------------
def _tweaks_backup_file() -> Path:
    return get_aero_data_dir() / "tweaks_backup.json"


def _load_tweaks_backup() -> dict:
    f = _tweaks_backup_file()
    if f.is_file():
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"defaults": {}, "disabled_services": [], "disabled_plugins": []}


def _save_tweaks_backup(data: dict) -> None:
    try:
        _tweaks_backup_file().write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def has_recorded_tweaks() -> bool:
    data = _load_tweaks_backup()
    return bool(data.get("defaults") or data.get("disabled_services") or data.get("disabled_plugins"))


def apply_reversible_defaults_bool(domain: str, key: str, value: bool) -> None:
    """Snapshots the original macOS `defaults` value (once) before writing a boolean preference."""
    backup = _load_tweaks_backup()
    defaults_map: dict = backup.setdefault("defaults", {})
    composite_key = f"{domain}::{key}"

    if composite_key not in defaults_map:
        try:
            proc = subprocess.run(
                ["defaults", "read", domain, key],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if proc.returncode == 0:
                raw = proc.stdout.strip()
                defaults_map[composite_key] = {
                    "domain": domain,
                    "key": key,
                    "existed": True,
                    "bool_value": raw in ("1", "true", "TRUE", "YES"),
                }
            else:
                defaults_map[composite_key] = {
                    "domain": domain,
                    "key": key,
                    "existed": False,
                    "bool_value": None,
                }
            _save_tweaks_backup(backup)
        except Exception:
            pass

    subprocess.run(
        ["defaults", "write", domain, key, "-bool", "true" if value else "false"],
        capture_output=True,
        timeout=3,
        check=False,
    )


def record_disabled_background_items(
    services: Optional[list[str]] = None,
    plugins: Optional[list[str]] = None,
) -> None:
    backup = _load_tweaks_backup()
    svc_set = set(backup.get("disabled_services", []))
    plug_set = set(backup.get("disabled_plugins", []))
    if services:
        svc_set.update(services)
    if plugins:
        plug_set.update(plugins)
    backup["disabled_services"] = sorted(svc_set)
    backup["disabled_plugins"] = sorted(plug_set)
    _save_tweaks_backup(backup)


def revert_macos_optimizations() -> tuple[bool, str]:
    """Reverts all macOS `defaults`, `launchctl`, and `pluginkit` tweaks recorded by AERO."""
    backup = _load_tweaks_backup()
    defaults_map: dict = backup.get("defaults", {})
    services: list[str] = backup.get("disabled_services", [])
    plugins: list[str] = backup.get("disabled_plugins", [])

    if not defaults_map and not services and not plugins:
        return False, "No hay ajustes de optimización previos registrados para revertir."

    reverted_count = 0
    for info in defaults_map.values():
        domain = info.get("domain")
        key = info.get("key")
        if not domain or not key:
            continue
        try:
            if info.get("existed"):
                val_str = "true" if info.get("bool_value") else "false"
                subprocess.run(
                    ["defaults", "write", domain, key, "-bool", val_str],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
            else:
                subprocess.run(
                    ["defaults", "delete", domain, key],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
            reverted_count += 1
        except Exception:
            pass

    uid = os.getuid()
    for svc in services:
        try:
            subprocess.run(
                ["launchctl", "enable", f"user/{uid}/{svc}"],
                capture_output=True,
                timeout=3,
                check=False,
            )
            subprocess.run(
                ["launchctl", "enable", f"gui/{uid}/{svc}"],
                capture_output=True,
                timeout=3,
                check=False,
            )
            reverted_count += 1
        except Exception:
            pass

    for plug in plugins:
        try:
            subprocess.run(
                ["pluginkit", "-e", "use", "-i", plug],
                capture_output=True,
                timeout=3,
                check=False,
            )
            reverted_count += 1
        except Exception:
            pass

    _save_tweaks_backup({"defaults": {}, "disabled_services": [], "disabled_plugins": []})
    record_cleaning_event(0, reverted_count, action="Reversión de ajustes macOS")
    return True, f"Se restauraron {reverted_count} ajuste(s) originales de macOS."


def run_quick_macos_optimizations() -> str:
    """Runs safe, reversible user-level macOS optimizations:
    1. Disables orphaned background updaters in launchctl (Microsoft AutoUpdate, OneDrive, Zoom)
    2. Prevents .DS_Store creation on external USB and network drives + disables AdLib daemon
    3. Resets QuickLook thumbnail cache (`qlmanage -r cache`)
    4. Flushes local user DNS cache (`dscacheutil -flushcache`)
    """
    messages: list[str] = []
    uid = os.getuid()
    orphan_services = [
        "com.microsoft.update.agent",
        "com.microsoft.SyncReporter",
        "com.microsoft.OneDriveStandaloneUpdater",
        "us.zoom.updater",
        "us.zoom.updater.login.check",
    ]
    record_disabled_background_items(services=orphan_services)
    for svc in orphan_services:
        try:
            subprocess.run(
                ["launchctl", "disable", f"gui/{uid}/{svc}"],
                capture_output=True,
                timeout=3,
                check=False,
            )
            subprocess.run(
                ["launchctl", "bootout", f"gui/{uid}/{svc}"],
                capture_output=True,
                timeout=3,
                check=False,
            )
        except Exception:
            pass

    try:
        apply_reversible_defaults_bool("com.apple.desktopservices", "DSDontWriteUSBStores", True)
        apply_reversible_defaults_bool("com.apple.desktopservices", "DSDontWriteNetworkStores", True)
        apply_reversible_defaults_bool("com.apple.AdLib", "allowApplePersonalizedAdvertising", False)
        messages.append("E/S USB y Finder optimizados")
    except Exception:
        pass

    try:
        subprocess.run(
            ["qlmanage", "-r", "cache"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        messages.append("Caché de miniaturas QuickLook regenerada")
    except Exception:
        pass

    try:
        subprocess.run(
            ["dscacheutil", "-flushcache"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        messages.append("Caché DNS local limpiada")
    except Exception:
        pass

    if not messages:
        return "Optimizaciones ejecutadas."
    return "✓ " + " • ".join(messages) + "."


def reveal_in_finder(path: str) -> None:
    """Opens macOS Finder and highlights the target file or folder using `open -R`."""
    try:
        if os.path.exists(path):
            subprocess.Popen(
                ["open", "-R", path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except Exception:
        pass
