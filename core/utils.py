import ctypes
from ctypes import wintypes
import functools
import os
import re
import subprocess
from typing import Callable, Optional

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

FILE_ATTRIBUTE_SPARSE_FILE = 0x00000200
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_PINNED = 0x00080000
FILE_ATTRIBUTE_UNPINNED = 0x00100000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

CLOUD_OR_SPARSE_MASK = (
    FILE_ATTRIBUTE_SPARSE_FILE
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_longlong),
        ("i64NumItems", ctypes.c_longlong),
    ]


class _PROCESS_POWER_THROTTLING_STATE(ctypes.Structure):
    _fields_ = [
        ("Version", wintypes.DWORD),
        ("ControlMask", wintypes.DWORD),
        ("StateMask", wintypes.DWORD),
    ]


if os.name == "nt":
    _kernel32 = ctypes.windll.kernel32
    _GetCompressedFileSizeW = _kernel32.GetCompressedFileSizeW
    _GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    _GetCompressedFileSizeW.restype = wintypes.DWORD
    _GetLastError = ctypes.GetLastError

    _shell32 = ctypes.windll.shell32
    _SHQueryRecycleBinW = _shell32.SHQueryRecycleBinW
    _SHQueryRecycleBinW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SHQUERYRBINFO)]
    _SHQueryRecycleBinW.restype = wintypes.HRESULT

    _SHEmptyRecycleBinW = _shell32.SHEmptyRecycleBinW
    _SHEmptyRecycleBinW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.DWORD]
    _SHEmptyRecycleBinW.restype = wintypes.HRESULT

    _user32 = ctypes.windll.user32
    _GetForegroundWindow = getattr(_user32, "GetForegroundWindow", None)
    if _GetForegroundWindow:
        _GetForegroundWindow.restype = wintypes.HWND
    _GetWindowThreadProcessId = getattr(_user32, "GetWindowThreadProcessId", None)
    if _GetWindowThreadProcessId:
        _GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        _GetWindowThreadProcessId.restype = wintypes.DWORD

    _SetProcessInformation = getattr(_kernel32, "SetProcessInformation", None)
    if _SetProcessInformation:
        _SetProcessInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        _SetProcessInformation.restype = wintypes.BOOL

    _SetPriorityClass = getattr(_kernel32, "SetPriorityClass", None)
    if _SetPriorityClass:
        _SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        _SetPriorityClass.restype = wintypes.BOOL
else:
    _GetCompressedFileSizeW = None
    _GetLastError = None
    _SHQueryRecycleBinW = None
    _SHEmptyRecycleBinW = None
    _GetForegroundWindow = None
    _GetWindowThreadProcessId = None
    _SetProcessInformation = None
    _SetPriorityClass = None


@functools.lru_cache(maxsize=1)
def _get_user_home() -> str:
    return os.path.normpath(os.path.expanduser("~"))


@functools.lru_cache(maxsize=1)
def get_user_desktop_dir() -> str:
    """Returns the true user Desktop directory path, resolving OneDrive or Spanish Windows shell paths."""
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as k:
            val, _ = winreg.QueryValueEx(k, "Desktop")
            exp = os.path.normpath(os.path.expandvars(str(val)))
            if os.path.isdir(exp):
                return exp
    except Exception:
        pass
    return expand_home("~/Desktop")


@functools.lru_cache(maxsize=1)
def get_user_downloads_dir() -> str:
    """Returns the true user Downloads directory path, resolving OneDrive or custom shell paths."""
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as k:
            for key_name in ["{374DE290-123F-4565-9164-39C4925E467B}", "{7D83EE9B-2244-4E70-B1F5-5393042AF1E4}"]:
                try:
                    val, _ = winreg.QueryValueEx(k, key_name)
                    exp = os.path.normpath(os.path.expandvars(str(val)))
                    if os.path.isdir(exp):
                        return exp
                except OSError:
                    continue
    except Exception:
        pass
    return expand_home("~/Downloads")


def expand_home(path: str) -> str:
    """Expands '~' and Windows environment variables (%LOCALAPPDATA%, %APPDATA%, etc.)."""
    expanded = os.path.expandvars(os.path.expanduser(path))
    return os.path.normpath(expanded)


def abbreviate_path(path: str) -> str:
    """Replaces the user's home directory prefix with '~' for clean UI display."""
    norm_path = os.path.normpath(path)
    home = _get_user_home()
    if norm_path.lower().startswith(home.lower()):
        return "~" + norm_path[len(home):]
    return norm_path


def format_size(size_bytes: int) -> str:
    """Formats bytes into human-readable KB, MB, or GB strings."""
    if size_bytes <= 0:
        return "0 B"
    gb = size_bytes / (1024 ** 3)
    if gb >= 1.0:
        return f"{gb:.2f} GB"
    mb = size_bytes / (1024 ** 2)
    if mb >= 0.1:
        return f"{mb:.1f} MB"
    kb = size_bytes / 1024
    if kb >= 1.0:
        return f"{kb:.0f} KB"
    return f"{size_bytes} B"


@functools.lru_cache(maxsize=1)
def get_total_ram_bytes() -> int:
    """Returns total physical RAM installed in bytes."""
    try:
        import psutil
        return int(psutil.virtual_memory().total)
    except Exception:
        pass
    try:
        class _MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", wintypes.DWORD),
                ("dwMemoryLoad", wintypes.DWORD),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64),
            ]
        stat = _MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return int(stat.ullTotalPhys)
    except Exception:
        pass
    return 8 * (1024 ** 3)


@functools.lru_cache(maxsize=1)
def get_total_ram_label() -> str:
    """Returns a clean RAM capacity label like '8 GB' or '16 GB'."""
    gb = round(get_total_ram_bytes() / (1024 ** 3))
    return f"{max(1, gb)} GB"


@functools.lru_cache(maxsize=1)
def get_chip_name() -> str:
    """Returns a concise name for the Windows processor (e.g. 'Intel Core i5-1135G7', 'AMD Ryzen 7 5800H')."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
        clean = " ".join(val.split()).strip()
        if clean:
            # Shorten generic tokens if present
            clean = clean.replace("(R)", "").replace("(TM)", "").replace(" CPU", "").strip()
            return clean
    except Exception:
        pass
    return "Procesador PC"


@functools.lru_cache(maxsize=1)
def get_gpu_info() -> tuple[str, int]:
    """Returns concise GPU display name and dedicated/accessible VRAM in bytes."""
    name = "GPU Integrada / Dedicada"
    vram = 0
    try:
        import winreg
        key_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                sub = winreg.EnumKey(k, i)
                try:
                    with winreg.OpenKey(k, sub) as sk:
                        desc, _ = winreg.QueryValueEx(sk, "DriverDesc")
                        desc_str = desc.strip()
                        if desc_str and not desc_str.lower().startswith("microsoft basic"):
                            name = desc_str.replace("(R)", "").replace("(TM)", "").strip()
                            for vname in ["HardwareInformation.qwMemorySize", "HardwareInformation.MemorySize"]:
                                try:
                                    v, _ = winreg.QueryValueEx(sk, vname)
                                    val = 0
                                    if isinstance(v, (bytes, bytearray)):
                                        val = int.from_bytes(v, "little")
                                    else:
                                        val = int(v)
                                    if val > 0:
                                        vram = val
                                        break
                                except Exception:
                                    pass
                            break
                except Exception:
                    pass
    except Exception:
        pass
    return name, vram


def _get_ntfs_physical_file_size(path: str, st: os.stat_result) -> int:
    """Returns real physical bytes allocated on NTFS (`GetCompressedFileSizeW`).
    
    Crucial on Windows because sparse files like WSL2/Docker `ext4.vhdx` or OneDrive
    cloud-only files report huge logical `st_size` while physically consuming much less (or 0 B) on SSD.
    """
    attrs = getattr(st, "st_file_attributes", 0)
    # If it's a cloud placeholder (OneDrive online-only), it occupies 0 physical bytes locally
    if attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE):
        return 0

    if _GetCompressedFileSizeW and ((attrs & FILE_ATTRIBUTE_SPARSE_FILE) or st.st_size >= 32 * 1024 * 1024):
        try:
            high_dword = wintypes.DWORD(0)
            low_dword = _GetCompressedFileSizeW(
                path, ctypes.byref(high_dword)
            )
            if low_dword != 0xFFFFFFFF or (_GetLastError and _GetLastError() == 0):
                return (high_dword.value << 32) + low_dword
        except Exception:
            pass
    return st.st_size


def fast_dir_size(path: str, cancel_check: Optional[Callable[[], bool]] = None) -> int:
    """Recursively calculates real physical directory size on NTFS disk using os.scandir.
    
    Skips NTFS junctions/reparse points to avoid infinite loops or double-counting,
    and uses `GetCompressedFileSizeW` for sparse/large files (e.g. Docker/WSL2 .vhdx).
    Silently ignores PermissionError, FileNotFoundError, and OSError.
    """
    total = 0
    stack = [path]
    while stack:
        if cancel_check and cancel_check():
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                        attrs = getattr(st, "st_file_attributes", 0)
                        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            total += _get_ntfs_physical_file_size(entry.path, st)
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
            return _get_ntfs_physical_file_size(path, st)
        if os.path.isdir(path):
            return fast_dir_size(path, cancel_check)
    except (PermissionError, FileNotFoundError, OSError):
        return 0
    return 0


def get_windows_trash_size() -> int:
    """Calculates the current physical size of the Windows Recycle Bin via SHQueryRecycleBinW."""
    if os.name != "nt" or not _SHQueryRecycleBinW:
        return 0
    try:
        rb_info = _SHQUERYRBINFO()
        rb_info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        # Passing None queries the aggregated Recycle Bin across all local drives
        res = _SHQueryRecycleBinW(None, ctypes.byref(rb_info))
        if res == 0 and rb_info.i64Size >= 0:
            return int(rb_info.i64Size)
    except Exception:
        pass
    return 0


def open_windows_trash() -> None:
    """Opens the Windows Recycle Bin in File Explorer."""
    try:
        subprocess.Popen(
            ["explorer.exe", "shell:RecycleBinFolder"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def empty_windows_trash() -> tuple[bool, str]:
    """Empties the Windows Recycle Bin safely using SHEmptyRecycleBinW."""
    if os.name != "nt":
        return False, "Función disponible solo en Windows."

    if get_windows_trash_size() == 0:
        return True, "La Papelera de reciclaje ya está vacía."

    # Flags: SHERB_NOCONFIRMATION (0x1) | SHERB_NOPROGRESSUI (0x2) | SHERB_NOSOUND (0x4) = 0x7
    if _SHEmptyRecycleBinW:
        try:
            res = _SHEmptyRecycleBinW(None, None, 0x00000007)
            if res == 0 or get_windows_trash_size() == 0:
                return (
                    True,
                    "Papelera de reciclaje vaciada correctamente. El espacio ya está libre en tu disco NTFS.",
                )
        except Exception:
            pass

    # Fallback via PowerShell Clear-RecycleBin
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Clear-RecycleBin -Force -ErrorAction SilentlyContinue"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if proc.returncode == 0 or get_windows_trash_size() == 0:
            return (
                True,
                "Papelera de reciclaje vaciada correctamente. El espacio ya está libre en tu disco NTFS.",
            )
    except Exception:
        pass

    return False, "No se pudo vaciar por completo la Papelera (algún archivo podría estar en uso)."


PROTECTED_SYSTEM_PROCESSES = {
    "dwm.exe",
    "csrss.exe",
    "explorer.exe",
    "services.exe",
    "smss.exe",
    "lsass.exe",
    "wininit.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "teams.exe",
    "ms-teams.exe",
    "zoom.exe",
    "obs64.exe",
    "antigravity.exe",
    "python.exe",
    "pythonw.exe",
    "aero.exe",
    "aero-pc.exe",
}

BACKGROUND_THROTTLED_NAMES = {
    "widgets",
    "widgetservice",
    "searchhost",
    "textinputhost",
    "phoneexperiencehost",
    "gamebar",
    "gamebarftserver",
    "xboxpcappft",
    "microsoftedgeupdate",
    "googleupdate",
    "braveupdate",
    "onedrivestandaloneupdater",
    "coresync",
    "ccxprocess",
    "adobeipcbroker",
    "adobecollabsync",
    "acrotray",
    "armsvc",
    "steamwebhelper",
    "crossdevicemanager",
    "clipchamp",
}


def get_foreground_process_id() -> int:
    """Returns the process ID of the active foreground window, or 0 if none."""
    if os.name != "nt" or not _GetForegroundWindow or not _GetWindowThreadProcessId:
        return 0
    try:
        hwnd = _GetForegroundWindow()
        if hwnd:
            fg_pid = wintypes.DWORD()
            _GetWindowThreadProcessId(hwnd, ctypes.byref(fg_pid))
            return int(fg_pid.value)
    except Exception:
        pass
    return 0


def enable_process_eco_mode(handle) -> bool:
    """Applies Windows 10/11 EcoQoS (Efficiency Mode) to a process handle."""
    if os.name != "nt" or not _SetProcessInformation:
        return False
    try:
        state = _PROCESS_POWER_THROTTLING_STATE()
        state.Version = 1  # PROCESS_POWER_THROTTLING_CURRENT_VERSION
        state.ControlMask = 0x1 | 0x4  # EXECUTION_SPEED | IGNORE_TIMER_RESOLUTION
        state.StateMask = 0x1 | 0x4
        res = _SetProcessInformation(handle, 4, ctypes.byref(state), ctypes.sizeof(state))
        return bool(res)
    except Exception:
        return False


def set_process_idle_priority(handle) -> bool:
    """Sets process CPU priority to BELOW_NORMAL (0x4000) or IDLE."""
    if os.name != "nt" or not _SetPriorityClass:
        return False
    try:
        return bool(_SetPriorityClass(handle, 0x00004000))
    except Exception:
        return False


def trim_background_working_sets(skip_pids: Optional[set[int]] = None, only_idle: bool = True) -> int:
    """Uses Windows API EmptyWorkingSet on genuine idle background user processes
    to return unneeded RAM pages back to the system safely, and sets EcoQoS / BELOW_NORMAL
    priority on background updaters and daemons.

    PROTECTS:
    - The active foreground window process (prevents stutter when user switches back)
    - Essential compositor & system processes (DWM, Explorer, CSRSS)
    - Processes actively running CPU workloads (prevents memory thrashing)

    Returns the number of processes safely trimmed.
    """
    if os.name != "nt":
        return 0

    trimmed_count = 0
    my_pid = os.getpid()
    fg_pid = get_foreground_process_id()

    # Permissions: QUERY_INFORMATION (0x0400) | SET_QUOTA (0x0100) | SET_INFORMATION (0x0200)
    DESIRED_ACCESS = 0x0700

    try:
        import psutil
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi

        for proc in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent", "io_counters"]):
            try:
                info = proc.info
                pid = info.get("pid")
                if not pid or pid == my_pid or pid <= 4:
                    continue
                if skip_pids and pid in skip_pids:
                    continue
                if fg_pid and pid == fg_pid:
                    continue  # Protect active foreground app!

                raw_name = (info.get("name") or "").lower()
                if raw_name in PROTECTED_SYSTEM_PROCESSES:
                    continue  # Protect DWM, Explorer, CSRSS, audio/calls

                mem = info.get("memory_info")
                rss = int(mem.rss) if mem else 0
                if rss < 8 * 1024 * 1024:
                    continue  # Skip tiny processes

                cpu = float(info.get("cpu_percent") or 0.0)
                if only_idle and cpu >= 1.8:
                    continue  # Process is actively doing work; don't page it out!

                handle = kernel32.OpenProcess(DESIRED_ACCESS, False, pid)
                if not handle:
                    # Fallback to standard access if SET_INFORMATION fails
                    handle = kernel32.OpenProcess(0x0400 | 0x0100, False, pid)

                if handle:
                    try:
                        stem = os.path.splitext(raw_name)[0]
                        if stem in BACKGROUND_THROTTLED_NAMES or any(k in stem for k in BACKGROUND_THROTTLED_NAMES):
                            enable_process_eco_mode(handle)
                            set_process_idle_priority(handle)

                        if psapi.EmptyWorkingSet(handle):
                            trimmed_count += 1
                    except Exception:
                        pass
                    finally:
                        kernel32.CloseHandle(handle)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except Exception:
        pass

    return trimmed_count


def apply_ui_latency_tweaks() -> tuple[bool, str]:
    """Reduces Windows desktop UI latency by setting MenuShowDelay to 10ms (down from 400ms),
    removing artificial StartupDelay in Explorer, and disabling GameDVR background capture.
    """
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    import winreg
    applied = []

    # 1. MenuShowDelay: Default is 400ms -> set to 10ms for instant menus
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Control Panel\Desktop",
            0,
            winreg.KEY_SET_VALUE,
        ) as k:
            winreg.SetValueEx(k, "MenuShowDelay", 0, winreg.REG_SZ, "10")
            applied.append("Retardo de menús reducido a 10 ms (antes 400 ms)")
    except Exception:
        pass

    # 2. Explorer StartupDelayInMSec: Default is delayed -> set to 0 ms
    try:
        ser_key, _ = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
            0,
            winreg.KEY_SET_VALUE,
        )
        winreg.SetValueEx(ser_key, "StartupDelayInMSec", 0, winreg.REG_DWORD, 0)
        winreg.CloseKey(ser_key)
        applied.append("Retardo artificial de arranque en Explorer eliminado (0 ms)")
    except Exception:
        pass

    # 3. GameDVR background capture disabled (liberates GPU & background hooks)
    try:
        gdvr, _ = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
            0,
            winreg.KEY_SET_VALUE,
        )
        winreg.SetValueEx(gdvr, "AppCaptureEnabled", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(gdvr, "HistoricalCaptureEnabled", 0, winreg.REG_DWORD, 0)
        winreg.CloseKey(gdvr)
        applied.append("Captura en 2º plano de GameDVR desactivada")
    except Exception:
        pass

    if applied:
        return True, "✓ " + " • ".join(applied) + "."
    return False, "No se pudieron aplicar los ajustes de latencia de UI."


def apply_browser_background_policies() -> tuple[bool, str]:
    """Permanently disables background running mode and Startup Boost for Edge and Chrome
    via Current User Registry Policies, preventing zombie browser processes after closing.
    """
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    import winreg
    applied = []

    # Edge policies
    try:
        edge_key, _ = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            r"Software\Policies\Microsoft\Edge",
            0,
            winreg.KEY_SET_VALUE,
        )
        winreg.SetValueEx(edge_key, "StartupBoostEnabled", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(edge_key, "BackgroundModeEnabled", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(edge_key, "SleepingTabsEnabled", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(edge_key, "SleepingTabsTimeout", 0, winreg.REG_DWORD, 300)
        winreg.SetValueEx(edge_key, "NetworkPredictionOptions", 0, winreg.REG_DWORD, 2)
        winreg.CloseKey(edge_key)

        edge_main, _ = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Edge\Main",
            0,
            winreg.KEY_SET_VALUE,
        )
        winreg.SetValueEx(edge_main, "AllowPreload", 0, winreg.REG_DWORD, 0)
        winreg.CloseKey(edge_main)
        applied.append("Edge (Sleeping Tabs y sin modo 2º plano)")
    except Exception:
        pass

    # Chrome policies
    try:
        chrome_key, _ = winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            r"Software\Policies\Google\Chrome",
            0,
            winreg.KEY_SET_VALUE,
        )
        winreg.SetValueEx(chrome_key, "BackgroundModeEnabled", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(chrome_key, "HighEfficiencyModeEnabled", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(chrome_key, "NetworkPredictionOptions", 0, winreg.REG_DWORD, 2)
        winreg.CloseKey(chrome_key)
        applied.append("Chrome (Ahorro de RAM y sin modo 2º plano)")
    except Exception:
        pass

    # Clean pre-launch hooks from Run
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_ALL_ACCESS,
        ) as k:
            to_del = []
            for i in range(winreg.QueryInfoKey(k)[1]):
                name, _, _ = winreg.EnumValue(k, i)
                if "MicrosoftEdgeAutoLaunch" in name or "GoogleChromeAutoLaunch" in name:
                    to_del.append(name)
            for n in to_del:
                winreg.DeleteValue(k, n)
            if to_del:
                applied.append(f"{len(to_del)} enlaces de pre-arranque eliminados de Run")
    except Exception:
        pass

    if applied:
        return True, "✓ " + " • ".join(applied) + "."
    return False, "No se pudieron aplicar las directivas de navegadores."


def get_power_plan_status() -> tuple[str, bool]:
    """Returns (active_plan_name, is_high_performance_boolean)."""
    if os.name != "nt":
        return "No Windows", False
    try:
        out = subprocess.check_output(
            ["powercfg", "/getactivescheme"],
            text=True,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        m = re.search(r"\((.*?)\)", out)
        name = m.group(1).strip() if m else "Personalizado"
        lower = name.lower()
        is_perf = any(
            k in lower
            for k in [
                "alto rendimiento",
                "máximo rendimiento",
                "maximo rendimiento",
                "high performance",
                "ultimate performance",
            ]
        )
        return name, is_perf
    except Exception:
        return "Desconocido", False


def toggle_high_performance_power_plan() -> tuple[bool, str]:
    """Toggles or sets Windows Ultimate / High Performance power scheme for max CPU responsiveness."""
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    try:
        current_name, is_perf = get_power_plan_status()
        out = subprocess.check_output(
            ["powercfg", "/list"],
            text=True,
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )

        if is_perf:
            # Revert to Balanced
            balanced_guid = "381b4222-f694-41f0-9685-ff5bb260df2e"
            subprocess.run(
                ["powercfg", "/setactive", balanced_guid],
                check=False,
                creationflags=CREATE_NO_WINDOW,
            )
            return True, "✓ Plan de energía restaurado a «Equilibrado» (Ahorro / Estándar)."

        # Look for existing Ultimate or High Performance GUID
        perf_guid = None
        for line in out.splitlines():
            lower = line.lower()
            if any(
                k in lower
                for k in [
                    "máximo rendimiento",
                    "maximo rendimiento",
                    "ultimate performance",
                    "alto rendimiento",
                    "high performance",
                ]
            ):
                m = re.search(
                    r"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})",
                    line,
                    re.I,
                )
                if m:
                    perf_guid = m.group(1)
                    break

        if not perf_guid:
            for base_guid in [
                "e9a42b02-d5df-448d-aa00-03f14749eb61",
                "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
            ]:
                proc = subprocess.run(
                    ["powercfg", "/duplicatescheme", base_guid],
                    capture_output=True,
                    text=True,
                    creationflags=CREATE_NO_WINDOW,
                )
                if proc.returncode == 0:
                    m = re.search(
                        r"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})",
                        proc.stdout,
                        re.I,
                    )
                    if m:
                        perf_guid = m.group(1)
                        break

        if perf_guid:
            subprocess.run(
                ["powercfg", "/setactive", perf_guid],
                check=False,
                creationflags=CREATE_NO_WINDOW,
            )
            # Keep min CPU at 5% to avoid unnecessary heat/thermal throttling on laptops while allowing 100% boost
            for sub_cmd in [
                ["powercfg", "/setacvalueindex", perf_guid, "SUB_PROCESSOR", "PROCTHROTTLEMIN", "5"],
                ["powercfg", "/setdcvalueindex", perf_guid, "SUB_PROCESSOR", "PROCTHROTTLEMIN", "5"],
                ["powercfg", "/setacvalueindex", perf_guid, "SUB_PROCESSOR", "PROCTHROTTLEMAX", "100"],
                ["powercfg", "/setactive", perf_guid],
            ]:
                subprocess.run(sub_cmd, check=False, creationflags=CREATE_NO_WINDOW)
            new_name, _ = get_power_plan_status()
            return True, f"✓ Plan de energía activado: «{new_name}» (5%–100% dinámico sin estrangulamiento)."

        return False, "No se pudo cambiar el plan de energía."
    except Exception as e:
        return False, f"Error al cambiar plan de energía: {e}"


def run_ssd_trim(drive_letter: str = "C:") -> tuple[bool, str]:
    """Runs native NTFS TRIM / Retrim on SSD volume (`defrag /L /U`) to inform the SSD controller
    of unallocated blocks, restoring write throughput and minimizing flash wear.
    """
    if os.name != "nt":
        return False, "Solo disponible en Windows."

    clean_drive = drive_letter.rstrip("\\")
    if not clean_drive.endswith(":"):
        clean_drive += ":"

    if not is_user_admin():
        return (
            False,
            "Para ejecutar TRIM de hardware en el SSD se requieren privilegios de Administrador. "
            "Pulsa «Reiniciar como Administrador» en la barra lateral para habilitarlo.",
        )

    try:
        proc = subprocess.run(
            ["defrag.exe", clean_drive, "/L", "/U"],
            capture_output=True,
            text=True,
            timeout=35,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if proc.returncode == 0:
            return True, f"✓ TRIM ejecutado con éxito en {clean_drive}. La controladora SSD ha optimizado los bloques libres."
        # If defrag returned an issue, try PowerShell Optimize-Volume
        ps_cmd = f"Optimize-Volume -DriveLetter {clean_drive[0]} -ReTrim -Verbose"
        proc2 = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=35,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if proc2.returncode == 0:
            return True, f"✓ TRIM ejecutado con éxito en {clean_drive} (Optimize-Volume)."
        return False, f"Aviso al optimizar SSD: {proc.stdout.strip() or proc2.stdout.strip()}"
    except Exception as e:
        return False, f"Error al ejecutar TRIM en SSD: {e}"


def run_quick_windows_optimizations() -> str:
    """Runs safe user-level Windows optimizations:
    1. Flushes local Windows DNS cache (`ipconfig /flushdns`)
    2. Purges unlocked Explorer thumbnail cache files (`thumbcache_*.db`)
    3. Trims idle working set pages in RAM with EcoQoS / Below Normal priority
    4. Applies instant UI latency tweaks (MenuShowDelay to 10ms, StartupDelay to 0ms)
    """
    messages: list[str] = []

    # 1. Flush Windows DNS Cache
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        messages.append("Caché DNS limpiada")
    except Exception:
        pass

    # 2. Clean unlocked Explorer thumbcache_*.db files
    explorer_cache_dir = expand_home(r"%LOCALAPPDATA%\Microsoft\Windows\Explorer")
    cleaned_thumbs = 0
    if os.path.isdir(explorer_cache_dir):
        try:
            with os.scandir(explorer_cache_dir) as it:
                for entry in it:
                    if entry.name.lower().startswith("thumbcache_") and entry.name.lower().endswith(".db"):
                        try:
                            os.unlink(entry.path)
                            cleaned_thumbs += 1
                        except OSError:
                            continue
        except Exception:
            pass
    if cleaned_thumbs > 0:
        messages.append(f"Miniaturas Explorer ({cleaned_thumbs})")

    # 3. Smart Trim Working Sets & EcoQoS across idle background processes
    trimmed = trim_background_working_sets(only_idle=True)
    if trimmed > 0:
        messages.append(f"Working Sets RAM ({trimmed} proc. en 2º plano)")

    # 4. Instant UI Latency Tweaks
    ok_ui, ui_msg = apply_ui_latency_tweaks()
    if ok_ui:
        messages.append("Latencia de menús a 10 ms")

    if not messages:
        return "✓ Optimizaciones de Windows ejecutadas."
    return "✓ " + " • ".join(messages) + "."


def reveal_in_explorer(path: str) -> None:
    """Opens Windows File Explorer and highlights the target file or folder using `explorer /select,`."""
    try:
        norm = os.path.normpath(path)
        if os.path.exists(norm):
            subprocess.Popen(
                ["explorer.exe", f"/select,{norm}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except Exception:
        pass


def is_user_admin() -> bool:
    """Returns True if the current process is running with elevated Administrator privileges on Windows."""
    if os.name != "nt":
        return False
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def restart_as_admin() -> bool:
    """Relaunches the current application elevated (triggering the Windows UAC prompt) and terminates the current instance."""
    if os.name != "nt":
        return False
    try:
        import sys
        if getattr(sys, "frozen", False):
            exe = sys.executable
            params = ""
        else:
            exe = sys.executable
            params = f'"{os.path.abspath(sys.argv[0])}"'
            if len(sys.argv) > 1:
                params += " " + " ".join(f'"{arg}"' for arg in sys.argv[1:])

        res = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            exe,
            params,
            None,
            1,  # SW_SHOWNORMAL
        )
        if int(res) > 32:
            sys.exit(0)
            return True
    except Exception:
        pass
    return False


def is_windows_update_path(path: str) -> bool:
    """Returns True if the path points to Windows Update SoftwareDistribution Download directory."""
    try:
        norm = os.path.normcase(os.path.realpath(os.path.normpath(path)))
        wu_path = os.path.normcase(os.path.realpath(expand_home(r"%WINDIR%\SoftwareDistribution\Download")))
        return norm == wu_path or norm.endswith(r"\softwaredistribution\download")
    except Exception:
        return False


def is_system_directory_path(path: str) -> bool:
    r"""Returns True if the path is located inside C:\Windows or is a protected system directory."""
    try:
        norm = os.path.normcase(os.path.realpath(os.path.normpath(path)))
        windir = os.path.normcase(os.path.realpath(expand_home(r"%WINDIR%")))
        return norm.startswith(windir + os.sep) or norm == windir
    except Exception:
        return False


_gpu_cache: tuple[float, int] = (0.0, 0)


def get_gpu_utilization_pct(fallback_cpu_pct: int = 0) -> int:
    """Queries real Windows GPU Engine utilization via typeperf PDH counters (cached 2.5s),
    falling back safely if counters are unavailable on the current hardware.
    """
    global _gpu_cache
    if os.name != "nt":
        return min(100, max(1, int(round(fallback_cpu_pct * 0.45))))

    import time
    now = time.monotonic()
    if now - _gpu_cache[0] < 2.5:
        return _gpu_cache[1]

    try:
        proc = subprocess.run(
            ["typeperf", r"\GPU Engine(*engtype_3D)\Utilization Percentage", "-sc", "1"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2.5,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith('"') and "," in ln]
            if len(lines) >= 2:
                vals = lines[-1].split(",")[1:]
                total = 0.0
                for v in vals:
                    v_clean = v.strip().strip('"')
                    try:
                        val = float(v_clean)
                        if val > 0:
                            total += val
                    except ValueError:
                        continue
                pct = max(0, min(100, int(round(total))))
                _gpu_cache = (now, pct)
                return pct
    except Exception:
        pass

    fallback = min(100, max(2, int(round(fallback_cpu_pct * 0.45))))
    _gpu_cache = (now, fallback)
    return fallback


def get_disk_free_health(drive: str = "C:\\") -> tuple[int, int, int]:
    """Returns (free_bytes, total_bytes, free_percentage) for a Windows drive."""
    try:
        import shutil
        usage = shutil.disk_usage(drive)
        pct = int(round((usage.free / usage.total) * 100)) if usage.total > 0 else 0
        return int(usage.free), int(usage.total), max(0, min(100, pct))
    except Exception:
        return 0, 0, 100


def apply_windows_bloat_policies() -> tuple[bool, str]:
    """Applies reversible Windows performance policies:
    - HKCU: Disable Bing in Start Menu, disable UWP background apps, disable transparency & window animations,
      silence ContentDeliveryManager promotions.
    - HKLM (if Admin): Disable Widgets/News & Interests policy, disable Delivery Optimization P2P upload.
    """
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    import winreg
    applied: list[str] = []

    try:
        k, _ = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Windows\Explorer", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "DisableSearchBoxSuggestions", 0, winreg.REG_DWORD, 1)
        winreg.CloseKey(k)
        applied.append("Bing en Menú Inicio desactivado")
    except Exception:
        pass

    try:
        k, _ = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "GlobalUserDisabled", 0, winreg.REG_DWORD, 1)
        winreg.CloseKey(k)
        k2, _ = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Search", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k2, "BackgroundAppGlobalToggle", 0, winreg.REG_DWORD, 0)
        winreg.CloseKey(k2)
        applied.append("Apps UWP en 2º plano desactivadas")
    except Exception:
        pass

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Desktop\WindowMetrics", 0, winreg.KEY_SET_VALUE) as kw:
            winreg.SetValueEx(kw, "MinAnimate", 0, winreg.REG_SZ, "0")
        applied.append("Animaciones de ventanas reducidas")
    except Exception:
        pass

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", 0, winreg.KEY_SET_VALUE) as kc:
            for name in (
                "SilentInstalledAppsEnabled",
                "SystemPaneSuggestionsEnabled",
                "SubscribedContent-338388Enabled",
                "SubscribedContent-338389Enabled",
                "SubscribedContent-353698Enabled",
                "SoftLandingEnabled",
            ):
                winreg.SetValueEx(kc, name, 0, winreg.REG_DWORD, 0)
        applied.append("Sugerencias silenciosas desactivadas")
    except Exception:
        pass

    if is_user_admin():
        try:
            k, _ = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Dsh", 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(k, "AllowNewsAndInterests", 0, winreg.REG_DWORD, 0)
            winreg.CloseKey(k)
            applied.append("Widgets bloqueados de raíz (HKLM)")
        except Exception:
            pass
        try:
            k, _ = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(k, "DODownloadMode", 0, winreg.REG_DWORD, 0)
            winreg.CloseKey(k)
            applied.append("Subida P2P de Windows Update desactivada")
        except Exception:
            pass

    if applied:
        return True, "✓ " + " • ".join(applied) + "."
    return False, "No se pudieron aplicar las políticas de optimización."


def revert_windows_bloat_policies() -> tuple[bool, str]:
    """Restores default Windows UI/Bing/UWP background settings."""
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    import winreg
    reverted: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Windows\Explorer", 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, "DisableSearchBoxSuggestions")
        reverted.append("Búsqueda web en Inicio restaurada")
    except Exception:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "GlobalUserDisabled", 0, winreg.REG_DWORD, 0)
        reverted.append("Apps UWP en 2º plano restauradas")
    except Exception:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Desktop\WindowMetrics", 0, winreg.KEY_SET_VALUE) as kw:
            winreg.SetValueEx(kw, "MinAnimate", 0, winreg.REG_SZ, "1")
        reverted.append("Animaciones de ventanas restauradas")
    except Exception:
        pass
    if is_user_admin():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Dsh", 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, "AllowNewsAndInterests")
            reverted.append("Widgets restaurados")
        except Exception:
            pass
    if reverted:
        return True, "✓ " + " • ".join(reverted) + "."
    return True, "✓ Valores de Windows ya estaban en estado estándar."


def set_hibernation_reduced() -> tuple[bool, str]:
    """Sets hiberfil.sys to reduced mode (keeps Fast Startup while cutting hiberfil size by ~50%)."""
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    if not is_user_admin():
        return False, "Requiere privilegios de Administrador (usa «Reiniciar como Administrador»)."
    try:
        proc = subprocess.run(
            ["powercfg", "/h", "/type", "reduced"],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if proc.returncode == 0:
            return True, "✓ Hibernación en modo reducido activada (hiberfil.sys al 50% manteniendo Inicio Rápido)."
        return False, f"Aviso powercfg: {proc.stderr.strip() or proc.stdout.strip()}"
    except Exception as e:
        return False, f"Error al ajustar hibernación: {e}"


def run_dism_component_cleanup() -> tuple[bool, str]:
    """Runs DISM /StartComponentCleanup to reclaim gigabytes from WinSxS component store."""
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    if not is_user_admin():
        return False, "Requiere privilegios de Administrador para limpiar WinSxS."
    try:
        proc = subprocess.run(
            ["dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
            capture_output=True,
            text=True,
            timeout=180,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if proc.returncode == 0:
            return True, "✓ Limpieza de almacén de componentes Windows (WinSxS) completada."
        return False, f"DISM finalizó con código {proc.returncode}."
    except Exception as e:
        return False, f"Error ejecutando DISM: {e}"


def disable_heavy_scheduled_tasks_and_tune_defender() -> tuple[bool, str]:
    """Disables known heavy telemetry scheduled tasks (CompatTelRunner) and caps Defender CPU scan load to 20%."""
    if os.name != "nt":
        return False, "Solo disponible en Windows."
    if not is_user_admin():
        return False, "Requiere privilegios de Administrador para ajustar tareas programadas y Defender."
    done: list[str] = []
    tasks = [
        r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
    ]
    for t in tasks:
        try:
            p = subprocess.run(
                ["schtasks", "/Change", "/TN", t, "/Disable"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=CREATE_NO_WINDOW,
                check=False,
            )
            if p.returncode == 0:
                done.append(t.split("\\")[-1])
        except Exception:
            pass
    try:
        p_def = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Set-MpPreference -ScanAvgCPULoadFactor 20"],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        if p_def.returncode == 0:
            done.append("Defender CPU máx. 20%")
    except Exception:
        pass
    if done:
        return True, "✓ Optimizado: " + " • ".join(done) + "."
    return False, "No se pudieron modificar las tareas programadas ni Defender."


class ProBalanceEngine:
    """Lightweight Windows foreground-priority & EcoQoS balancer.
    Lowers CPU priority and applies EcoQoS to background processes consuming >= 12% CPU
    while never throttling the active foreground window or protected OS processes.
    """

    def __init__(self) -> None:
        self._throttled_pids: set[int] = set()
        self.enabled: bool = False

    def step(self) -> int:
        if not self.enabled or os.name != "nt":
            return 0
        import psutil
        fg_pid = get_foreground_process_id()
        my_pid = os.getpid()
        kernel32 = ctypes.windll.kernel32
        adjusted = 0

        # Restore foreground process if previously throttled
        if fg_pid and fg_pid in self._throttled_pids:
            h_fg = kernel32.OpenProcess(0x0200, False, fg_pid)
            if h_fg:
                try:
                    if _SetPriorityClass:
                        _SetPriorityClass(h_fg, 0x00000020)  # NORMAL_PRIORITY_CLASS
                finally:
                    kernel32.CloseHandle(h_fg)
            self._throttled_pids.discard(fg_pid)

        for proc in psutil.process_iter(["pid", "name", "cpu_percent"]):
            try:
                pid = proc.info.get("pid")
                if not pid or pid <= 4 or pid == my_pid or pid == fg_pid:
                    continue
                name = (proc.info.get("name") or "").lower()
                if name in PROTECTED_SYSTEM_PROCESSES:
                    continue
                cpu = float(proc.info.get("cpu_percent") or 0.0)
                if cpu >= 12.0 and pid not in self._throttled_pids:
                    h = kernel32.OpenProcess(0x0200 | 0x0400, False, pid)
                    if h:
                        try:
                            enable_process_eco_mode(h)
                            if set_process_idle_priority(h):
                                self._throttled_pids.add(pid)
                                adjusted += 1
                        finally:
                            kernel32.CloseHandle(h)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return adjusted


