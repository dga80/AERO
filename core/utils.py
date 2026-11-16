import ctypes
from ctypes import wintypes
import functools
import os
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
else:
    _GetCompressedFileSizeW = None
    _GetLastError = None
    _SHQueryRecycleBinW = None
    _SHEmptyRecycleBinW = None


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


def trim_background_working_sets() -> int:
    """Uses Windows API EmptyWorkingSet (K32EmptyWorkingSet) on accessible user processes
    to return unused/idle RAM pages back to the system immediately without closing any app.
    Returns the number of processes trimmed.
    """
    if os.name != "nt":
        return 0

    trimmed_count = 0
    my_pid = os.getpid()
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_SET_QUOTA = 0x0100

    try:
        import psutil
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi

        for proc in psutil.process_iter(["pid", "name"]):
            pid = proc.info.get("pid")
            if not pid or pid == my_pid or pid <= 4:
                continue
            handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA, False, pid)
            if handle:
                try:
                    if psapi.EmptyWorkingSet(handle):
                        trimmed_count += 1
                except Exception:
                    pass
                finally:
                    kernel32.CloseHandle(handle)
    except Exception:
        pass

    return trimmed_count


def run_quick_windows_optimizations() -> str:
    """Runs safe user-level Windows optimizations:
    1. Flushes local Windows DNS cache (`ipconfig /flushdns`)
    2. Purges unlocked Explorer thumbnail cache files (`thumbcache_*.db`)
    3. Trims idle working set pages in RAM (`EmptyWorkingSet`)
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
                            # Active thumbcache files locked by explorer.exe are safely skipped
                            continue
        except Exception:
            pass
    if cleaned_thumbs > 0:
        messages.append(f"Miniaturas de Explorer regeneradas ({cleaned_thumbs})")

    # 3. Trim RAM Working Sets across idle processes
    trimmed = trim_background_working_sets()
    if trimmed > 0:
        messages.append(f"Working Sets de RAM compactados ({trimmed} proc.)")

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


