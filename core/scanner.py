from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import subprocess
import tempfile
from typing import Callable, Optional
import uuid

from core.app_detector import AppDetector
from core.models import CleanStrategy, ModuleType, SafetyLevel, ScanItem, ScanSummary
from core.utils import (
    abbreviate_path,
    check_full_disk_access,
    expand_home,
    fast_dir_size,
    format_age,
    format_size,
    get_entry_mtime,
    get_entry_size,
    get_macos_trash_size,
    get_project_roots,
    is_path_excluded,
    load_excluded_paths,
)


class SystemDataScanner:
    """Multithreaded macOS System Data scanner covering 5 specialized storage & startup modules."""

    MAX_WORKERS = 6

    MIN_CACHE_LOG_BYTES = 1 * 1024 * 1024          # 1 MB minimum for Caches/Logs
    ORPHAN_REMNANTS_THRESHOLD = 10 * 1024 * 1024   # 10 MB requirement for confirmed uninstalled apps
    REVIEW_REMNANTS_THRESHOLD = 25 * 1024 * 1024   # 25 MB requirement for unconfirmed review folders
    PROJECT_ENV_THRESHOLD = 40 * 1024 * 1024       # 40 MB requirement for project venv/node_modules
    DOWNLOADS_THRESHOLD = 500 * 1024 * 1024        # 500 MB requirement for heavy Downloads

    PRIORITY_EXTENSIONS = {".dmg", ".pkg", ".zip", ".iso"}

    ELECTRON_CACHE_SUBDIRS: tuple[tuple[str, str, str], ...] = (
        ("Cache", "Caché HTTP (Electron/Chromium)", "Caché temporal de red de la aplicación. 100% seguro limpiar."),
        ("Code Cache", "Caché Bytecode JS/WASM", "Caché de código compilado V8/WASM. Se regenera sola sin cerrar tus sesiones."),
        ("CachedData", "Caché V8 (CachedData)", "Bundles compilados de versiones de la aplicación. 100% seguro limpiar."),
        ("GPUCache", "Caché GPU Shaders", "Caché temporal de shaders gráficos. 100% seguro limpiar."),
        ("GraphiteDawnCache", "Caché GPU Metal (Dawn)", "Caché de pipelines gráficos Dawn/Metal. 100% seguro limpiar."),
        ("DawnCache", "Caché GPU Dawn", "Caché gráfica WebGPU/Dawn. 100% seguro limpiar."),
    )

    KNOWN_CACHE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
        "google": ("Caché Navegador (Chrome)", "Caché temporal de páginas e imágenes de Google Chrome. No borra contraseñas, historial ni pestañas."),
        "com.google.chrome": ("Caché Navegador (Chrome)", "Caché temporal de Google Chrome. 100% seguro limpiar."),
        "firefox": ("Caché Navegador (Firefox)", "Caché web temporal de Mozilla Firefox. No afecta marcadores ni sesiones."),
        "org.mozilla.firefox": ("Caché Navegador (Firefox)", "Caché temporal de Mozilla Firefox. 100% seguro limpiar."),
        "bravesoftware": ("Caché Navegador (Brave)", "Caché temporal de red de Brave Browser. No borra tus sesiones."),
        "microsoft edge": ("Caché Navegador (Edge)", "Caché temporal de Microsoft Edge. 100% seguro limpiar."),
        "com.microsoft.edgemac": ("Caché Navegador (Edge)", "Caché temporal de Microsoft Edge. 100% seguro limpiar."),
        "arc": ("Caché Navegador (Arc)", "Caché temporal de recursos web del navegador Arc. No afecta tus espacios ni pestañas."),
        "company.thebrowser.browser": ("Caché Navegador (Arc)", "Caché temporal del navegador Arc. 100% seguro limpiar."),
        "com.spotify.client": ("Caché Audio (Spotify)", "Caché temporal de streaming de canciones en Spotify. Se regenera automáticamente."),
    }

    SAFE_APPLE_USER_CACHES: dict[str, str] = {
        "GeoServices": "Caché local de mapas y geolocalización de macOS (GeoServices). Se regenera automáticamente.",
        "com.apple.helpd": "Caché temporal del visor de Ayuda de macOS (helpd). 100% seguro limpiar.",
        "com.apple.intelligenceflow.intelligenceflowd": "Caché temporal de flujos de IA del sistema (intelligenceflowd). 100% seguro limpiar.",
        "com.apple.VisualIntelligenceCore": "Caché temporal de análisis visual del sistema. 100% seguro limpiar.",
        "com.apple.e5rt.e5bundlecache": "Caché de modelos precompilados del Neural Engine (e5bundlecache). Se regenera sola bajo demanda.",
        "com.apple.parsecd": "Caché temporal de sugerencias de Spotlight y Siri (parsecd). 100% seguro limpiar.",
        "com.apple.AppleMediaServices": "Caché temporal de Apple Media Services. 100% seguro limpiar.",
        "com.apple.CloudTelemetry": "Caché local de telemetría en la nube de macOS. 100% seguro limpiar.",
        "com.apple.amsengagementd": "Caché de avisos y promociones de Apple Media Services. 100% seguro limpiar.",
        "com.apple.preferencepanes.usercache": "Caché de paneles de Ajustes del Sistema. Se regenera al abrir Ajustes.",
        "com.apple.tipsd": "Caché de vídeos y tarjetas de la app Consejos (Tips) de macOS. 100% seguro limpiar.",
        "com.apple.appstoreagent": "Caché temporal del agente de Mac App Store. 100% seguro limpiar.",
    }

    def __init__(self) -> None:
        self._cancel_requested = False
        self.app_detector = AppDetector()
        self._excluded_paths: set[str] = set()

    def cancel(self) -> None:
        self._cancel_requested = True

    def is_cancelled(self) -> bool:
        return self._cancel_requested

    def _is_excluded(self, path: str) -> bool:
        return is_path_excluded(path, self._excluded_paths)

    def run_full_scan(
        self,
        progress_callback: Optional[Callable[[str, float], None]] = None,
    ) -> ScanSummary:
        """Executes all 5 scan modules with parallel directory sizing and returns a sorted ScanSummary."""
        self._cancel_requested = False
        self._excluded_paths = load_excluded_paths()
        all_items: list[ScanItem] = []

        def report(msg: str, progress: float) -> None:
            if progress_callback:
                progress_callback(msg, progress)

        report("Indexando aplicaciones instaladas...", 0.05)
        self.app_detector.refresh_installed_apps()

        report("Escaneando Módulo 1: Cachés, navegadores y registros seguros...", 0.12)
        if not self._cancel_requested:
            all_items.extend(self._scan_module_1_caches_and_logs(report))

        report("Escaneando Módulo 2: Desarrollo, IA, Xcode y contenedores...", 0.34)
        if not self._cancel_requested:
            all_items.extend(self._scan_module_2_dev_junk(report))

        report("Escaneando Módulo 3: Restos de aplicaciones y carpetas ocultas...", 0.58)
        if not self._cancel_requested:
            all_items.extend(self._scan_module_3_app_remnants(report))

        report("Escaneando Módulo 4: Descargas (> 500 MB) y Time Machine...", 0.82)
        tm_snapshots: list[str] = []
        if not self._cancel_requested:
            dl_items, tm_snapshots = self._scan_module_4_downloads_and_tm(report)
            all_items.extend(dl_items)

        report("Escaneando Módulo 5: Agentes de Inicio (LaunchAgents) y Optimización...", 0.91)
        if not self._cancel_requested:
            all_items.extend(self._scan_module_5_optimization())

        report("Calculando tamaño físico de la Papelera de macOS (~/.Trash)...", 0.96)
        trash_bytes = get_macos_trash_size() if not self._cancel_requested else 0
        has_fda = check_full_disk_access()

        # Deduplicate by resolved path just in case two rules touch the same folder
        deduped: list[ScanItem] = []
        seen_real_paths: set[str] = set()
        for item in all_items:
            rp = os.path.realpath(item.path)
            if rp in seen_real_paths or self._is_excluded(rp):
                continue
            seen_real_paths.add(rp)
            if item.mtime <= 0:
                item.mtime = get_entry_mtime(item.path)
            deduped.append(item)

        deduped.sort(key=lambda x: x.size_bytes, reverse=True)

        module_bytes: dict[ModuleType, int] = {
            ModuleType.CACHES_LOGS: 0,
            ModuleType.DEV_JUNK: 0,
            ModuleType.APP_REMNANTS: 0,
            ModuleType.DOWNLOADS_TM: 0,
            ModuleType.OPTIMIZATION: 0,
        }
        total_bytes = 0
        for item in deduped:
            total_bytes += item.size_bytes
            module_bytes[item.module] = module_bytes.get(item.module, 0) + item.size_bytes

        module_bytes[ModuleType.ALL] = total_bytes

        report("Análisis cancelado." if self._cancel_requested else "Análisis completado.", 1.0)
        return ScanSummary(
            items=deduped,
            tm_snapshots=tm_snapshots,
            trash_bytes=trash_bytes,
            total_bytes=total_bytes,
            module_bytes=module_bytes,
            has_full_disk_access=has_fda,
        )

    def _parallel_measure(
        self,
        paths: list[str],
    ) -> dict[str, int]:
        """Measures physical sizes of multiple paths concurrently on worker threads."""
        results: dict[str, int] = {}
        if not paths or self._cancel_requested:
            return results
        with ThreadPoolExecutor(max_workers=self.MAX_WORKERS) as pool:
            future_map = {
                pool.submit(get_entry_size, p, self.is_cancelled): p
                for p in paths
            }
            for fut in as_completed(future_map):
                p = future_map[fut]
                if self._cancel_requested:
                    break
                try:
                    results[p] = fut.result()
                except Exception:
                    results[p] = 0
        return results

    def _scan_module_1_caches_and_logs(
        self, report: Callable[[str, float], None]
    ) -> list[ScanItem]:
        """Module 1: Scans subfolders inside ~/Library/Caches, ~/Library/Logs,
        generic Electron caches in ~/Library/Application Support/*, and /var/folders temp items.
        """
        items: list[ScanItem] = []
        targets = [
            (
                expand_home("~/Library/Caches"),
                "Caché Temporal",
                "Archivos temporales de carga rápida. Se regeneran solos si la app los necesita; no borran tus datos ni sesiones.",
            ),
            (
                expand_home("~/Library/Logs"),
                "Registro (Log)",
                "Historial de texto de diagnósticos y errores antiguos. 100% seguro de eliminar.",
            ),
        ]
        # Excluded here because Module 2 covers them under Developer & AI Junk or they are protected Apple services
        excluded_names = {
            "Homebrew",
            "pip",
            "CocoaPods",
            "Yarn",
            "com.apple.python",
            "go-build",
            "ms-playwright",
            "typescript",
            "CloudKit",
            "FamilyCircle",
            "PassKit",
            "audioCache.kcache",
        }

        for root_dir, tag, desc in targets:
            if self._cancel_requested or not os.path.isdir(root_dir):
                continue
            try:
                with os.scandir(root_dir) as entries:
                    candidates = []
                    for e in entries:
                        is_safe_apple = e.name in self.SAFE_APPLE_USER_CACHES
                        if (
                            e.name.startswith(".")
                            or e.name in excluded_names
                            or e.is_symlink()
                            or self._is_excluded(e.path)
                            or (not is_safe_apple and self.app_detector.is_apple_system_folder(e.name))
                        ):
                            continue
                        candidates.append(e)
            except (PermissionError, FileNotFoundError, OSError):
                continue

            report(f"Analizando {tag} ({len(candidates)} carpetas)...", 0.16)
            sizes = self._parallel_measure([e.path for e in candidates])

            for entry in candidates:
                if self._cancel_requested:
                    break
                size = sizes.get(entry.path, 0)
                if size < self.MIN_CACHE_LOG_BYTES:
                    continue
                is_safe_apple_cache = entry.name in self.SAFE_APPLE_USER_CACHES
                lower_n = entry.name.lower()
                if is_safe_apple_cache:
                    item_tag = "Caché Sistema macOS"
                    item_desc = self.SAFE_APPLE_USER_CACHES[entry.name]
                    item_strategy = CleanStrategy.DELETE_CONTENTS
                elif lower_n in self.KNOWN_CACHE_DESCRIPTIONS:
                    item_tag, item_desc = self.KNOWN_CACHE_DESCRIPTIONS[lower_n]
                    item_strategy = CleanStrategy.DELETE_CONTENTS
                else:
                    item_tag = tag
                    item_desc = desc
                    item_strategy = CleanStrategy.DELETE_ITEM

                items.append(
                    ScanItem(
                        id=str(uuid.uuid4()),
                        name=entry.name,
                        path=entry.path,
                        abbreviated_path=abbreviate_path(entry.path),
                        size_bytes=size,
                        module=ModuleType.CACHES_LOGS,
                        clean_strategy=item_strategy,
                        safety_level=SafetyLevel.SAFE,
                        safety_badge="🟢 100% Seguro borrar",
                        description=item_desc,
                        category_tag=item_tag,
                        selected=False,
                        mtime=get_entry_mtime(entry.path),
                    )
                )

        # Special standalone system/telemetry caches in ~/Library/Application Support
        special_app_support_caches = [
            (
                "Fondos de Pantalla en Vídeo 4K (Aerials .mov)",
                "~/Library/Application Support/com.apple.wallpaper/aerials/videos",
                "Fondos 4K (Disco + GPU)",
                (
                    "Vídeos 4K (.mov) descargados para salvapantallas/fondos dinámicos de macOS. "
                    "Limpiarlos libera espacio y evita que WallpaperAerialsExtension decodifique vídeo 4K al iniciar sesión."
                ),
            ),
            (
                "Adobe Dunamis Telemetry Cache (com.adobe.dunamis)",
                "~/Library/Application Support/com.adobe.dunamis",
                "Telemetría Adobe",
                "Registros analíticos y telemetría acumulada en segundo plano por Adobe (Dunamis). 100% seguro limpiar.",
            ),
            (
                "CoreML Compiled Model Cache (coreMLCache)",
                "~/Library/Application Support/coreMLCache",
                "Caché CoreML",
                "Caché temporal de modelos CoreML compilados en Application Support. Se regenera bajo demanda.",
            ),
        ]
        for label, raw_p, c_tag, c_desc in special_app_support_caches:
            if self._cancel_requested:
                break
            fp = expand_home(raw_p)
            if os.path.isdir(fp) and not os.path.islink(fp) and not self._is_excluded(fp):
                sz = fast_dir_size(fp, self.is_cancelled)
                if sz >= self.MIN_CACHE_LOG_BYTES:
                    items.append(
                        ScanItem(
                            id=str(uuid.uuid4()),
                            name=label,
                            path=fp,
                            abbreviated_path=abbreviate_path(fp),
                            size_bytes=sz,
                            module=ModuleType.CACHES_LOGS,
                            clean_strategy=CleanStrategy.DELETE_CONTENTS,
                            safety_level=SafetyLevel.SAFE,
                            safety_badge="🟢 100% Seguro borrar",
                            description=c_desc,
                            category_tag=c_tag,
                            selected=False,
                            mtime=get_entry_mtime(fp),
                        )
                    )

        # Generic Electron / Chromium internal caches across all installed apps in ~/Library/Application Support
        if not self._cancel_requested:
            items.extend(self._scan_generic_electron_caches(report))

        # Scan macOS per-user temporary folders (/private/var/folders/.../<user_id>)
        if not self._cancel_requested:
            items.extend(self._scan_macos_user_temp_folders(report))

        return items

    def _scan_generic_electron_caches(
        self, report: Callable[[str, float], None]
    ) -> list[ScanItem]:
        """Scans safe internal Electron/Chromium cache folders inside active apps in ~/Library/Application Support.

        Only scans apps that ARE currently installed (uninstalled app folders are handled as whole items in Module 3).
        Uses DELETE_CONTENTS so user settings, workspaces, and login sessions are never touched.
        """
        items: list[ScanItem] = []
        app_support = expand_home("~/Library/Application Support")
        if not os.path.isdir(app_support):
            return items

        report("Analizando cachés internas de apps Electron/Chromium...", 0.24)
        candidate_tuples: list[tuple[str, str, str, str]] = []
        try:
            with os.scandir(app_support) as entries:
                for app_entry in entries:
                    if (
                        app_entry.name.startswith(".")
                        or app_entry.is_symlink()
                        or not app_entry.is_dir(follow_symlinks=False)
                        or self.app_detector.is_apple_system_folder(app_entry.name)
                    ):
                        continue
                    # Only inspect internal caches for installed apps (orphans are handled whole in Module 3)
                    safety_lvl, _, _, _ = self.app_detector.classify_app_remnant(
                        app_entry.name, "Application Support"
                    )
                    if safety_lvl != SafetyLevel.INSTALLED_APP:
                        continue

                    for sub_rel, c_tag, c_desc in self.ELECTRON_CACHE_SUBDIRS:
                        sub_path = os.path.join(app_entry.path, sub_rel)
                        if (
                            os.path.isdir(sub_path)
                            and not os.path.islink(sub_path)
                            and not self._is_excluded(sub_path)
                        ):
                            candidate_tuples.append(
                                (f"{app_entry.name} — {sub_rel}", sub_path, c_tag, c_desc)
                            )
        except (PermissionError, FileNotFoundError, OSError):
            return items

        sizes = self._parallel_measure([t[1] for t in candidate_tuples])
        for label, sub_path, c_tag, c_desc in candidate_tuples:
            sz = sizes.get(sub_path, 0)
            if sz >= 5 * 1024 * 1024:  # >= 5 MB threshold to keep list focused
                items.append(
                    ScanItem(
                        id=str(uuid.uuid4()),
                        name=label,
                        path=sub_path,
                        abbreviated_path=abbreviate_path(sub_path),
                        size_bytes=sz,
                        module=ModuleType.CACHES_LOGS,
                        clean_strategy=CleanStrategy.DELETE_CONTENTS,
                        safety_level=SafetyLevel.SAFE,
                        safety_badge="🟢 100% Seguro borrar",
                        description=c_desc,
                        category_tag=c_tag,
                        selected=False,
                        mtime=get_entry_mtime(sub_path),
                    )
                )
        return items

    def _scan_macos_user_temp_folders(
        self, report: Callable[[str, float], None]
    ) -> list[ScanItem]:
        """Scans the active user's Darwin temporary directories (/var/folders/.../<user_hash>)."""
        items: list[ScanItem] = []
        try:
            raw_tmp = os.environ.get("TMPDIR") or tempfile.gettempdir()
            user_temp_T = os.path.realpath(raw_tmp)
            if not user_temp_T or "/var/folders/" not in user_temp_T:
                return items
            user_var_root = os.path.dirname(user_temp_T)
        except Exception:
            return items

        if not os.path.isdir(user_var_root):
            return items

        report("Analizando archivos temporales de macOS (/var/folders)...", 0.29)

        standard_subfolders = {"0", "C", "T", "X"}
        try:
            with os.scandir(user_var_root) as entries:
                orphan_entries = [
                    e for e in entries
                    if not e.name.startswith(".")
                    and e.name not in standard_subfolders
                    and not e.is_symlink()
                    and not self._is_excluded(e.path)
                ]
            sizes = self._parallel_measure([e.path for e in orphan_entries])
            for entry in orphan_entries:
                size = sizes.get(entry.path, 0)
                if size >= self.MIN_CACHE_LOG_BYTES:
                    items.append(
                        ScanItem(
                            id=str(uuid.uuid4()),
                            name=f"Temporal huérfano: {entry.name}",
                            path=entry.path,
                            abbreviated_path=entry.path,
                            size_bytes=size,
                            module=ModuleType.CACHES_LOGS,
                            clean_strategy=CleanStrategy.DELETE_ITEM,
                            safety_level=SafetyLevel.SAFE,
                            safety_badge="🟢 100% Seguro borrar",
                            description="Archivo temporal huérfano en /private/var/folders que nunca fue limpiado tras cerrarse la aplicación.",
                            category_tag="Temporal macOS (/var/folders)",
                            selected=False,
                            mtime=get_entry_mtime(entry.path),
                        )
                    )
        except (PermissionError, FileNotFoundError, OSError):
            pass

        protected_t_names = {
            "TemporaryItems",
            "Diagnostics",
            "AudioComponentRegistrar",
            "AudioConverterService",
            "CrashHandlerService",
            "ReportCrashService",
            "SandboxHelper",
            "StatusKitAgent",
            "assessmentagent",
        }
        if os.path.isdir(user_temp_T) and not self._cancel_requested:
            try:
                with os.scandir(user_temp_T) as entries:
                    t_entries = [
                        e for e in entries
                        if not e.name.startswith(".")
                        and e.name not in protected_t_names
                        and not e.is_symlink()
                        and not self._is_excluded(e.path)
                        and not self.app_detector.is_apple_system_folder(e.name)
                    ]
                sizes = self._parallel_measure([e.path for e in t_entries])
                for entry in t_entries:
                    size = sizes.get(entry.path, 0)
                    if size >= self.MIN_CACHE_LOG_BYTES:
                        is_msau = entry.name.startswith("MSau_")
                        desc = (
                            "Carpeta temporal antigua del actualizador de Microsoft (AutoUpdate) en $TMPDIR. 100% seguro borrar."
                            if is_msau
                            else "Carpeta o archivo temporal de aplicación en $TMPDIR (/var/folders/.../T). 100% seguro borrar."
                        )
                        items.append(
                            ScanItem(
                                id=str(uuid.uuid4()),
                                name=f"{entry.name} (Temp T)" if not is_msau else f"Microsoft AutoUpdate Temp ({entry.name})",
                                path=entry.path,
                                abbreviated_path=entry.path,
                                size_bytes=size,
                                module=ModuleType.CACHES_LOGS,
                                clean_strategy=CleanStrategy.DELETE_ITEM,
                                safety_level=SafetyLevel.SAFE,
                                safety_badge="🟢 100% Seguro borrar",
                                description=desc,
                                category_tag="Carpeta Temporal ($TMPDIR)",
                                selected=False,
                                mtime=get_entry_mtime(entry.path),
                            )
                        )
            except (PermissionError, FileNotFoundError, OSError):
                pass

        user_temp_C = os.path.join(user_var_root, "C")
        if os.path.isdir(user_temp_C) and not self._cancel_requested:
            try:
                with os.scandir(user_temp_C) as entries:
                    c_entries = [
                        e for e in entries
                        if not e.name.startswith(".")
                        and not e.is_symlink()
                        and not self._is_excluded(e.path)
                        and not self.app_detector.is_apple_system_folder(e.name)
                    ]
                sizes = self._parallel_measure([e.path for e in c_entries])
                for entry in c_entries:
                    size = sizes.get(entry.path, 0)
                    if size >= self.MIN_CACHE_LOG_BYTES:
                        items.append(
                            ScanItem(
                                id=str(uuid.uuid4()),
                                name=f"{entry.name} (Caché Darwin)",
                                path=entry.path,
                                abbreviated_path=entry.path,
                                size_bytes=size,
                                module=ModuleType.CACHES_LOGS,
                                clean_strategy=CleanStrategy.DELETE_ITEM,
                                safety_level=SafetyLevel.SAFE,
                                safety_badge="🟢 100% Seguro borrar",
                                description="Caché temporal de aplicación en /private/var/folders/.../C. Se regenera sola si la aplicación la necesita.",
                                category_tag="Caché Darwin (/var/folders)",
                                selected=False,
                                mtime=get_entry_mtime(entry.path),
                            )
                        )
            except (PermissionError, FileNotFoundError, OSError):
                pass

        return items

    def _scan_module_2_dev_junk(
        self, report: Callable[[str, float], None]
    ) -> list[ScanItem]:
        """Module 2: Verifies existence and calculates physical size of developer, AI, Xcode, Docker & backup folders."""
        dev_targets = [
            (
                "Xcode DerivedData",
                "~/Library/Developer/Xcode/DerivedData",
                "Xcode",
                "Archivos intermedios de compilación de Xcode. 100% seguro borrar (Xcode los recompila si abres el proyecto).",
                SafetyLevel.SAFE,
            ),
            (
                "CoreSimulator Caches",
                "~/Library/Developer/CoreSimulator/Caches",
                "iOS Simulator",
                "Cachés temporales de simuladores de iOS/macOS. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Xcode Archives (Compilaciones Antiguas)",
                "~/Library/Developer/Xcode/Archives",
                "Xcode / Revisar",
                "Paquetes .xcarchive generados al archivar apps en Xcode. Revisa antes de limpiar si necesitas símbolos dSYM antiguos.",
                SafetyLevel.REVIEW,
            ),
            (
                "Xcode iOS DeviceSupport (Símbolos de Depuración)",
                "~/Library/Developer/Xcode/iOS DeviceSupport",
                "Xcode / Revisar",
                "Símbolos de versiones antiguas de iOS descargados al conectar dispositivos físicos. Se vuelven a descargar si conectas el iPhone.",
                SafetyLevel.REVIEW,
            ),
            (
                "Copias de Seguridad Locales iPhone/iPad (MobileSync)",
                "~/Library/Application Support/MobileSync/Backup",
                "iOS Backups / Revisar",
                "Backups locales de dispositivos iOS/iPadOS en tu Mac. Revisa en Finder antes de borrarlos si no usas copias en iCloud.",
                SafetyLevel.REVIEW,
            ),
            (
                "HuggingFace Cache (Modelos IA)",
                "~/.cache/huggingface",
                "IA / HuggingFace",
                "Pesos y modelos de Inteligencia Artificial descargados en caché (~/.cache/huggingface). 100% seguro borrar si no los usas activamente.",
                SafetyLevel.SAFE,
            ),
            (
                "uv Cache (Paquetes Python)",
                "~/.cache/uv",
                "Python / uv",
                "Caché oculta de ruedas y paquetes descargados por el gestor 'uv'. 100% seguro borrar; no afecta a tus entornos virtuales.",
                SafetyLevel.SAFE,
            ),
            (
                "NPM Cache (_cacache)",
                "~/.npm/_cacache",
                "Node.js / npm",
                "Copias descargadas de paquetes antiguos de Node.js (npm). 100% seguro borrar; no afecta a tus proyectos.",
                SafetyLevel.SAFE,
            ),
            (
                "NPX Cache (_npx)",
                "~/.npm/_npx",
                "Node.js / npx",
                "Entornos y paquetes temporales descargados al ejecutar herramientas con 'npx' (~/.npm/_npx). 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Yarn Cache",
                "~/Library/Caches/Yarn",
                "Node.js / Yarn",
                "Caché de paquetes descargados por el gestor Yarn. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "pnpm Store Cache",
                "~/Library/pnpm/store",
                "Node.js / pnpm",
                "Almacén en caché de paquetes descargados por pnpm. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Bun Install Cache",
                "~/.bun/install/cache",
                "Node.js / Bun",
                "Caché de paquetes descargados por el runtime Bun. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "TypeScript Cache",
                "~/Library/Caches/typescript",
                "Node.js / TS",
                "Caché temporal de tipos descargados por TypeScript Server. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Playwright Browsers Cache",
                "~/Library/Caches/ms-playwright",
                "Testing / Playwright",
                "Binarios de navegadores de prueba descargados por Playwright. 100% seguro borrar (se reinstalan con playwright install).",
                SafetyLevel.SAFE,
            ),
            (
                "PyInstaller Build Cache",
                "~/Library/Application Support/pyinstaller",
                "Python / PyInstaller",
                "Caché de binarios y bootloaders precompilados de PyInstaller. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Python Bytecode Cache (com.apple.python)",
                "~/Library/Caches/com.apple.python",
                "Python / macOS",
                "Archivos .pyc precompilados generados por Python en macOS. 100% seguro borrar (se regeneran automáticamente).",
                SafetyLevel.SAFE,
            ),
            (
                "Conda Package Cache",
                "~/.conda/pkgs",
                "Python / Conda",
                "Tarballs y paquetes antiguos en caché de Conda/Miniconda. 100% seguro borrar sin afectar entornos creados.",
                SafetyLevel.SAFE,
            ),
            (
                "Gradle Cache (Java / Android)",
                "~/.gradle/caches",
                "Gradle",
                "Caché oculta de compilación y dependencias descargadas por Gradle. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Gradle Wrapper Distributions",
                "~/.gradle/wrapper/dists",
                "Gradle",
                "Versiones antiguas del motor Gradle descargadas automáticamente. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "pip Cache",
                "~/Library/Caches/pip",
                "Python / pip",
                "Paquetes .whl antiguos descargados al instalar librerías de Python. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Go Build Cache",
                "~/Library/Caches/go-build",
                "Go / Compilación",
                "Artefactos intermedios de compilación de Go (`go clean -cache`). 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Go Module Download Cache",
                "~/go/pkg/mod/cache",
                "Go / Módulos",
                "Archivos zip descargados en caché de módulos de Go. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Flutter / Dart Pub Cache",
                "~/.pub-cache",
                "Flutter / Dart",
                "Caché oculta de paquetes descargados por Flutter/Dart (pub.dev). 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Homebrew Cache",
                "~/Library/Caches/Homebrew",
                "Homebrew",
                "Instaladores antiguos ya descargados por Homebrew. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Maven Repository Cache",
                "~/.m2/repository",
                "Java / Maven",
                "Repositorio local en caché de librerías Java (Maven). 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Cargo Cache (Rust)",
                "~/.cargo/registry",
                "Rust / Cargo",
                "Caché de crates descargados por Rust Cargo. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "CocoaPods Cache",
                "~/Library/Caches/CocoaPods",
                "iOS / CocoaPods",
                "Caché de pods descargados para proyectos de iOS/macOS. 100% seguro borrar.",
                SafetyLevel.SAFE,
            ),
            (
                "Grabaciones de Navegador Automatizado (browser_recordings)",
                "~/.gemini/antigravity/browser_recordings",
                "IA / Automatización",
                "Grabaciones antiguas de sesiones de navegador automatizado. 100% seguro limpiar.",
                SafetyLevel.SAFE,
            ),
            (
                "Caché HTTP Perfil Navegador Automatizado",
                "~/.gemini/antigravity-browser-profile/Default/Cache",
                "IA / Browser Cache",
                "Caché temporal HTTP del perfil de navegador automatizado. 100% seguro limpiar.",
                SafetyLevel.SAFE,
            ),
            (
                "Caché Bytecode Perfil Navegador Automatizado",
                "~/.gemini/antigravity-browser-profile/Default/Code Cache",
                "IA / Browser Cache",
                "Caché de código JS/WASM compilado del navegador automatizado. 100% seguro limpiar.",
                SafetyLevel.SAFE,
            ),
            (
                "Caché Service Worker Navegador Automatizado",
                "~/.gemini/antigravity-browser-profile/Default/Service Worker/CacheStorage",
                "IA / Browser Cache",
                "Almacenamiento en caché de Service Workers del navegador automatizado. 100% seguro limpiar.",
                SafetyLevel.SAFE,
            ),
            (
                "Modelos Chromium (optimization_guide_model_store)",
                "~/.gemini/antigravity-browser-profile/optimization_guide_model_store",
                "IA / Browser Cache",
                "Modelos temporales descargados por Chromium en el perfil de pruebas. 100% seguro limpiar.",
                SafetyLevel.SAFE,
            ),
            (
                "Caché Extensiones CRX (component_crx_cache)",
                "~/.gemini/antigravity-browser-profile/component_crx_cache",
                "IA / Browser Cache",
                "Paquetes CRX en caché de componentes de Chromium. 100% seguro limpiar.",
                SafetyLevel.SAFE,
            ),
        ]

        items: list[ScanItem] = []
        covered_paths: set[str] = set()
        existing_targets: list[tuple[str, str, str, str, SafetyLevel]] = []

        for label, raw_path, tag, desc, safety in dev_targets:
            full_path = expand_home(raw_path)
            covered_paths.add(os.path.realpath(full_path))
            if os.path.exists(full_path) and not self._is_excluded(full_path):
                existing_targets.append((label, full_path, tag, desc, safety))

        report(f"Calculando cachés de Desarrollo e IA ({len(existing_targets)} rutas)...", 0.38)
        sizes = self._parallel_measure([t[1] for t in existing_targets])

        for label, full_path, tag, desc, safety in existing_targets:
            size = sizes.get(full_path, 0)
            if size >= self.MIN_CACHE_LOG_BYTES:
                badge = "🟢 100% Seguro borrar" if safety == SafetyLevel.SAFE else "🟡 Revisar antes de borrar"
                warn = (
                    None
                    if safety == SafetyLevel.SAFE
                    else "🟡 REVISIÓN MANUAL: No se marca automáticamente para evitar borrar archivos o backups que aún necesites."
                )
                items.append(
                    ScanItem(
                        id=str(uuid.uuid4()),
                        name=label,
                        path=full_path,
                        abbreviated_path=abbreviate_path(full_path),
                        size_bytes=size,
                        module=ModuleType.DEV_JUNK,
                        clean_strategy=CleanStrategy.DELETE_CONTENTS,
                        safety_level=safety,
                        safety_badge=badge,
                        description=desc,
                        warning_label=warn,
                        category_tag=tag,
                        selected=False,
                        mtime=get_entry_mtime(full_path),
                    )
                )

        # Inspect Docker.raw sparse virtual disk (informational + review, showing real APFS vs logical size)
        docker_raw = expand_home("~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw")
        if os.path.isfile(docker_raw) and not self._is_excluded(docker_raw) and not self._cancel_requested:
            try:
                st = os.stat(docker_raw, follow_symlinks=False)
                phys_sz = get_entry_size(docker_raw)
                logical_sz = st.st_size
                if phys_sz >= 500 * 1024 * 1024:
                    items.append(
                        ScanItem(
                            id=str(uuid.uuid4()),
                            name="Disco Virtual Docker Desktop (Docker.raw)",
                            path=docker_raw,
                            abbreviated_path=abbreviate_path(docker_raw),
                            size_bytes=phys_sz,
                            module=ModuleType.DEV_JUNK,
                            clean_strategy=CleanStrategy.DELETE_ITEM,
                            safety_level=SafetyLevel.REVIEW,
                            safety_badge="🟡 Contenedores Docker (Revisar)",
                            description=(
                                f"Ocupa {format_size(phys_sz)} físicos reales en APFS (frente a {format_size(logical_sz)} lógicos). "
                                "Usa `docker system prune` si tienes contenedores activos; borrarlo elimina todas las imágenes locales de Docker."
                            ),
                            warning_label="🟡 NO SE MARCA AUTOMÁTICAMENTE: Bórralo solo si ya no necesitas tus contenedores/volúmenes locales de Docker.",
                            category_tag="Docker / APFS Sparse",
                            selected=False,
                            mtime=st.st_mtime,
                        )
                    )
            except (PermissionError, FileNotFoundError, OSError):
                pass

        # Obsolete backup/legacy directories if present
        obsolete_dev_dirs = [
            (
                "Copia de Seguridad Antigua (~/.gemini/antigravity-backup)",
                "~/.gemini/antigravity-backup",
                "IA / Backup Antiguo",
                "Copia de seguridad antigua duplicada en ~/.gemini/antigravity-backup. 100% seguro borrar; la configuración activa reside en ~/.gemini/antigravity.",
            ),
            (
                "Carpeta de Versión Previa (~/.gemini/antigravity-ide)",
                "~/.gemini/antigravity-ide",
                "IA / Versión Antigua",
                "Datos antiguos residuales de una versión previa en ~/.gemini/antigravity-ide. 100% seguro borrar.",
            ),
        ]
        for label, raw_p, d_tag, d_desc in obsolete_dev_dirs:
            if self._cancel_requested:
                break
            fp = expand_home(raw_p)
            if os.path.isdir(fp) and not os.path.islink(fp) and not self._is_excluded(fp):
                sz = fast_dir_size(fp, self.is_cancelled)
                if sz >= self.MIN_CACHE_LOG_BYTES:
                    items.append(
                        ScanItem(
                            id=str(uuid.uuid4()),
                            name=label,
                            path=fp,
                            abbreviated_path=abbreviate_path(fp),
                            size_bytes=sz,
                            module=ModuleType.DEV_JUNK,
                            clean_strategy=CleanStrategy.DELETE_ITEM,
                            safety_level=SafetyLevel.SAFE,
                            safety_badge="🟢 100% Seguro borrar",
                            description=d_desc,
                            category_tag=d_tag,
                            selected=False,
                            mtime=get_entry_mtime(fp),
                        )
                    )

        # Scan temporary playgrounds inside ~/.gemini/antigravity/playground
        playground_root = expand_home("~/.gemini/antigravity/playground")
        if os.path.isdir(playground_root) and not self._cancel_requested:
            try:
                with os.scandir(playground_root) as entries:
                    pg_dirs = [
                        e for e in entries
                        if not e.name.startswith(".")
                        and not e.is_symlink()
                        and e.is_dir(follow_symlinks=False)
                        and not self._is_excluded(e.path)
                    ]
                pg_sizes = self._parallel_measure([e.path for e in pg_dirs])
                for entry in pg_dirs:
                    sz = pg_sizes.get(entry.path, 0)
                    if sz >= self.ORPHAN_REMNANTS_THRESHOLD:
                        items.append(
                            ScanItem(
                                id=str(uuid.uuid4()),
                                name=f"Playground Temporal: {entry.name}",
                                path=entry.path,
                                abbreviated_path=abbreviate_path(entry.path),
                                size_bytes=sz,
                                module=ModuleType.DEV_JUNK,
                                clean_strategy=CleanStrategy.DELETE_ITEM,
                                safety_level=SafetyLevel.REVIEW,
                                safety_badge="🟡 Playground (Revisar)",
                                description=(
                                    f"Proyecto experimental en {abbreviate_path(entry.path)}. "
                                    "Márcalo si ya terminaste con ese experimento."
                                ),
                                category_tag="IA / Playground",
                                selected=False,
                                mtime=get_entry_mtime(entry.path),
                            )
                        )
            except (PermissionError, FileNotFoundError, OSError):
                pass

        # Scan orphaned JetBrains JDKs in ~/Library/Java/JavaVirtualMachines
        user_jvms_dir = expand_home("~/Library/Java/JavaVirtualMachines")
        if os.path.isdir(user_jvms_dir) and not self._cancel_requested:
            intellij_installed = any(
                k in self.app_detector.installed_app_names
                for k in ("intellijidea", "pycharm", "androidstudio", "webstorm", "goland", "clion")
            )
            if not intellij_installed:
                try:
                    with os.scandir(user_jvms_dir) as entries:
                        for entry in entries:
                            if (
                                entry.name.startswith(".")
                                or entry.is_symlink()
                                or not entry.is_dir(follow_symlinks=False)
                                or self._is_excluded(entry.path)
                            ):
                                continue
                            sz = fast_dir_size(entry.path, self.is_cancelled)
                            if sz >= self.ORPHAN_REMNANTS_THRESHOLD:
                                items.append(
                                    ScanItem(
                                        id=str(uuid.uuid4()),
                                        name=f"JDK de Usuario ({entry.name})",
                                        path=entry.path,
                                        abbreviated_path=abbreviate_path(entry.path),
                                        size_bytes=sz,
                                        module=ModuleType.DEV_JUNK,
                                        clean_strategy=CleanStrategy.DELETE_ITEM,
                                        safety_level=SafetyLevel.REVIEW,
                                        safety_badge="🟡 JDK Local (Revisar)",
                                        description=(
                                            f"Máquina virtual Java ({entry.name}) en ~/Library/Java/JavaVirtualMachines "
                                            "sin IDE de JetBrains instalado. Revisa si algún proyecto Java tuyo depende de esta versión."
                                        ),
                                        category_tag="Java / JDK",
                                        selected=False,
                                        mtime=get_entry_mtime(entry.path),
                                    )
                                )
                except (PermissionError, FileNotFoundError, OSError):
                    pass

        # Dynamically scan all subdirectories inside ~/.cache not already covered
        dot_cache_root = expand_home("~/.cache")
        if os.path.isdir(dot_cache_root) and not self._cancel_requested:
            try:
                with os.scandir(dot_cache_root) as entries:
                    dc_entries = [
                        e for e in entries
                        if not e.name.startswith(".")
                        and not e.is_symlink()
                        and os.path.realpath(e.path) not in covered_paths
                        and not self._is_excluded(e.path)
                    ]
                dc_sizes = self._parallel_measure([e.path for e in dc_entries])
                for entry in dc_entries:
                    size = dc_sizes.get(entry.path, 0)
                    if size >= self.MIN_CACHE_LOG_BYTES:
                        items.append(
                            ScanItem(
                                id=str(uuid.uuid4()),
                                name=f"~/.cache/{entry.name}",
                                path=entry.path,
                                abbreviated_path=abbreviate_path(entry.path),
                                size_bytes=size,
                                module=ModuleType.DEV_JUNK,
                                clean_strategy=CleanStrategy.DELETE_ITEM,
                                safety_level=SafetyLevel.SAFE,
                                safety_badge="🟢 100% Seguro borrar",
                                description=(
                                    f"Caché de herramientas de desarrollo o IA en ~/.cache/{entry.name}. "
                                    "100% seguro borrar; se vuelve a descargar si la herramienta lo necesita."
                                ),
                                category_tag="Caché (~/.cache)",
                                selected=False,
                                mtime=get_entry_mtime(entry.path),
                            )
                        )
            except (PermissionError, FileNotFoundError, OSError):
                pass

        # Scan heavy reinstallable project environments across all standard/configured project roots
        aero_repo_root = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        env_folder_names = ("venv", ".venv", "node_modules", ".next", "target")
        proj_candidates: list[tuple[str, str, str]] = []

        for proj_root in get_project_roots():
            if self._cancel_requested or not os.path.isdir(proj_root):
                continue
            try:
                with os.scandir(proj_root) as proj_entries:
                    for proj in proj_entries:
                        if (
                            proj.name.startswith(".")
                            or proj.is_symlink()
                            or not proj.is_dir(follow_symlinks=False)
                            or os.path.realpath(proj.path) == aero_repo_root
                        ):
                            continue
                        for env_name in env_folder_names:
                            cand = os.path.join(proj.path, env_name)
                            if (
                                os.path.isdir(cand)
                                and not os.path.islink(cand)
                                and not self._is_excluded(cand)
                            ):
                                proj_candidates.append((proj.name, env_name, cand))
            except (PermissionError, FileNotFoundError, OSError):
                continue

        if proj_candidates and not self._cancel_requested:
            report(f"Inspeccionando {len(proj_candidates)} entornos de proyectos locales...", 0.50)
            env_sizes = self._parallel_measure([c[2] for c in proj_candidates])
            for proj_name, env_name, cand in proj_candidates:
                sz = env_sizes.get(cand, 0)
                if sz >= self.PROJECT_ENV_THRESHOLD:
                    mt = get_entry_mtime(cand)
                    age_note = f" (última modificación: {format_age(mt)})" if mt > 0 else ""
                    items.append(
                        ScanItem(
                            id=str(uuid.uuid4()),
                            name=f"Entorno {env_name} en «{proj_name}»",
                            path=cand,
                            abbreviated_path=abbreviate_path(cand),
                            size_bytes=sz,
                            module=ModuleType.DEV_JUNK,
                            clean_strategy=CleanStrategy.DELETE_ITEM,
                            safety_level=SafetyLevel.REVIEW,
                            safety_badge="🟡 Proyecto Local (Revisar)",
                            description=(
                                f"Dependencias instaladas ({env_name}) del proyecto «{proj_name}»{age_note}. "
                                "Si ya no trabajas activamente en él, puedes borrarlo sin tocar tu código fuente."
                            ),
                            warning_label=(
                                "🟡 ENTORNOS DE PROYECTO: No se marca automáticamente. "
                                "Márcalo solo si tienes el proyecto archivado o inactivo."
                            ),
                            category_tag="Entorno de Proyecto",
                            selected=False,
                            mtime=mt,
                        )
                    )

        return items

    def _scan_module_3_app_remnants(
        self, report: Callable[[str, float], None]
    ) -> list[ScanItem]:
        """Module 3: Scans ~/Library/Application Support, ~/Library/Containers,
        and known hidden app-remnant folders in `~`.

        - Active installed apps (`SafetyLevel.INSTALLED_APP`) are omitted completely.
        - Confirmed uninstalled apps (`SafetyLevel.SAFE`, >= 10 MB) are marked safe & pre-selectable.
        - Unverified folders (`SafetyLevel.REVIEW`, >= 25 MB) are shown for manual review without auto-selection.
        """
        items: list[ScanItem] = []
        targets = [
            (expand_home("~/Library/Application Support"), "Application Support"),
            (expand_home("~/Library/Containers"), "Containers"),
        ]
        module_1_or_2_handled = {"com.adobe.dunamis", "coremlcache", "mobilesync", "pyinstaller", "aero"}

        for root_dir, tag in targets:
            if self._cancel_requested or not os.path.isdir(root_dir):
                continue
            try:
                with os.scandir(root_dir) as entries:
                    subdirs = [
                        e
                        for e in entries
                        if not e.name.startswith(".")
                        and not e.is_symlink()
                        and e.is_dir(follow_symlinks=False)
                        and e.name.lower() not in module_1_or_2_handled
                        and not self._is_excluded(e.path)
                        and not self.app_detector.is_apple_system_folder(e.name)
                    ]
            except (PermissionError, FileNotFoundError, OSError):
                continue

            # Pre-filter out active installed apps BEFORE measuring directory size for massive speedup!
            non_active_candidates: list[tuple[os.DirEntry, SafetyLevel, str, str, str]] = []
            for entry in subdirs:
                safety_level, badge, desc, warning = self.app_detector.classify_app_remnant(entry.name, tag)
                if safety_level == SafetyLevel.INSTALLED_APP:
                    continue
                non_active_candidates.append((entry, safety_level, badge, desc, warning))

            if not non_active_candidates:
                continue

            report(f"Midiendo posibles restos en {tag} ({len(non_active_candidates)} carpetas)...", 0.64)
            sizes = self._parallel_measure([t[0].path for t in non_active_candidates])

            for entry, safety_level, badge, desc, warning in non_active_candidates:
                if self._cancel_requested:
                    break
                size = sizes.get(entry.path, 0)
                min_threshold = (
                    self.ORPHAN_REMNANTS_THRESHOLD
                    if safety_level == SafetyLevel.SAFE
                    else self.REVIEW_REMNANTS_THRESHOLD
                )
                if size < min_threshold:
                    continue
                items.append(
                    ScanItem(
                        id=str(uuid.uuid4()),
                        name=entry.name,
                        path=entry.path,
                        abbreviated_path=abbreviate_path(entry.path),
                        size_bytes=size,
                        module=ModuleType.APP_REMNANTS,
                        clean_strategy=CleanStrategy.DELETE_ITEM,
                        safety_level=safety_level,
                        safety_badge=badge,
                        description=desc,
                        warning_label=warning,
                        category_tag=tag,
                        selected=False,
                        mtime=get_entry_mtime(entry.path),
                    )
                )

        # Inspect known hidden app-data folders in ~ that uninstalled apps leave behind
        hidden_app_folders = [
            (".vscode", "~/.vscode", "Carpeta Oculta (~)"),
            (".android", "~/.android", "Carpeta Oculta (~)"),
            (".rvm", "~/.rvm", "Carpeta Oculta (~)"),
            (".ollama", "~/.ollama", "Carpeta Oculta (~)"),
            (".lmstudio", "~/.lmstudio", "Carpeta Oculta (~)"),
            (".cursor", "~/.cursor", "Carpeta Oculta (~)"),
            (".antigravity-ide", "~/.antigravity-ide", "Carpeta Oculta (~)"),
            (".codeium", "~/.codeium", "Carpeta Oculta (~)"),
            (".azure", "~/.azure", "Carpeta Oculta (~)"),
            (".stitch-mcp", "~/.stitch-mcp", "Carpeta Oculta (~)"),
            (".local/share/powershell", "~/.local/share/powershell", "Datos Locales (~/.local)"),
        ]
        for folder_key, raw_path, tag in hidden_app_folders:
            if self._cancel_requested:
                break
            full_path = expand_home(raw_path)
            if not os.path.isdir(full_path) or os.path.islink(full_path) or self._is_excluded(full_path):
                continue
            safety_level, badge, desc, warning = self.app_detector.classify_app_remnant(folder_key, tag)
            if safety_level == SafetyLevel.INSTALLED_APP:
                continue
            size = fast_dir_size(full_path, self.is_cancelled)
            if size < self.ORPHAN_REMNANTS_THRESHOLD:
                continue
            items.append(
                ScanItem(
                    id=str(uuid.uuid4()),
                    name=f"{folder_key} ({abbreviate_path(full_path)})",
                    path=full_path,
                    abbreviated_path=abbreviate_path(full_path),
                    size_bytes=size,
                    module=ModuleType.APP_REMNANTS,
                    clean_strategy=CleanStrategy.DELETE_ITEM,
                    safety_level=safety_level,
                    safety_badge=badge,
                    description=desc,
                    warning_label=warning,
                    category_tag=tag,
                    selected=False,
                    mtime=get_entry_mtime(full_path),
                )
            )

        return items

    def _scan_module_4_downloads_and_tm(
        self, report: Callable[[str, float], None]
    ) -> tuple[list[ScanItem], list[str]]:
        """Module 4: Scans ~/Downloads for files > 500 MB and inspects local Time Machine snapshots."""
        items: list[ScanItem] = []
        downloads_dir = expand_home("~/Downloads")

        if os.path.isdir(downloads_dir) and not self._cancel_requested:
            try:
                with os.scandir(downloads_dir) as entries:
                    dl_entries = [
                        e for e in entries
                        if not e.name.startswith(".")
                        and not e.is_symlink()
                        and not self._is_excluded(e.path)
                    ]
                sizes = self._parallel_measure([e.path for e in dl_entries])
                for entry in dl_entries:
                    size = sizes.get(entry.path, 0)
                    if size > self.DOWNLOADS_THRESHOLD:
                        _, ext = os.path.splitext(entry.name.lower())
                        is_priority = ext in self.PRIORITY_EXTENSIONS
                        if is_priority:
                            tag = f"Instalador ({ext})"
                            safety = SafetyLevel.SAFE
                            badge = "🟢 Instalador antiguo (Seguro)"
                            desc = (
                                f"Archivo instalador o imagen comprimida ({ext}) en tu carpeta Descargas. "
                                "Si ya instalaste el programa, puedes borrarlo sin problema."
                            )
                        else:
                            tag = "Archivo Pesado"
                            safety = SafetyLevel.REVIEW
                            badge = "🟡 Archivo personal (Revisar)"
                            desc = "Archivo grande en tu carpeta Descargas. Verifica si aún lo necesitas antes de enviarlo a la Papelera."

                        items.append(
                            ScanItem(
                                id=str(uuid.uuid4()),
                                name=entry.name,
                                path=entry.path,
                                abbreviated_path=abbreviate_path(entry.path),
                                size_bytes=size,
                                module=ModuleType.DOWNLOADS_TM,
                                clean_strategy=CleanStrategy.DELETE_ITEM,
                                safety_level=safety,
                                safety_badge=badge,
                                description=desc,
                                category_tag=tag,
                                selected=False,
                                is_priority_archive=is_priority,
                                mtime=get_entry_mtime(entry.path),
                            )
                        )
            except (PermissionError, FileNotFoundError, OSError):
                pass

        report("Verificando instantáneas locales de Time Machine (tmutil)...", 0.87)
        tm_snapshots = self._detect_time_machine_snapshots()
        return items, tm_snapshots

    def _scan_module_5_optimization(self) -> list[ScanItem]:
        """Module 5: Scans ~/Library/LaunchAgents for orphaned/broken startup agents
        and ~/Library/Saved Application State for old window states.
        """
        items: list[ScanItem] = []

        la_dir = expand_home("~/Library/LaunchAgents")
        if os.path.isdir(la_dir) and not self._cancel_requested:
            try:
                with os.scandir(la_dir) as entries:
                    for entry in entries:
                        if not entry.name.endswith(".plist") or entry.is_symlink() or self._is_excluded(entry.path):
                            continue
                        res = self.app_detector.inspect_launch_agent(entry.path)
                        if res is not None:
                            safety_level, badge, desc, warning = res
                            size = get_entry_size(entry.path)
                            items.append(
                                ScanItem(
                                    id=str(uuid.uuid4()),
                                    name=entry.name,
                                    path=entry.path,
                                    abbreviated_path=abbreviate_path(entry.path),
                                    size_bytes=max(size, 4096),
                                    module=ModuleType.OPTIMIZATION,
                                    clean_strategy=CleanStrategy.DELETE_ITEM,
                                    safety_level=safety_level,
                                    safety_badge=badge,
                                    description=desc,
                                    warning_label=warning,
                                    category_tag="Agente de Inicio (RAM)",
                                    selected=False,
                                    mtime=get_entry_mtime(entry.path),
                                )
                            )
            except (PermissionError, FileNotFoundError, OSError):
                pass

        edge_updater_dir = expand_home("~/Library/Microsoft/EdgeUpdater")
        if (
            os.path.isdir(edge_updater_dir)
            and not self._is_excluded(edge_updater_dir)
            and "microsoftedge" not in self.app_detector.installed_app_names
        ):
            sz = fast_dir_size(edge_updater_dir, self.is_cancelled)
            if sz > 0:
                items.append(
                    ScanItem(
                        id=str(uuid.uuid4()),
                        name="Microsoft EdgeUpdater (Servicio Fantasma)",
                        path=edge_updater_dir,
                        abbreviated_path=abbreviate_path(edge_updater_dir),
                        size_bytes=sz,
                        module=ModuleType.OPTIMIZATION,
                        clean_strategy=CleanStrategy.DELETE_ITEM,
                        safety_level=SafetyLevel.SAFE,
                        safety_badge="🟢 App desinstalada (Seguro borrar)",
                        description="Ejecutables en segundo plano de Microsoft EdgeUpdater que quedaron tras desinstalar Edge.",
                        warning_label="🟢 100% SEGURO BORRAR: Elimina el actualizador oculto de Microsoft Edge.",
                        category_tag="Proceso en Segundo Plano",
                        selected=False,
                        mtime=get_entry_mtime(edge_updater_dir),
                    )
                )

        saved_state_dir = expand_home("~/Library/Saved Application State")
        if os.path.isdir(saved_state_dir) and not self._is_excluded(saved_state_dir) and not self._cancel_requested:
            sz = fast_dir_size(saved_state_dir, self.is_cancelled)
            if sz >= self.MIN_CACHE_LOG_BYTES:
                items.append(
                    ScanItem(
                        id=str(uuid.uuid4()),
                        name="Estados de Ventanas Antiguas (Saved Application State)",
                        path=saved_state_dir,
                        abbreviated_path=abbreviate_path(saved_state_dir),
                        size_bytes=sz,
                        module=ModuleType.OPTIMIZATION,
                        clean_strategy=CleanStrategy.DELETE_CONTENTS,
                        safety_level=SafetyLevel.SAFE,
                        safety_badge="🟢 100% Seguro borrar",
                        description="Posición recordada de ventanas de programas antiguos o cerrados. 100% seguro de limpiar.",
                        category_tag="Optimización macOS",
                        selected=False,
                        mtime=get_entry_mtime(saved_state_dir),
                    )
                )

        return items

    @staticmethod
    def _detect_time_machine_snapshots() -> list[str]:
        """Runs `tmutil listlocalsnapshots /` via subprocess and parses snapshot names."""
        snapshots: list[str] = []
        try:
            proc = subprocess.run(
                ["tmutil", "listlocalsnapshots", "/"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                for line in proc.stdout.splitlines():
                    clean = line.strip()
                    if not clean or clean.startswith("Snapshots for"):
                        continue
                    if "com.apple.TimeMachine" in clean or clean.startswith("com.apple."):
                        snapshots.append(clean)
        except Exception:
            pass
        return snapshots
