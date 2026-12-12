import os
import plistlib
import re
import shutil
import subprocess
from typing import Optional

from core.models import SafetyLevel
from core.utils import expand_home


class AppDetector:
    """Detects installed macOS applications across /Applications, ~/Applications, and Spotlight (mdfind),
    and classifies ~/Library/Application Support, ~/Library/Containers, hidden ~ folders,
    and ~/Library/LaunchAgents into Confirmed Orphaned (Safe to delete), Unconfirmed Remnant (Review),
    Active Installed App (Hidden), or Apple System (Hidden).
    """

    APPLE_SYSTEM_FOLDERS = {
        "addressbook",
        "animoji",
        "app store",
        "apple",
        "audiocache.kcache",
        "biome",
        "caches",
        "callhistorydb",
        "callhistorytransactions",
        "cef",
        "clouddocs",
        "cloudkit",
        "codecplatform_mmpdec",
        "configurationprofiles",
        "contactsd",
        "controlcenter",
        "coresimulator",
        "crashreporter",
        "differentialprivacy",
        "diskimages",
        "dock",
        "facetime",
        "familycircle",
        "fileprovider",
        "geoservices",
        "helper",
        "homekit",
        "icloud",
        "instruments",
        "intelligenceflow",
        "knowledge",
        "Kontakte",
        "log",
        "logs",
        "mail",
        "mediadownloadkit",
        "messages",
        "mobilesync",
        "music",
        "networkserviceproxy",
        "notes",
        "passkit",
        "photos",
        "podcasts",
        "privatecloudcompute",
        "quick look",
        "reminders",
        "safari",
        "shortcuts",
        "siri",
        "spotlight",
        "stocks",
        "syncservices",
        "systempreferences",
        "timemachine",
        "tv",
        "ubiquity",
        "videosubscriptionsd",
        "voicememos",
        "wallpaper",
        "weather",
    }

    VENDOR_SUITE_PREFIXES: dict[str, tuple[str, list[str]]] = {
        "com.adobe.": (
            "Componente compartido de Adobe Creative Cloud / Photoshop / After Effects.",
            [
                "adobe photoshop 2024",
                "adobe photoshop 2025",
                "adobe after effects 2024",
                "adobe after effects 2025",
                "adobe creative cloud",
                "adobe acrobat dc",
                "adobe illustrator",
                "adobe premiere pro",
                "adobe media encoder 2021",
            ],
        ),
        "com.microsoft.defender": (
            "Datos de Microsoft Defender.",
            ["microsoft defender shim", "microsoft defender"],
        ),
        "com.seriflabs.": (
            "Componente de la suite de diseño Affinity.",
            ["affinity", "affinity designer 2", "affinity photo 2", "affinity publisher 2"],
        ),
    }

    # Tuple format: (description, exact_app_names, exact_bundle_ids)
    KNOWN_FOLDERS_GUIDE: dict[str, tuple[str, list[str], list[str]]] = {
        "aero": (
            "Datos internos, historial y base de firmas de AERO.",
            ["aero"],
            ["com.aero.systemcleaner"],
        ),
        "com.docker.docker": (
            "Disco virtual e imágenes de Docker Desktop (Docker.raw).",
            ["docker", "docker desktop"],
            ["com.docker.docker"],
        ),
        "docker desktop": (
            "Datos y configuraciones de Docker Desktop.",
            ["docker", "docker desktop"],
            ["com.docker.docker"],
        ),
        "code": (
            "Datos de Microsoft Visual Studio Code (extensiones, estado y copias locales).",
            ["visual studio code", "visual studio code - insiders"],
            ["com.microsoft.vscode", "com.microsoft.vscodeinsiders"],
        ),
        ".vscode": (
            "Carpeta oculta ~/.vscode con todas las extensiones descargadas de Visual Studio Code.",
            ["visual studio code", "visual studio code - insiders"],
            ["com.microsoft.vscode", "com.microsoft.vscodeinsiders"],
        ),
        ".android": (
            "Carpeta oculta ~/.android con imágenes de emuladores (AVD) y cachés de Android Studio.",
            ["android studio"],
            ["com.google.android.studio"],
        ),
        ".rvm": (
            "Carpeta oculta ~/.rvm con versiones gestionadas de Ruby (Ruby Version Manager).",
            ["rvm"],
            [],
        ),
        ".ollama": (
            "Carpeta oculta ~/.ollama con modelos de IA locales de Ollama.",
            ["ollama"],
            ["com.electron.ollama"],
        ),
        ".lmstudio": (
            "Carpeta oculta ~/.lmstudio con modelos de IA locales de LM Studio.",
            ["lm studio"],
            ["ai.elementlabs.lmstudio"],
        ),
        ".cursor": (
            "Carpeta oculta ~/.cursor con extensiones de Cursor IDE.",
            ["cursor"],
            ["com.todesktop.230313mzl4w4u92"],
        ),
        "cursor": (
            "Datos de usuario y extensiones de Cursor IDE.",
            ["cursor"],
            ["com.todesktop.230313mzl4w4u92"],
        ),
        "antigravity": (
            "Datos de sesión, artefactos e índices de Antigravity.",
            ["antigravity"],
            ["com.google.antigravity"],
        ),
        "antigravity ide": (
            "Carpeta antigua residual de «Antigravity IDE».",
            ["antigravity ide"],
            ["com.google.antigravity.ide"],
        ),
        ".antigravity-ide": (
            "Extensiones antiguas de «Antigravity IDE» (~/.antigravity-ide).",
            ["antigravity ide"],
            ["com.google.antigravity.ide"],
        ),
        ".codeium": (
            "Base de datos e índices antiguos del plugin Codeium (~/.codeium).",
            ["codeium", "windsurf"],
            ["com.exafunction.windsurf"],
        ),
        ".azure": (
            "Datos locales y caché de Microsoft Azure CLI (~/.azure).",
            ["azure cli"],
            [],
        ),
        ".stitch-mcp": (
            "SDK local utilizado por el servidor MCP de Google Stitch (~/.stitch-mcp).",
            ["antigravity"],
            ["com.google.antigravity"],
        ),
        "slack": (
            "Datos locales y caché de espacios de trabajo de Slack.",
            ["slack"],
            ["com.tinyspeck.slackmacgap"],
        ),
        "discord": (
            "Caché multimedia y datos locales de Discord.",
            ["discord"],
            ["com.hnc.discord"],
        ),
        "arc": (
            "Perfiles, espacios y datos locales del navegador Arc.",
            ["arc"],
            ["company.thebrowser.browser"],
        ),
        "bravesoftware": (
            "Perfiles y datos locales de Brave Browser.",
            ["brave browser"],
            ["com.brave.browser"],
        ),
        "obsidian": (
            "Configuración global y caché de plugins de Obsidian.",
            ["obsidian"],
            ["md.obsidian"],
        ),
        "notion": (
            "Base de datos offline y caché local de Notion.",
            ["notion"],
            ["notion.id"],
        ),
        "figma": (
            "Caché de fuentes y archivos de diseño de Figma Desktop.",
            ["figma"],
            ["com.figma.desktop"],
        ),
        "postman": (
            "Colecciones locales e historial de Postman.",
            ["postman"],
            ["com.postmanlabs.mac"],
        ),
        "raycast": (
            "Extensiones e índice local de Raycast.",
            ["raycast"],
            ["com.raycast.macos"],
        ),
        "1password": (
            "Datos locales cifrados de 1Password.",
            ["1password", "1password 7"],
            ["com.1password.1password", "com.agilebits.onepassword7"],
        ),
        "telegram desktop": (
            "Archivos multimedia descargados y sesión de Telegram Desktop.",
            ["telegram", "telegram desktop"],
            ["ru.keepcoder.telegram", "org.telegram.desktop"],
        ),
        "obs-studio": (
            "Escenas, plugins y datos locales de OBS Studio.",
            ["obs", "obs studio"],
            ["com.obsproject.obs-studio"],
        ),
        "com.operasoftware.opera": (
            "Perfiles, caché y datos locales del navegador Opera.",
            ["opera"],
            ["com.operasoftware.opera"],
        ),
        "com.operasoftware.operagx": (
            "Perfiles, caché y datos locales del navegador Opera GX.",
            ["opera gx"],
            ["com.operasoftware.operagx"],
        ),
        "zoom.us": (
            "Datos locales, fondos virtuales y caché de reuniones de Zoom.",
            ["zoom.us", "zoom"],
            ["us.zoom.xos"],
        ),
        "utorrent web": (
            "Datos locales y caché del cliente uTorrent Web.",
            ["utorrent web"],
            ["com.bittorrent.utorrentweb"],
        ),
        "kdenlive": (
            "Caché de medios y configuración del editor de vídeo Kdenlive.",
            ["kdenlive"],
            ["org.kde.kdenlive"],
        ),
        "torbrowser-data": (
            "Perfil de navegación y datos locales de Tor Browser.",
            ["tor browser"],
            ["org.torproject.torbrowser"],
        ),
        "superwhisper": (
            "Modelos de dictado por voz y datos locales de Superwhisper.",
            ["superwhisper"],
            ["com.superduper.superwhisper"],
        ),
        "gitkrakencli": (
            "Binarios y datos locales de GitKraken CLI.",
            ["gitkraken"],
            ["com.axosoft.gitkraken"],
        ),
        "vuze": (
            "Datos residuales del cliente de descargas Vuze.",
            ["vuze"],
            ["com.azureus.vuze"],
        ),
        "com.amazon.lassen": (
            "Contenedor y caché local de libros de Amazon Kindle.",
            ["kindle", "amazon kindle"],
            ["com.amazon.lassen", "com.amazon.kindle"],
        ),
        "com.amazon.kindle": (
            "Contenedor de datos de Amazon Kindle.",
            ["kindle", "amazon kindle"],
            ["com.amazon.lassen", "com.amazon.kindle"],
        ),
        "com.trendmicro.trendcleaner": (
            "Contenedor residual de Trend Micro Cleaner.",
            ["trend cleaner", "dr cleaner"],
            ["com.trendmicro.trendcleaner"],
        ),
        ".local/share/powershell": (
            "Módulos y datos locales de Microsoft PowerShell (~/.local/share/powershell).",
            ["powershell"],
            ["com.microsoft.powershell"],
        ),
        ".local/share/uv": (
            "Herramientas e instalaciones gestionadas de Python uv (~/.local/share/uv).",
            ["uv"],
            [],
        ),
        "google": (
            "Perfiles, cachés y datos locales de Google Chrome.",
            ["google chrome"],
            ["com.google.chrome"],
        ),
        "firefox": (
            "Perfiles y datos de navegación de Mozilla Firefox.",
            ["firefox"],
            ["org.mozilla.firefox"],
        ),
        "mozilla": (
            "Datos de soporte de aplicaciones de Mozilla (Firefox).",
            ["firefox"],
            ["org.mozilla.firefox"],
        ),
        "microsoft edge": (
            "Perfiles y datos locales del navegador Microsoft Edge.",
            ["microsoft edge"],
            ["com.microsoft.edgemac"],
        ),
        "adobe": (
            "Componentes compartidos, cachés de medios y ajustes de Adobe Creative Cloud.",
            [
                "adobe photoshop 2024",
                "adobe photoshop 2025",
                "adobe after effects 2024",
                "adobe after effects 2025",
                "adobe creative cloud",
                "adobe acrobat dc",
                "adobe media encoder 2021",
            ],
            ["com.adobe.acc.adobeccsdesktop", "com.adobe.photoshop", "com.adobe.aftereffects"],
        ),
        "affinity": (
            "Pinceles, activos y datos de configuración de Affinity.",
            ["affinity", "affinity designer 2", "affinity photo 2", "affinity publisher 2"],
            ["com.seriflabs.affinity"],
        ),
        "comfy desktop": (
            "Modelos de IA, nodos y entorno de ComfyUI Desktop.",
            ["comfy", "comfy desktop", "comfyui"],
            ["org.comfy.comfyui"],
        ),
        "tts": (
            "Modelos descargados de conversión de Texto a Voz (Text-To-Speech / Coqui TTS).",
            ["tts", "coqui tts"],
            [],
        ),
        "net.metaquotes.wine.metatrader5": (
            "Entorno emulado Wine y datos de la plataforma bursátil MetaTrader 5.",
            ["metatrader 5", "metatrader5"],
            ["net.metaquotes.wine.metatrader5"],
        ),
        "pi network": (
            "Datos locales y nodo de la aplicación Pi Network.",
            ["pi network"],
            ["com.pinetwork.desktop"],
        ),
        "com.wondershare.installer": (
            "Archivos residuales del instalador de Wondershare.",
            ["wondershare filmora", "wondershare filmora 10", "filmora"],
            ["com.wondershare.filmora", "com.wondershare.installer"],
        ),
        "wondershare filmora 10": (
            "Paquetes de efectos, medios renderizados y datos de Wondershare Filmora 10.",
            ["wondershare filmora", "wondershare filmora 10", "filmora"],
            ["com.wondershare.filmora"],
        ),
        "spotify": (
            "Caché de canciones offline y datos de la app de escritorio Spotify.",
            ["spotify"],
            ["com.spotify.client"],
        ),
        "tabnine": (
            "Modelos locales de autocompletado de código de TabNine.",
            ["tabnine"],
            [],
        ),
        "mongodb compass": (
            "Conexiones guardadas e historial de MongoDB Compass.",
            ["mongodb compass"],
            ["com.mongodb.compass"],
        ),
        "jetbrains": (
            "Plugins, índices y ajustes de IDEs de JetBrains (PyCharm, IntelliJ, WebStorm).",
            ["pycharm", "intellij idea", "webstorm", "goland", "clion", "android studio"],
            ["com.jetbrains.pycharm", "com.jetbrains.intellij"],
        ),
        "flipper": (
            "Datos de depuración de Flipper Desktop.",
            ["flipper"],
            ["com.facebook.flipper"],
        ),
        "audacity": (
            "Complementos y datos temporales de Audacity.",
            ["audacity", "audacity 4"],
            ["org.audacityteam.audacity"],
        ),
        "sourcetree": (
            "Configuración de repositorios de Atlassian Sourcetree.",
            ["sourcetree"],
            ["com.torusknot.sourcetreenotmas"],
        ),
    }

    # CLI binaries linked to known hidden folders so active CLI tools are never misflagged as uninstalled
    CLI_BINARY_CHECKS: dict[str, list[str]] = {
        ".rvm": ["rvm"],
        ".azure": ["az"],
        ".ollama": ["ollama"],
        ".local/share/powershell": ["pwsh"],
        ".local/share/uv": ["uv"],
        "gitkrakencli": ["gk"],
    }

    def __init__(self) -> None:
        self.installed_bundle_ids: set[str] = set()
        self.installed_app_names: set[str] = set()
        self.bundle_to_app_name: dict[str, str] = {}
        self.refresh_installed_apps()

    @staticmethod
    def _normalize(text: str) -> str:
        """Lowercases and strips non-alphanumeric chars for exact comparison."""
        return re.sub(r"[^a-z0-9]", "", text.lower())

    def refresh_installed_apps(self) -> None:
        """Scans /Applications, ~/Applications, Setapp/JetBrains Toolbox, and Spotlight for installed .app bundles."""
        self.installed_bundle_ids.clear()
        self.installed_app_names.clear()
        self.bundle_to_app_name.clear()

        # Always keep AERO itself protected
        self.installed_app_names.add("aero")
        self.installed_bundle_ids.add("com.aero.systemcleaner")

        app_roots = [
            "/Applications",
            expand_home("~/Applications"),
            "/System/Applications",
            expand_home("~/Library/Application Support/JetBrains/Toolbox/apps"),
        ]

        for root in app_roots:
            if not os.path.isdir(root):
                continue
            self._scan_apps_dir(root, depth=0)

        try:
            proc = subprocess.run(
                [
                    "mdfind",
                    "-onlyin",
                    "/Applications",
                    "-onlyin",
                    expand_home("~/Applications"),
                    "kMDItemContentType == 'com.apple.application-bundle'",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                for line in proc.stdout.splitlines():
                    p = line.strip()
                    if p.endswith(".app") and os.path.isdir(p):
                        app_title = os.path.basename(p)[:-4]
                        self._register_app_bundle(p, app_title)
        except Exception:
            pass

    def _scan_apps_dir(self, directory: str, depth: int) -> None:
        if depth > 3:
            return
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if entry.name.startswith("."):
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name.lower().endswith(".app"):
                                self._register_app_bundle(entry.path, entry.name[:-4])
                            else:
                                if depth == 0:
                                    norm_folder = self._normalize(entry.name)
                                    if len(norm_folder) >= 3 and norm_folder not in {
                                        "utilities",
                                        "chromeappslocalized",
                                    }:
                                        self.installed_app_names.add(norm_folder)
                                self._scan_apps_dir(entry.path, depth + 1)
                    except (PermissionError, FileNotFoundError, OSError):
                        continue
        except (PermissionError, FileNotFoundError, OSError):
            pass

    def _register_app_bundle(self, app_path: str, raw_app_name: str) -> None:
        norm_name = self._normalize(raw_app_name)
        if norm_name:
            self.installed_app_names.add(norm_name)
        stripped_version = re.sub(r"\s+\d+(\.\d+)*$", "", raw_app_name).strip()
        norm_stripped = self._normalize(stripped_version)
        if norm_stripped:
            self.installed_app_names.add(norm_stripped)

        plist_path = os.path.join(app_path, "Contents", "Info.plist")
        if os.path.isfile(plist_path):
            try:
                with open(plist_path, "rb") as f:
                    plist_data = plistlib.load(f)
                bundle_id = plist_data.get("CFBundleIdentifier")
                if isinstance(bundle_id, str) and bundle_id.strip():
                    bid_lower = bundle_id.strip().lower()
                    self.installed_bundle_ids.add(bid_lower)
                    self.bundle_to_app_name[bid_lower] = raw_app_name
            except Exception:
                pass

    def is_apple_system_folder(self, folder_name: str) -> bool:
        """Returns True if the folder is an essential macOS / Apple system component."""
        lower = folder_name.lower().strip()
        if (
            lower.startswith("com.apple.")
            or lower.startswith("group.com.apple.")
            or lower.startswith("system.")
        ):
            return True
        if lower in self.APPLE_SYSTEM_FOLDERS:
            return True
        return False

    @staticmethod
    def _has_cli_binary(binaries: list[str]) -> bool:
        extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", expand_home("~/.local/bin"), expand_home("~/.rvm/bin")]
        for b in binaries:
            if shutil.which(b):
                return True
            for d in extra_paths:
                cand = os.path.join(d, b)
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    return True
        return False

    def classify_app_remnant(
        self, folder_name: str, source_tag: str
    ) -> tuple[SafetyLevel, str, str, str]:
        """Classifies a folder from Application Support, Containers, or ~ hidden folders.

        Safety policy:
        - Confirmed active app/suite/CLI -> SafetyLevel.INSTALLED_APP (omitted from scan results).
        - Confirmed uninstalled app in KNOWN_FOLDERS_GUIDE (with known bundle/app identifiers) -> SafetyLevel.SAFE.
        - Unknown/unlisted folder without matching installed app -> SafetyLevel.REVIEW (never auto-checked!).
        """
        lower_name = folder_name.lower().strip()
        norm_name = self._normalize(folder_name)

        # 0. Check CLI binary presence for CLI-backed folders
        if lower_name in self.CLI_BINARY_CHECKS:
            if self._has_cli_binary(self.CLI_BINARY_CHECKS[lower_name]):
                return (
                    SafetyLevel.INSTALLED_APP,
                    "🔴 Herramienta CLI activa (No borrar)",
                    f"Herramienta de línea de comandos activa asociada a «{folder_name}».",
                    "🔴 HERRAMIENTA ACTIVA: El binario sigue instalado en tu sistema.",
                )

        # 1. Check Vendor Suite Prefixes (e.g., com.adobe.* belongs to Adobe if any Adobe app is installed)
        for prefix, (suite_desc, suite_apps) in self.VENDOR_SUITE_PREFIXES.items():
            if lower_name.startswith(prefix):
                suite_installed = any(
                    self._normalize(a) in self.installed_app_names for a in suite_apps
                )
                if suite_installed:
                    return (
                        SafetyLevel.INSTALLED_APP,
                        "🔴 App en uso (No borrar)",
                        suite_desc,
                        "🔴 COMPONENTE EN USO: Pertenece a una suite instalada en tu Mac. No se recomienda borrarlo.",
                    )

        # 2. Check Known Folders Guide with strict exact matching on App Names and Bundle IDs
        known_desc: Optional[str] = None
        known_installed: Optional[bool] = None
        has_verifiable_identifiers = False
        if lower_name in self.KNOWN_FOLDERS_GUIDE:
            known_desc, exact_apps, exact_bundles = self.KNOWN_FOLDERS_GUIDE[lower_name]
            has_verifiable_identifiers = bool(exact_apps or exact_bundles)
            has_app_match = any(
                self._normalize(app_candidate) in self.installed_app_names
                for app_candidate in exact_apps
            )
            has_bundle_match = any(
                b_candidate.lower() in self.installed_bundle_ids
                for b_candidate in exact_bundles
            )
            known_installed = has_app_match or has_bundle_match

        # 3. Check exact Bundle ID or exact App Name match for unlisted folders
        is_installed = False
        matched_app_label = folder_name

        if known_installed is not None:
            is_installed = known_installed
        else:
            if lower_name in self.installed_bundle_ids:
                is_installed = True
                matched_app_label = self.bundle_to_app_name.get(lower_name, folder_name)
            else:
                for bid, app_title in self.bundle_to_app_name.items():
                    if lower_name == bid or lower_name.startswith(bid + "."):
                        is_installed = True
                        matched_app_label = app_title
                        break

            if not is_installed and norm_name in self.installed_app_names:
                is_installed = True

        # 4. Build clear, human-friendly Spanish classification
        if is_installed:
            desc = (
                known_desc
                or f"Datos activos de «{matched_app_label}» (instalada actualmente en tu Mac)."
            )
            warning = (
                "🔴 APP INSTALADA: No borres esta carpeta si usas este programa, "
                "para conservar tus datos y configuraciones."
            )
            return (
                SafetyLevel.INSTALLED_APP,
                "🔴 App en uso (No borrar)",
                desc,
                warning,
            )

        # Confirmed uninstalled known application -> SAFE (auto-selectable)
        if known_desc and has_verifiable_identifiers:
            desc = f"{known_desc} (App confirmada como desinstalada de tu Mac)."
            warning = (
                "🟢 RESTO HUÉRFANO CONFIRMADO: Esta aplicación ya no está instalada en tu Mac. "
                "Puedes enviarla a la Papelera sin riesgo."
            )
            return (
                SafetyLevel.SAFE,
                "🟢 App desinstalada (Seguro borrar)",
                desc,
                warning,
            )

        # Unlisted / unverified folder -> REVIEW (shown to user, NOT auto-checked)
        desc = (
            f"{known_desc} (Verifica si sigues usando esta herramienta)."
            if known_desc
            else f"No se encontró «{folder_name}» en /Applications. Podría ser un resto de una app desinstalada, una herramienta CLI o un plugin."
        )
        warning = (
            "🟡 REVISIÓN RECOMENDADA: No se marca automáticamente para proteger herramientas CLI o plugins. "
            "Pulsa «Ver en Finder» o márcala si reconoces que ya desinstalaste ese programa."
        )
        return (
            SafetyLevel.REVIEW,
            "🟡 Posible resto (Revisar)",
            desc,
            warning,
        )

    def inspect_launch_agent(self, plist_path: str) -> Optional[tuple[SafetyLevel, str, str, str]]:
        """Inspects a ~/Library/LaunchAgents/*.plist file.

        Returns None if it's a valid, active agent for an installed app.
        Returns (SafetyLevel, badge, description, warning) if it is broken/orphaned or belongs to an uninstalled app.
        """
        fname = os.path.basename(plist_path)
        lower_fname = fname.lower()
        if lower_fname.startswith("com.apple."):
            return None

        try:
            with open(plist_path, "rb") as f:
                data = plistlib.load(f)
        except Exception:
            return None

        prog = data.get("Program")
        if not prog:
            args = data.get("ProgramArguments")
            if isinstance(args, list) and len(args) > 0 and isinstance(args[0], str):
                prog = args[0]

        if not prog or not isinstance(prog, str):
            return None

        # Case 1: The executable binary this LaunchAgent tries to run no longer exists on disk
        if prog.startswith("/") and not os.path.exists(prog):
            return (
                SafetyLevel.SAFE,
                "🟢 Proceso roto (Seguro borrar)",
                f"Agente de inicio roto: intenta ejecutar «{prog}», pero ese archivo ya no existe en tu Mac.",
                "🟢 100% SEGURO BORRAR: Evita que macOS intente arrancar en segundo plano un programa que ya borraste.",
            )

        # Case 2: Microsoft EdgeUpdater running in background when Microsoft Edge is uninstalled
        if "edgeupdater" in lower_fname or "edgeupdater" in prog.lower():
            if "microsoftedge" not in self.installed_app_names:
                return (
                    SafetyLevel.SAFE,
                    "🟢 App desinstalada (Seguro borrar)",
                    "Actualizador en segundo plano de Microsoft Edge (navegador ya desinstalado de tu Mac).",
                    "🟢 100% SEGURO BORRAR: Detiene el proceso fantasma de actualización de Microsoft Edge.",
                )

        # Case 3: Snap Camera AssistantService when Snap Camera.app is uninstalled
        if "com.snap." in lower_fname or "snapcamera" in prog.lower():
            if "snapcamera" not in self.installed_app_names:
                return (
                    SafetyLevel.SAFE,
                    "🟢 App desinstalada (Seguro borrar)",
                    "Servicio en segundo plano de Snap Camera (aplicación desinstalada/descontinuada).",
                    "🟢 100% SEGURO BORRAR: Evita que el servicio fantasma de Snap Camera consuma RAM al iniciar el Mac.",
                )

        return None
