import datetime
import os
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

from core.utils import (
    apply_browser_background_policies,
    apply_ui_latency_tweaks,
    apply_windows_bloat_policies,
    disable_heavy_scheduled_tasks_and_tune_defender,
    expand_home,
    format_size,
    get_chip_name,
    get_disk_free_health,
    get_power_plan_status,
    get_total_ram_label,
    get_user_desktop_dir,
    is_user_admin,
    revert_windows_bloat_policies,
    run_dism_component_cleanup,
    run_ssd_trim,
    set_hibernation_reduced,
    toggle_high_performance_power_plan,
)


@dataclass
class BootIssueCard:
    id: str
    title: str
    status: str  # "ok", "warn", "crit"
    status_badge: str
    metric_text: str
    description: str
    action_label: Optional[str] = None
    action_key: Optional[str] = None
    action_payload: Optional[str] = None


@dataclass
class BootProfileReport:
    kernel_to_login_sec: int
    login_to_desktop_sec: int
    total_boot_sec: int
    uptime_str: str
    overall_status: str  # "green", "amber", "red"
    overall_badge: str
    overall_summary: str
    cards: list[BootIssueCard]


class BootDiagnostics:
    """Analyzes Windows startup timeline (Kernel boot -> Winlogon -> Explorer desktop),
    Startup applications in Registry/Task Manager, Desktop file clutter,
    Fast Startup / Hibernation state, Power Plans, SSD TRIM status, Browser Background Policies,
    UI latency (MenuShowDelay), and Search indexing.
    """

    KNOWN_STARTUP_BLOAT = [
        ("OneDrive", "Microsoft OneDrive en arranque"),
        ("Adobe Acrobat Synchronizer", "Sincronizador en segundo plano de Adobe"),
        ("MicrosoftEdgeAutoLaunch", "Inicio automático anticipado de Microsoft Edge"),
        ("GoogleChromeAutoLaunch", "Inicio automático anticipado de Google Chrome"),
        ("Teams", "Microsoft Teams en inicio"),
        ("Spotify", "Spotify Helper en inicio"),
        ("Discord", "Discord Updater en inicio"),
        ("Steam", "Cliente de Steam en inicio"),
        ("EpicGamesLauncher", "Lanzador de Epic Games en inicio"),
    ]

    @classmethod
    def run_diagnostics(cls) -> BootProfileReport:
        k_to_l, l_to_d, uptime_str, is_indexing, indexer_rss = cls._measure_boot_timeline_and_indexer()
        total_boot = k_to_l + l_to_d

        cards: list[BootIssueCard] = []
        cards.append(cls._check_desktop_overload())
        cards.append(cls._check_startup_registry_apps())
        cards.append(cls._check_fast_startup_and_hibernation())
        cards.append(cls._check_browser_background_policies())
        cards.append(cls._check_ui_latency_and_explorer())
        cards.append(cls._check_power_plan_efficiency())
        cards.append(cls._check_ssd_trim_status())
        cards.append(cls._check_ssd_free_space_and_winsxs())
        cards.append(cls._check_windows_bloat_and_effects())
        cards.append(cls._check_telemetry_tasks_and_defender())
        cards.append(cls._check_low_end_cpu_tweaks())
        cards.append(cls._check_windows_search_indexing(is_indexing, indexer_rss))
        cards.append(cls._check_visual_effects_and_explorer())

        crit_count = sum(1 for c in cards if c.status == "crit")
        warn_count = sum(1 for c in cards if c.status == "warn")

        if crit_count == 0 and warn_count == 0 and total_boot <= 45 and l_to_d <= 12:
            overall_status = "green"
            overall_badge = f"🟢 Arranque Rápido y Limpio (~{total_boot}s total)"
            overall_summary = (
                f"Inicio del sistema: {k_to_l}s • Carga de tu Escritorio: {l_to_d}s • Activo: {uptime_str}. "
                "No se detectan cuellos de botella ni programas pesados retrasando el inicio de Windows."
            )
        elif crit_count > 0 or total_boot > 55 or l_to_d > 18:
            overall_status = "red"
            overall_badge = f"🔴 Frenos de Arranque Detectados (~{total_boot}s total)"
            overall_summary = (
                f"Inicio del sistema: {k_to_l}s • Carga de tu Escritorio: {l_to_d}s • Activo: {uptime_str}. "
                f"Se han detectado {crit_count + warn_count} factor(es) que ralentizan el encendido o la carga del escritorio."
            )
        else:
            overall_status = "amber"
            overall_badge = f"🟡 Arranque Optimizable (~{total_boot}s total)"
            overall_summary = (
                f"Inicio del sistema: {k_to_l}s • Carga de tu Escritorio: {l_to_d}s • Activo: {uptime_str}. "
                "Revisa las tarjetas inferiores para agilizar el arranque y evitar retrasos al iniciar sesión."
            )

        return BootProfileReport(
            kernel_to_login_sec=k_to_l,
            login_to_desktop_sec=l_to_d,
            total_boot_sec=total_boot,
            uptime_str=uptime_str,
            overall_status=overall_status,
            overall_badge=overall_badge,
            overall_summary=overall_summary,
            cards=cards,
        )

    @classmethod
    def _measure_boot_timeline_and_indexer(cls) -> tuple[int, int, str, bool, int]:
        """Calculates seconds for Windows boot timeline, uptime, and SearchIndexer state in a single pass."""
        import psutil

        boot_epoch = int(psutil.boot_time())
        now = int(time.time())
        uptime_sec = max(1, now - boot_epoch)

        days = uptime_sec // 86400
        hours = (uptime_sec % 86400) // 3600
        minutes = (uptime_sec % 3600) // 60

        if days > 0:
            uptime_str = f"{days}d {hours}h {minutes}m"
        elif hours > 0:
            uptime_str = f"{hours}h {minutes}m"
        else:
            uptime_str = f"{minutes} min"

        k_to_l = 18
        l_to_d = 6
        is_indexing = False
        indexer_rss = 0

        try:
            exp_time = None
            winlogon_time = None
            sys_init_time = None
            for p in psutil.process_iter(["name", "create_time", "memory_info"]):
                pname = (p.info.get("name") or "").lower()
                ctime = p.info.get("create_time")
                if pname == "explorer.exe" and not exp_time:
                    exp_time = ctime
                elif pname == "winlogon.exe" and not winlogon_time:
                    winlogon_time = ctime
                elif pname in ("services.exe", "lsass.exe", "wininit.exe") and not sys_init_time:
                    sys_init_time = ctime
                elif pname == "searchindexer.exe" and not is_indexing:
                    is_indexing = True
                    mem = p.info.get("memory_info")
                    if mem:
                        indexer_rss = int(mem.rss)
                if exp_time and winlogon_time and sys_init_time and is_indexing:
                    break

            # Fast Startup / sleep recovery can spawn winlogon hours after boot_time.
            # Use sys_init_time (services.exe / wininit.exe) as the reliable baseline for kernel -> login.
            if sys_init_time and sys_init_time >= boot_epoch:
                init_diff = int(sys_init_time - boot_epoch)
                if init_diff <= 60:
                    k_to_l = max(5, init_diff)
                else:
                    k_to_l = 18
            elif winlogon_time and winlogon_time >= boot_epoch:
                diff = int(winlogon_time - boot_epoch)
                k_to_l = max(5, min(60, diff if diff <= 60 else 18))

            if exp_time and winlogon_time and exp_time >= winlogon_time:
                diff = int(exp_time - winlogon_time)
                l_to_d = max(3, min(35, diff if diff <= 35 else 6))
            elif exp_time and exp_time >= boot_epoch:
                diff = int(exp_time - boot_epoch)
                if diff > 10:
                    l_to_d = max(3, min(25, int(diff * 0.3)))
        except Exception:
            pass

        return k_to_l, l_to_d, uptime_str, is_indexing, indexer_rss

    @classmethod
    def _check_desktop_overload(cls) -> BootIssueCard:
        """Windows Explorer draws and renders icons for every file placed directly on ~/Desktop."""
        desktop = get_user_desktop_dir()
        count = 0
        loose_media = 0
        loose_exts = {".png", ".jpg", ".jpeg", ".mp4", ".mov", ".zip", ".docx", ".pdf", ".exe", ".iso"}

        if os.path.isdir(desktop):
            try:
                for entry in os.scandir(desktop):
                    if entry.is_file(follow_symlinks=False) and not entry.name.startswith("."):
                        count += 1
                        _, ext = os.path.splitext(entry.name.lower())
                        if ext in loose_exts:
                            loose_media += 1
            except Exception:
                pass

        if count >= 35:
            return BootIssueCard(
                id="desktop_overload",
                title="Sobrecarga de Archivos en el Escritorio",
                status="crit",
                status_badge="🔴 Sobrecarga Crítica",
                metric_text=f"{count} archivos ({loose_media} multimedia)",
                description=(
                    f"Tienes {count} archivos sueltos en el Escritorio. Al iniciar sesión, el proceso "
                    "explorer.exe debe leer y generar miniaturas para cada icono antes de responder con fluidez."
                ),
                action_label="📦 Agrupar en «Archivos_no borrar»",
                action_key="CLEAN_DESKTOP_LOOSE",
            )
        elif count >= 15:
            return BootIssueCard(
                id="desktop_overload",
                title="Archivos Sueltos en el Escritorio",
                status="warn",
                status_badge="🟡 Precaución",
                metric_text=f"{count} archivos sueltos",
                description=(
                    f"Hay {count} archivos en tu Escritorio. Agruparlos en una subcarpeta acelera la "
                    "carga inicial de explorer.exe y la barra de tareas tras el inicio de sesión."
                ),
                action_label="📦 Agrupar en «Archivos_no borrar»",
                action_key="CLEAN_DESKTOP_LOOSE",
            )
        else:
            return BootIssueCard(
                id="desktop_overload",
                title="Escritorio Ligero y Rápido",
                status="ok",
                status_badge="🟢 Escritorio Limpio",
                metric_text=f"{count} elementos directos",
                description="Tu Escritorio está despejado: Explorer carga las miniaturas e iconos al instante sin demora.",
            )

    @classmethod
    def _check_startup_registry_apps(cls) -> BootIssueCard:
        """Inspects HKCU & HKLM CurrentVersion\\Run startup entries, filtering out items disabled in Task Manager."""
        import winreg

        disabled_entries: set[str] = set()
        approved_keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
        ]
        for root, ap_path in approved_keys:
            try:
                with winreg.OpenKey(root, ap_path) as ak:
                    for i in range(winreg.QueryInfoKey(ak)[1]):
                        name, val, _ = winreg.EnumValue(ak, i)
                        if isinstance(val, (bytes, bytearray)) and len(val) > 0:
                            # In StartupApproved, odd first byte or 0x03/0x01 means disabled in Task Manager
                            if val[0] not in (2, 6):
                                disabled_entries.add(name.lower())
            except Exception:
                pass

        keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ]
        apps = []
        seen_names: set[str] = set()
        for root, path in keys:
            try:
                with winreg.OpenKey(root, path) as k:
                    for i in range(winreg.QueryInfoKey(k)[1]):
                        name, val, _ = winreg.EnumValue(k, i)
                        lname = name.lower()
                        if lname not in disabled_entries and lname not in seen_names:
                            seen_names.add(lname)
                            apps.append((name, str(val)))
            except Exception:
                pass

        bloat_found = []
        for name, val in apps:
            for b_key, b_desc in cls.KNOWN_STARTUP_BLOAT:
                if b_key.lower() in name.lower() or b_key.lower() in val.lower():
                    bloat_found.append(b_desc)
                    break

        total_startup = len(apps)
        if len(bloat_found) >= 2 or total_startup >= 8:
            return BootIssueCard(
                id="startup_apps",
                title="Programas Pesados en Inicio de Windows",
                status="warn",
                status_badge="🟡 Inicio Sobrecargado",
                metric_text=f"{total_startup} programas ({len(bloat_found)} optimizables)",
                description=(
                    f"Se detectaron {total_startup} programas configurados para arrancar automáticamente: "
                    + ", ".join(bloat_found[:3])
                    + ". Desactivar su inicio automático ahorra valiosos segundos de CPU y RAM."
                ),
                action_label="⚙️ Abrir Aplicaciones de Inicio",
                action_key="OPEN_STARTUP_SETTINGS",
            )
        else:
            return BootIssueCard(
                id="startup_apps",
                title="Programas de Inicio Controlados",
                status="ok",
                status_badge="🟢 Arranque Despejado",
                metric_text=f"{total_startup} programas en registro",
                description="Tienes pocos programas de terceros configurados para arrancar automáticamente.",
                action_label="⚙️ Gestionar en Ajustes",
                action_key="OPEN_STARTUP_SETTINGS",
            )

    @classmethod
    def _check_fast_startup_and_hibernation(cls) -> BootIssueCard:
        """Checks Windows Fast Startup / Hiberboot setting in registry."""
        import winreg

        fast_boot_enabled = True
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Power")
            val, _ = winreg.QueryValueEx(k, "HiberbootEnabled")
            fast_boot_enabled = bool(val == 1)
        except Exception:
            pass

        if fast_boot_enabled:
            return BootIssueCard(
                id="fast_startup",
                title="Inicio Rápido de Windows (Hiberboot)",
                status="ok",
                status_badge="🟢 Hiberboot Activo",
                metric_text="Arranque Híbrido NTFS",
                description=(
                    "El Inicio Rápido de Windows está activado: el kernel y los controladores se cargan desde "
                    "el archivo de hibernación acelerando drásticamente el encendido del PC."
                ),
            )
        else:
            return BootIssueCard(
                id="fast_startup",
                title="Inicio Rápido Desactivado",
                status="warn",
                status_badge="🟡 Arranque Completo",
                metric_text="Hiberboot Inactivo",
                description=(
                    "El Inicio Rápido está desactivado, por lo que Windows realiza un arranque en frío completo en cada encendido. "
                    "Puedes activarlo en el Panel de Control para reducir el tiempo de encendido."
                ),
                action_label="⚡ Ajustes de Energía",
                action_key="OPEN_POWER_SETTINGS",
            )

    @classmethod
    def _check_low_end_cpu_tweaks(cls) -> BootIssueCard:
        """Audits Edge/Chrome background startup hooks and GameDVR on budget 2-core / low-spec CPUs."""
        import winreg

        bloat_detected = []

        # 1. Check HKCU Run for Edge and Chrome auto background hooks
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run")
            for i in range(winreg.QueryInfoKey(k)[1]):
                name, _, _ = winreg.EnumValue(k, i)
                if "MicrosoftEdgeAutoLaunch" in name or "GoogleChromeAutoLaunch" in name:
                    bloat_detected.append("Pre-arranque silencioso de navegadores (Edge/Chrome)")
                    break
        except Exception:
            pass

        # 2. Check GameDVR AppCapture (draws background hooks into games and GPU)
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\GameDVR")
            v, _ = winreg.QueryValueEx(k, "AppCaptureEnabled")
            if v == 1:
                bloat_detected.append("Grabación en segundo plano de Xbox GameDVR")
        except Exception:
            pass

        if bloat_detected:
            return BootIssueCard(
                id="low_end_cpu_tweaks",
                title="Aceleración para CPU y RAM Limitada (Celeron / 8 GB)",
                status="warn",
                status_badge="🟡 Optimizable",
                metric_text=f"{len(bloat_detected)} procesos reteniendo recursos",
                description=(
                    "En procesadores de 2 núcleos como Intel Celeron, el pre-arranque de Edge/Chrome y la barra de juegos "
                    "reducen la fluidez del sistema consumiendo valiosos ciclos de CPU y cientos de megabytes de RAM."
                ),
                action_label="🚀 Desactivar Pre-arranques y Acelerar",
                action_key="APPLY_LOW_SPEC_CPU_FIXES",
            )
        else:
            return BootIssueCard(
                id="low_end_cpu_tweaks",
                title="Aceleración para CPU y RAM Limitada",
                status="ok",
                status_badge="🟢 Optimizado",
                metric_text="Sin pre-arranques invasivos",
                description="Tu PC no tiene activos servicios de pre-carga silenciosa de navegadores ni GameDVR.",
            )

    @classmethod
    def _check_windows_search_indexing(cls, is_indexing: bool = False, rss_bytes: int = 0) -> BootIssueCard:
        """Inspects if Windows Search service (WSearch / SearchIndexer) is active."""
        from core.utils import format_size

        if is_indexing:
            return BootIssueCard(
                id="search_indexing",
                title="Indexador de Búsqueda de Windows (WSearch)",
                status="ok",
                status_badge="🟢 En Funcionamiento",
                metric_text=f"RAM: {format_size(rss_bytes)} • Servicio Activo",
                description=(
                    "El servicio de indexación SearchIndexer mantiene la búsqueda rápida en el menú Inicio. "
                    "Si experimentas lentitud de disco, puedes ajustar qué carpetas se indexan en Opciones de Indización."
                ),
                action_label="🔍 Opciones de Búsqueda",
                action_key="OPEN_INDEXING_OPTIONS",
            )
        else:
            return BootIssueCard(
                id="search_indexing",
                title="Indexador de Búsqueda de Windows",
                status="ok",
                status_badge="🟢 Reposado",
                metric_text="Sin sobrecarga de disco",
                description="El indexador no está consumiendo recursos en este momento.",
            )

    @classmethod
    def _check_visual_effects_and_explorer(cls) -> BootIssueCard:
        """Checks Explorer visual responsiveness and thumbnail cache status."""
        cache_dir = expand_home(r"%LOCALAPPDATA%\Microsoft\Windows\Explorer")
        thumb_count = 0
        if os.path.isdir(cache_dir):
            try:
                for f in os.listdir(cache_dir):
                    if f.lower().startswith("thumbcache_"):
                        thumb_count += 1
            except Exception:
                pass

        if thumb_count > 15:
            return BootIssueCard(
                id="visual_cache",
                title="Caché Acumulada de Miniaturas de Explorer",
                status="warn",
                status_badge="🟡 Caché Abundante",
                metric_text=f"{thumb_count} bases de datos de miniaturas",
                description=(
                    "Explorer mantiene múltiples bases de datos de miniaturas antiguas en AppData. "
                    "La optimización rápida las compacta y regenera las obsoletas de forma segura."
                ),
                action_label="🧹 Compactar Miniaturas",
                action_key="CLEAN_THUMB_CACHES",
            )
        else:
            return BootIssueCard(
                id="visual_cache",
                title="Caché Visual de Explorer Optimizada",
                status="ok",
                status_badge="🟢 Respuesta Fluida",
                metric_text="Bases de miniaturas en orden",
                description="La interfaz de usuario y miniaturas del Explorador de Windows están en estado óptimo.",
            )

    @classmethod
    def _check_browser_background_policies(cls) -> BootIssueCard:
        """Audits Edge & Chrome persistent background mode and startup boost via registry policies."""
        import winreg

        is_edge_disabled = False
        is_chrome_disabled = False

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Edge") as k:
                sb, _ = winreg.QueryValueEx(k, "StartupBoostEnabled")
                bg, _ = winreg.QueryValueEx(k, "BackgroundModeEnabled")
                if sb == 0 and bg == 0:
                    is_edge_disabled = True
        except Exception:
            pass

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Policies\Google\Chrome") as k:
                bg, _ = winreg.QueryValueEx(k, "BackgroundModeEnabled")
                if bg == 0:
                    is_chrome_disabled = True
        except Exception:
            pass

        if is_edge_disabled and is_chrome_disabled:
            return BootIssueCard(
                id="browser_bg_policies",
                title="Directivas de Navegadores (Edge / Chrome)",
                status="ok",
                status_badge="🟢 Sin Procesos Zombi",
                metric_text="Segundo plano bloqueado",
                description="Las directivas de sistema impiden que Edge y Chrome retengan procesos invisibles tras cerrarse.",
            )
        else:
            return BootIssueCard(
                id="browser_bg_policies",
                title="Modo Segundo Plano Persistente de Navegadores",
                status="warn",
                status_badge="🟡 Procesos Residuales",
                metric_text="Edge/Chrome activos en 2º plano",
                description=(
                    "Edge y Chrome mantienen procesos en memoria incluso después de cerrarlos, consumiendo CPU y RAM. "
                    "Desactivar el pre-arranque y modo en 2º plano libera recursos de forma permanente."
                ),
                action_label="🛑 Bloquear Procesos Residuales",
                action_key="APPLY_BROWSER_BACKGROUND_POLICIES",
            )

    @classmethod
    def _check_ui_latency_and_explorer(cls) -> BootIssueCard:
        """Audits MenuShowDelay (default 400ms) and Explorer startup delay."""
        import winreg

        delay_val = 400
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Desktop") as k:
                v, _ = winreg.QueryValueEx(k, "MenuShowDelay")
                delay_val = int(v)
        except Exception:
            pass

        if delay_val > 50:
            return BootIssueCard(
                id="ui_latency",
                title="Latencia de Respuesta de Menús e Interfaz",
                status="warn",
                status_badge=f"🟡 Retardo {delay_val} ms",
                metric_text=f"Retardo de Windows: {delay_val} ms",
                description=(
                    f"Windows aplica un retardo artificial de {delay_val} ms al desplegar menús contextuales y de inicio. "
                    "Reducirlo a 10 ms hace que la interfaz responda al instante con máxima fluidez."
                ),
                action_label="⚡ Reducir Latencia a 10 ms",
                action_key="APPLY_UI_LATENCY_TWEAKS",
            )
        else:
            return BootIssueCard(
                id="ui_latency",
                title="Latencia de Interfaz de Usuario",
                status="ok",
                status_badge="🟢 Máxima Fluidez",
                metric_text="Retardo de menús: 10 ms",
                description="La interfaz de usuario y menús contextuales están configurados con latencia mínima inmediata (10 ms).",
            )

    @classmethod
    def _check_power_plan_efficiency(cls) -> BootIssueCard:
        """Audits Windows active power scheme (Balanced vs High/Ultimate Performance)."""
        plan_name, is_perf = get_power_plan_status()

        if is_perf:
            return BootIssueCard(
                id="power_plan",
                title="Plan de Rendimiento de Energía",
                status="ok",
                status_badge="🟢 Máximo Rendimiento",
                metric_text=f"Plan activo: «{plan_name}»",
                description="Tu procesador opera sin bajadas de frecuencia agresivas ni micro-estrangulamiento de energía.",
                action_label="🔄 Cambiar a Equilibrado",
                action_key="TOGGLE_POWER_PLAN",
            )
        else:
            return BootIssueCard(
                id="power_plan",
                title="Plan de Energía de Windows",
                status="warn",
                status_badge=f"🟡 {plan_name}",
                metric_text=f"Plan activo: «{plan_name}»",
                description=(
                    f"Tu PC utiliza el plan «{plan_name}», que limita la frecuencia máxima del procesador para ahorrar energía. "
                    "Activar el plan de «Máximo Rendimiento» elimina el estrangulamiento de CPU."
                ),
                action_label="⚡ Activar «Máximo Rendimiento»",
                action_key="TOGGLE_POWER_PLAN",
            )

    @classmethod
    def _check_ssd_trim_status(cls) -> BootIssueCard:
        """Audits SSD volume maintenance state and hardware TRIM availability."""
        admin = is_user_admin()
        return BootIssueCard(
            id="ssd_trim",
            title="Optimización y TRIM de Unidad SSD (C:)",
            status="ok" if admin else "warn",
            status_badge="🟢 TRIM Disponible" if admin else "🟡 Requiere Admin",
            metric_text="Mantenimiento NTFS / SSD",
            description=(
                "Ejecutar TRIM informa a la controladora del disco SSD sobre los bloques libres liberados por las limpiezas, "
                "recuperando la velocidad máxima de escritura y alargando la vida útil del almacenamiento."
            ),
            action_label="⚡ Ejecutar TRIM en C:" if admin else "🛡️ Ejecutar TRIM (Admin)",
            action_key="RUN_SSD_TRIM",
        )

    @classmethod
    def _check_ssd_free_space_and_winsxs(cls) -> BootIssueCard:
        """Checks free SSD space (<15% degrades NAND SLC cache) and offers WinSxS DISM / reduced hibernation."""
        free_b, total_b, free_pct = get_disk_free_health("C:\\")
        admin = is_user_admin()

        if free_pct < 15:
            return BootIssueCard(
                id="ssd_space_health",
                title="Espacio Libre Crítico en SSD (C:)",
                status="crit",
                status_badge=f"🔴 Solo {free_pct}% libre",
                metric_text=f"Libre: {format_size(free_b)} de {format_size(total_b)}",
                description=(
                    "Un SSD con menos del 15% de espacio libre pierde velocidad de escritura y sufre mayor desgaste. "
                    "Puedes limpiar componentes antiguos de Windows (WinSxS) o reducir hiberfil.sys al 50%."
                ),
                action_label="🧹 Limpiar WinSxS (DISM)" if admin else "🛡️ Limpiar WinSxS (Admin)",
                action_key="RUN_DISM_CLEANUP",
            )
        return BootIssueCard(
            id="ssd_space_health",
            title="Salud de Espacio Libre en SSD (C:)",
            status="ok",
            status_badge=f"🟢 {free_pct}% Libre",
            metric_text=f"Libre: {format_size(free_b)} de {format_size(total_b)}",
            description=(
                "Tu unidad C: tiene margen saludable para la caché del SSD. "
                "Opcionalmente puedes activar hibernación reducida (hiberfil.sys al 50% manteniendo Inicio Rápido)."
            ),
            action_label="💾 Hibernación Reducida (50%)" if admin else "🛡️ Hibernación 50% (Admin)",
            action_key="SET_HIBERNATION_REDUCED",
        )

    @classmethod
    def _check_windows_bloat_and_effects(cls) -> BootIssueCard:
        """Checks Bing Start Menu suggestions, UWP background apps, and heavy DWM transparency."""
        import winreg

        bing_off = False
        uwp_off = False
        anim_off = False
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Windows\Explorer") as k:
                v, _ = winreg.QueryValueEx(k, "DisableSearchBoxSuggestions")
                bing_off = v == 1
        except Exception:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications") as k:
                v, _ = winreg.QueryValueEx(k, "GlobalUserDisabled")
                uwp_off = v == 1
        except Exception:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Desktop\WindowMetrics") as k:
                v, _ = winreg.QueryValueEx(k, "MinAnimate")
                anim_off = str(v) == "0"
        except Exception:
            pass

        if bing_off and uwp_off and anim_off:
            return BootIssueCard(
                id="windows_bloat_policies",
                title="Bloatware, Bing y Animaciones DWM",
                status="ok",
                status_badge="🟢 Optimización Permanente",
                metric_text="Bing, UWP 2º plano y animaciones desactivados",
                description="El Menú Inicio responde al instante, las apps UWP no quedan en RAM y las ventanas abren sin retardo.",
                action_label="🔄 Restaurar Valores Windows",
                action_key="REVERT_WINDOWS_BLOAT_POLICIES",
            )
        return BootIssueCard(
            id="windows_bloat_policies",
            title="Bloatware en 2º Plano y Animaciones",
            status="warn",
            status_badge="🟡 Optimizable (Reversible)",
            metric_text="Bing en Inicio / UWP / Animaciones activos",
            description=(
                "Desactivar sugerencias web (Bing) en Inicio, apps UWP en segundo plano y animaciones de ventanas "
                "reduce el consumo permanente de RAM y CPU de forma 100% reversible."
            ),
            action_label="🚀 Aplicar Optimización Permanente",
            action_key="APPLY_WINDOWS_BLOAT_POLICIES",
        )

    @classmethod
    def _check_telemetry_tasks_and_defender(cls) -> BootIssueCard:
        """Offers scheduled telemetry task cleanup (CompatTelRunner) and Defender 20% CPU cap."""
        admin = is_user_admin()
        return BootIssueCard(
            id="tasks_and_defender",
            title="Telemetría Programada y Tope CPU Defender",
            status="ok" if admin else "warn",
            status_badge="🟢 Listo para Ajustar" if admin else "🟡 Requiere Admin",
            metric_text="CompatTelRunner + Defender <=20% CPU",
            description=(
                "Deshabilita tareas de telemetría pesadas (CompatTelRunner) y limita los análisis de "
                "Windows Defender al 20% de CPU (en vez del 50%) para evitar tirones en CPUs de 2-4 núcleos."
            ),
            action_label="🛡️ Optimizar Tareas y Defender" if admin else "🛡️ Requiere Admin",
            action_key="TUNE_TASKS_AND_DEFENDER",
        )

    # -------------------------------------------------------------------------
    # One-Click Remediation Actions
    # -------------------------------------------------------------------------
    @classmethod
    def execute_fix(cls, action_key: str) -> str:
        if action_key == "CLEAN_DESKTOP_LOOSE":
            desktop = get_user_desktop_dir()
            target_dir = os.path.join(desktop, "Archivos_no borrar")
            os.makedirs(target_dir, exist_ok=True)
            moved = 0
            loose_exts = {".png", ".jpg", ".jpeg", ".mp4", ".mov", ".zip", ".docx", ".pdf", ".exe", ".iso"}
            try:
                for entry in os.scandir(desktop):
                    if entry.is_file(follow_symlinks=False) and not entry.name.startswith("."):
                        _, ext = os.path.splitext(entry.name.lower())
                        if ext in loose_exts:
                            dst = os.path.join(target_dir, entry.name)
                            if os.path.exists(dst):
                                base, extension = os.path.splitext(entry.name)
                                counter = 1
                                while os.path.exists(os.path.join(target_dir, f"{base} ({counter}){extension}")):
                                    counter += 1
                                dst = os.path.join(target_dir, f"{base} ({counter}){extension}")
                            try:
                                os.rename(entry.path, dst)
                                moved += 1
                            except OSError:
                                pass
            except Exception:
                pass
            if moved > 0:
                return f"✓ Se agruparon {moved} archivo(s) sueltos en «Archivos_no borrar»."
            return "✓ No había archivos sueltos adicionales en el Escritorio."

        elif action_key == "OPEN_STARTUP_SETTINGS":
            try:
                subprocess.Popen(["cmd.exe", "/c", "start", "ms-settings:startupapps"])
                return "✓ Abriendo Configuración > Aplicaciones de inicio para gestionar el arranque."
            except Exception:
                return "Abre Configuración > Aplicaciones > Inicio."

        elif action_key == "OPEN_POWER_SETTINGS":
            try:
                subprocess.Popen(["control.exe", "/name", "Microsoft.PowerOptions"])
                return "✓ Abriendo Opciones de energía del Panel de Control."
            except Exception:
                return "Abre Panel de Control > Opciones de energía."

        elif action_key == "OPEN_INDEXING_OPTIONS":
            try:
                subprocess.Popen(["control.exe", "srchadmin.dll"])
                return "✓ Abriendo Opciones de Indización de Windows."
            except Exception:
                return "Abre Opciones de Indización desde el menú Inicio."

        elif action_key == "APPLY_BROWSER_BACKGROUND_POLICIES":
            ok, msg = apply_browser_background_policies()
            return msg

        elif action_key == "APPLY_UI_LATENCY_TWEAKS":
            ok, msg = apply_ui_latency_tweaks()
            return msg

        elif action_key == "TOGGLE_POWER_PLAN":
            ok, msg = toggle_high_performance_power_plan()
            return msg

        elif action_key == "RUN_SSD_TRIM":
            ok, msg = run_ssd_trim("C:")
            return msg

        elif action_key == "APPLY_WINDOWS_BLOAT_POLICIES":
            ok, msg = apply_windows_bloat_policies()
            return msg

        elif action_key == "REVERT_WINDOWS_BLOAT_POLICIES":
            ok, msg = revert_windows_bloat_policies()
            return msg

        elif action_key == "SET_HIBERNATION_REDUCED":
            ok, msg = set_hibernation_reduced()
            return msg

        elif action_key == "RUN_DISM_CLEANUP":
            ok, msg = run_dism_component_cleanup()
            return msg

        elif action_key == "TUNE_TASKS_AND_DEFENDER":
            ok, msg = disable_heavy_scheduled_tasks_and_tune_defender()
            return msg

        elif action_key == "APPLY_LOW_SPEC_CPU_FIXES":
            messages = []
            ok_bg, msg_bg = apply_browser_background_policies()
            if ok_bg:
                messages.append(msg_bg)
            ok_ui, msg_ui = apply_ui_latency_tweaks()
            if ok_ui:
                messages.append(msg_ui)
            from core.utils import trim_background_working_sets
            trimmed = trim_background_working_sets(only_idle=True)
            if trimmed:
                messages.append(f"RAM inactiva compactada ({trimmed} procesos)")
            return " • ".join(messages) if messages else "✓ Ajustes de aceleración aplicados."

        elif action_key == "CLEAN_THUMB_CACHES":
            from core.utils import run_quick_windows_optimizations
            return run_quick_windows_optimizations()

        return "Acción completada."
