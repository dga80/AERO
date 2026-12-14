from collections import deque
from datetime import datetime
import queue
import threading
from tkinter import filedialog
from typing import Optional
import customtkinter as ctk

from core.boot_diagnostics import BootDiagnostics, BootProfileReport
from core.cleaner import CleanResult, SafeCleaner
from core.models import ModuleType, SafetyLevel, ScanItem, ScanSummary
from core.ram_optimizer import AppRamGroup, RamHealthSnapshot, RamOptimizer
from core.scanner import SystemDataScanner
from core.security_scanner import (
    SecurityEngineStatus,
    SecurityScanReport,
    ThreatFinding,
    get_engine_status,
    ignore_finding_path,
    install_clamav_with_brew,
    run_security_scan,
    trash_threat_file,
    update_virus_database,
)
from core.utils import (
    DiskUsageInfo,
    add_excluded_path,
    check_full_disk_access,
    empty_macos_trash,
    format_size,
    get_apfs_disk_usage,
    get_chip_name,
    get_macos_trash_size,
    get_total_ram_label,
    open_macos_trash,
    purge_time_machine_snapshots,
    revert_macos_optimizations,
    run_quick_macos_optimizations,
)
from ui.dialogs import ConfirmEmptyTrashDialog, ConfirmTrashDialog, HistoryAndExclusionsDialog
from ui.theme import (
    COLOR_ACCENT_BLUE,
    COLOR_ACCENT_BLUE_HOVER,
    COLOR_BG_CARD,
    COLOR_BG_CARD_HOVER,
    COLOR_BG_MAIN,
    COLOR_BG_SIDEBAR,
    COLOR_BORDER,
    COLOR_DANGER_RED,
    COLOR_DANGER_RED_HOVER,
    COLOR_DISABLED_BTN_BG,
    COLOR_DISABLED_BTN_TEXT,
    COLOR_SUCCESS_GREEN,
    COLOR_TEXT_PRIMARY,
    COLOR_TEXT_SECONDARY,
    COLOR_WARNING_AMBER,
)
from ui.views.boot_view import render_optimization_banner
from ui.views.cleaner_view import render_cleaner_items_view
from ui.views.ram_view import render_ram_monitor_view
from ui.views.security_view import render_security_view


class AeroSystemCleanerApp(ctk.CTk):
    """Main CustomTkinter application window for macOS System Data analysis, cleaning & live telemetry."""

    def __init__(self) -> None:
        super().__init__()

        ctk.set_appearance_mode("Dark")
        ctk.set_default_color_theme("blue")

        self.chip_name = get_chip_name()
        self.ram_label = get_total_ram_label()

        self.title(f"AERO — Limpiador APFS, Telemetría y Seguridad ({self.chip_name})")
        self.geometry("1210x810")
        self.minsize(1060, 700)
        self.configure(fg_color=COLOR_BG_MAIN)

        # Core State
        self.scanner = SystemDataScanner()
        self.ui_queue: queue.Queue = queue.Queue()
        self.is_busy = False
        self.is_scanning = False
        self.ram_refresh_in_flight = False

        self.all_items: list[ScanItem] = []
        self.tm_snapshots: list[str] = []
        self.trash_bytes: int = 0
        self.has_full_disk_access: bool = True
        self.disk_usage: DiskUsageInfo = get_apfs_disk_usage("/")

        # Telemetry & Sparkline History (last 30 samples)
        self.ram_health: Optional[RamHealthSnapshot] = None
        self.ram_groups: list[AppRamGroup] = []
        self.ram_live_var = ctk.BooleanVar(value=True)
        self.ram_history: deque[float] = deque(maxlen=30)
        self.cpu_history: deque[float] = deque(maxlen=30)
        self.gpu_history: deque[float] = deque(maxlen=30)

        # Boot & Security State
        self.boot_report: Optional[BootProfileReport] = None
        self.security_status: Optional[SecurityEngineStatus] = None
        self.security_report: Optional[SecurityScanReport] = None
        self.security_busy: bool = False
        self.security_cancel_event: Optional[threading.Event] = None

        # Filtering, Search, Sorting & Pagination State
        self.active_filter: ModuleType = ModuleType.ALL
        self.search_query_var = ctk.StringVar(value="")
        self.safety_filter_var = ctk.StringVar(value="Todos")
        self.sort_mode_var = ctk.StringVar(value="Mayor tamaño")
        self.display_limit: int = 200

        self.checkbox_vars: dict[str, ctk.BooleanVar] = {}
        self.nav_buttons: dict[ModuleType, ctk.CTkButton] = {}
        self.nav_badges: dict[ModuleType, ctk.CTkLabel] = {}

        self._build_layout()
        self._poll_ui_queue()
        self._schedule_ram_live_tick()

        # Load initial Trash, TCC, RAM, Boot & Security Status asynchronously (never blocks UI thread)
        self._refresh_trash_and_disk_async()
        self.refresh_ram_data_async(render_when_done=False)
        self.refresh_boot_diagnostics_async(render_when_done=False)
        self._refresh_security_status_async(render_when_done=False)

    # -------------------------------------------------------------------------
    # Layout Construction
    # -------------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=0, minsize=310)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_main_panel()

    def _build_sidebar(self) -> None:
        self.sidebar = ctk.CTkFrame(
            self,
            fg_color=COLOR_BG_SIDEBAR,
            corner_radius=0,
            width=310,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        header_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        header_frame.pack(fill="x", padx=18, pady=(14, 6))

        ctk.CTkLabel(
            header_frame,
            text="AERO macOS",
            font=ctk.CTkFont(family="SF Pro Display", size=22, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x")

        ctk.CTkLabel(
            header_frame,
            text=f"APFS • Turbo RAM • Antivirus ({self.chip_name})",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", pady=(1, 0))

        # Total Detected + APFS Disk Free Summary Card
        summary_card = ctk.CTkFrame(
            self.sidebar,
            fg_color=COLOR_BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        summary_card.pack(fill="x", padx=14, pady=(2, 6))

        ctk.CTkLabel(
            summary_card,
            text="TOTAL DETECTADO (FÍSICO APFS)",
            font=ctk.CTkFont(family="SF Pro Text", size=10, weight="bold"),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(8, 0))

        self.total_gb_label = ctk.CTkLabel(
            summary_card,
            text="0.00 GB",
            font=ctk.CTkFont(family="SF Pro Display", size=24, weight="bold"),
            text_color=COLOR_ACCENT_BLUE,
            anchor="w",
        )
        self.total_gb_label.pack(fill="x", padx=14)

        self.safe_reclaim_label = ctk.CTkLabel(
            summary_card,
            text="🟢 100% Seguro limpiar: 0 B",
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            text_color=COLOR_SUCCESS_GREEN,
            anchor="w",
        )
        self.safe_reclaim_label.pack(fill="x", padx=14, pady=(1, 0))

        self.selected_summary_label = ctk.CTkLabel(
            summary_card,
            text="Marcado ahora: 0 B (0 elem.)",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        )
        self.selected_summary_label.pack(fill="x", padx=14, pady=(0, 6))

        # APFS Container Usage Bar
        self.disk_usage_bar = ctk.CTkProgressBar(
            summary_card,
            height=5,
            corner_radius=3,
            progress_color=COLOR_ACCENT_BLUE,
            fg_color="#16161A",
        )
        self.disk_usage_bar.pack(fill="x", padx=14, pady=(2, 3))
        self.disk_usage_bar.set(self.disk_usage.used_ratio)

        self.disk_usage_label = ctk.CTkLabel(
            summary_card,
            text=self._format_disk_usage_text(self.disk_usage),
            font=ctk.CTkFont(family="SF Pro Text", size=10),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        )
        self.disk_usage_label.pack(fill="x", padx=14, pady=(0, 8))

        # Module Filters Section
        ctk.CTkLabel(
            self.sidebar,
            text="MÓDULOS Y RENDIMIENTO",
            font=ctk.CTkFont(family="SF Pro Text", size=10, weight="bold"),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", padx=18, pady=(2, 2))

        modules_meta = [
            (ModuleType.ALL, "✨ Todos los Resultados"),
            (ModuleType.CACHES_LOGS, "🧹 1. Cachés y Registros"),
            (ModuleType.DEV_JUNK, "💻 2. Desarrollo e IA"),
            (ModuleType.APP_REMNANTS, "📦 3. Restos de Apps"),
            (ModuleType.DOWNLOADS_TM, "📥 4. Descargas y Time Machine"),
            (ModuleType.OPTIMIZATION, "⚡ 5. Arranque y Optimización"),
            (ModuleType.RAM_MONITOR, "🚀 6. Monitor RAM, CPU y GPU"),
            (ModuleType.SECURITY, "🛡️ 7. Escáner Antivirus"),
        ]

        for mod, title in modules_meta:
            row_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
            row_frame.pack(fill="x", padx=12, pady=1)

            is_ram = mod == ModuleType.RAM_MONITOR
            btn = ctk.CTkButton(
                row_frame,
                text=title,
                anchor="w",
                height=29,
                corner_radius=8,
                font=ctk.CTkFont(
                    family="SF Pro Text",
                    size=12,
                    weight="bold" if is_ram else "normal",
                ),
                fg_color=COLOR_ACCENT_BLUE if mod == ModuleType.ALL else "transparent",
                hover_color=COLOR_BG_CARD_HOVER,
                text_color=COLOR_SUCCESS_GREEN if is_ram else COLOR_TEXT_PRIMARY,
                command=lambda m=mod: self._set_module_filter(m),
            )
            btn.pack(side="left", fill="x", expand=True)

            badge = ctk.CTkLabel(
                row_frame,
                text=self.ram_label if is_ram else "0 B",
                font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
                text_color=COLOR_SUCCESS_GREEN if is_ram else COLOR_TEXT_SECONDARY,
                width=64,
                anchor="e",
            )
            badge.pack(side="right", padx=(4, 4))

            self.nav_buttons[mod] = btn
            self.nav_badges[mod] = badge

        # History & Exclusions Manager Button
        ctk.CTkButton(
            self.sidebar,
            text="📜 Historial, Exclusiones y Revertir",
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            fg_color=COLOR_BG_CARD,
            hover_color=COLOR_BG_CARD_HOVER,
            text_color=COLOR_TEXT_PRIMARY,
            border_width=1,
            border_color=COLOR_BORDER,
            height=29,
            corner_radius=8,
            command=self.open_history_and_exclusions,
        ).pack(fill="x", padx=14, pady=(6, 4))

        # macOS Trash Card (~/.Trash)
        self.trash_card = ctk.CTkFrame(
            self.sidebar,
            fg_color=COLOR_BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        self.trash_card.pack(fill="x", padx=14, pady=(2, 4))

        trash_top = ctk.CTkFrame(self.trash_card, fg_color="transparent")
        trash_top.pack(fill="x", padx=12, pady=(6, 2))

        ctk.CTkLabel(
            trash_top,
            text="🗑️ Papelera del Mac",
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(side="left")

        self.trash_size_label = ctk.CTkLabel(
            trash_top,
            text="...",
            font=ctk.CTkFont(family="SF Pro Display", size=13, weight="bold"),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="e",
        )
        self.trash_size_label.pack(side="right")

        trash_btns = ctk.CTkFrame(self.trash_card, fg_color="transparent")
        trash_btns.pack(fill="x", padx=12, pady=(2, 7))

        ctk.CTkButton(
            trash_btns,
            text="Ver Papelera",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            fg_color="#32323A",
            hover_color="#42424E",
            text_color=COLOR_TEXT_PRIMARY,
            height=26,
            width=105,
            corner_radius=6,
            command=open_macos_trash,
        ).pack(side="left")

        self.empty_trash_btn = ctk.CTkButton(
            trash_btns,
            text="Vaciar Papelera",
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            fg_color=COLOR_DISABLED_BTN_BG,
            hover_color=COLOR_DANGER_RED_HOVER,
            text_color="#FFFFFF",
            text_color_disabled=COLOR_DISABLED_BTN_TEXT,
            height=26,
            width=135,
            corner_radius=6,
            state="disabled",
            command=self._prompt_empty_macos_trash,
        )
        self.empty_trash_btn.pack(side="right")

        # Time Machine Local Snapshots Card
        self.tm_card = ctk.CTkFrame(
            self.sidebar,
            fg_color=COLOR_BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        self.tm_card.pack(fill="x", side="bottom", padx=14, pady=8)

        ctk.CTkLabel(
            self.tm_card,
            text="⏱ Instantáneas Time Machine",
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(5, 1))

        self.tm_status_label = ctk.CTkLabel(
            self.tm_card,
            text="Analiza para detectar instantáneas locales en `/`.",
            font=ctk.CTkFont(family="SF Pro Text", size=10),
            text_color=COLOR_TEXT_SECONDARY,
            justify="left",
            wraplength=250,
            anchor="w",
        )
        self.tm_status_label.pack(fill="x", padx=12, pady=(0, 5))

    def _build_main_panel(self) -> None:
        self.main_panel = ctk.CTkFrame(self, fg_color=COLOR_BG_MAIN, corner_radius=0)
        self.main_panel.grid(row=0, column=1, sticky="nsew")
        self.main_panel.grid_rowconfigure(3, weight=1)
        self.main_panel.grid_columnconfigure(0, weight=1)

        # Row 0: Top Action Bar
        top_bar = ctk.CTkFrame(
            self.main_panel,
            fg_color=COLOR_BG_SIDEBAR,
            corner_radius=12,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        top_bar.grid(row=0, column=0, sticky="ew", padx=20, pady=(18, 8))

        self.scan_btn = ctk.CTkButton(
            top_bar,
            text="🔍 Analizar Datos del Sistema",
            font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
            fg_color=COLOR_ACCENT_BLUE,
            hover_color=COLOR_ACCENT_BLUE_HOVER,
            text_color="#FFFFFF",
            height=38,
            corner_radius=8,
            width=225,
            command=self._on_scan_or_stop_clicked,
        )
        self.scan_btn.pack(side="left", padx=(14, 10), pady=11)

        self.select_safe_btn = ctk.CTkButton(
            top_bar,
            text="✅ Autoseleccionar Seguros",
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color="#1F3D2B",
            hover_color="#28523A",
            text_color=COLOR_SUCCESS_GREEN,
            text_color_disabled=COLOR_DISABLED_BTN_TEXT,
            height=38,
            corner_radius=8,
            width=205,
            command=self._select_safe_items,
            state="disabled",
        )
        self.select_safe_btn.pack(side="left", padx=(0, 8), pady=11)

        self.clear_sel_btn = ctk.CTkButton(
            top_bar,
            text="Desmarcar Todo",
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            fg_color="#2E2E36",
            hover_color="#3A3A44",
            text_color=COLOR_TEXT_PRIMARY,
            text_color_disabled=COLOR_DISABLED_BTN_TEXT,
            height=38,
            corner_radius=8,
            width=120,
            command=self._deselect_all,
            state="disabled",
        )
        self.clear_sel_btn.pack(side="left", pady=11)

        self.trash_btn = ctk.CTkButton(
            top_bar,
            text="🗑️ Mover a la Papelera (0)",
            font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
            fg_color=COLOR_DISABLED_BTN_BG,
            hover_color=COLOR_DANGER_RED_HOVER,
            text_color="#FFFFFF",
            text_color_disabled=COLOR_DISABLED_BTN_TEXT,
            height=38,
            corner_radius=8,
            width=225,
            command=self._prompt_clean_selected,
            state="disabled",
        )
        self.trash_btn.pack(side="right", padx=14, pady=11)

        # Row 1: Status & Progress Bar Row
        status_frame = ctk.CTkFrame(self.main_panel, fg_color="transparent")
        status_frame.grid(row=1, column=0, sticky="ew", padx=22, pady=(0, 6))
        status_frame.grid_columnconfigure(0, weight=1)

        self.status_label = ctk.CTkLabel(
            status_frame,
            text="Listo. Analiza el disco o consulta la telemetría en vivo en el menú lateral.",
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        )
        self.status_label.grid(row=0, column=0, sticky="w")

        self.count_label = ctk.CTkLabel(
            status_frame,
            text="0 elementos mostrados",
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="e",
        )
        self.count_label.grid(row=0, column=1, sticky="e")

        self.progress_bar = ctk.CTkProgressBar(
            status_frame,
            height=6,
            corner_radius=3,
            progress_color=COLOR_ACCENT_BLUE,
        )
        self.progress_bar.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        self.progress_bar.set(0)

        # Row 2: Persistent Search, Safety Filter & Sort Bar (preserves focus while typing!)
        self.filter_toolbar = ctk.CTkFrame(
            self.main_panel,
            fg_color=COLOR_BG_SIDEBAR,
            corner_radius=10,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        self.filter_toolbar.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 8))

        self.search_entry = ctk.CTkEntry(
            self.filter_toolbar,
            textvariable=self.search_query_var,
            placeholder_text="🔍 Filtrar por nombre, ruta o categoría...",
            height=30,
            border_color=COLOR_BORDER,
            fg_color=COLOR_BG_CARD,
            font=ctk.CTkFont(family="SF Pro Text", size=12),
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(10, 8), pady=7)
        self.search_entry.bind("<KeyRelease>", lambda _e: self._on_filter_criteria_changed())

        self.safety_seg = ctk.CTkSegmentedButton(
            self.filter_toolbar,
            values=["Todos", "Seguros", "Revisar"],
            variable=self.safety_filter_var,
            height=30,
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            selected_color=COLOR_ACCENT_BLUE,
            selected_hover_color=COLOR_ACCENT_BLUE_HOVER,
            command=lambda _v: self._on_filter_criteria_changed(),
        )
        self.safety_seg.pack(side="left", padx=(0, 8), pady=7)

        self.sort_menu = ctk.CTkOptionMenu(
            self.filter_toolbar,
            values=["Mayor tamaño", "Más antiguos"],
            variable=self.sort_mode_var,
            width=140,
            height=30,
            fg_color=COLOR_BG_CARD,
            button_color="#32323A",
            button_hover_color="#42424E",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            command=lambda _v: self._on_filter_criteria_changed(),
        )
        self.sort_menu.pack(side="right", padx=(0, 10), pady=7)

        # Row 3: Scrollable Results List
        self.results_scroll = ctk.CTkScrollableFrame(
            self.main_panel,
            fg_color=COLOR_BG_SIDEBAR,
            corner_radius=12,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        self.results_scroll.grid(row=3, column=0, sticky="nsew", padx=20, pady=(0, 18))
        self.results_scroll.grid_columnconfigure(0, weight=1)

        self.render_results_list()

    @staticmethod
    def _format_disk_usage_text(du: DiskUsageInfo) -> str:
        if du.total_bytes <= 0:
            return "Disco APFS: Calculando..."
        return (
            f"Disco APFS: {format_size(du.free_bytes, decimal=True)} libres "
            f"de {format_size(du.total_bytes, decimal=True)}"
        )

    def _refresh_trash_and_disk_async(self) -> None:
        """Reads Trash size, APFS disk space, and TCC access asynchronously on a worker thread."""
        def worker() -> None:
            t_bytes = get_macos_trash_size()
            d_info = get_apfs_disk_usage("/")
            fda = check_full_disk_access()
            self.ui_queue.put(("TRASH_DISK_READY", (t_bytes, d_info, fda)))

        threading.Thread(target=worker, daemon=True).start()

    # -------------------------------------------------------------------------
    # Threading, Live Telemetry Timer & Asynchronous Queue Communication
    # -------------------------------------------------------------------------
    def _schedule_ram_live_tick(self) -> None:
        if (
            self.ram_live_var.get()
            and self.active_filter == ModuleType.RAM_MONITOR
            and not self.ram_refresh_in_flight
        ):
            self.refresh_ram_data_async(render_when_done=True, silent=True)
        self.after(3000, self._schedule_ram_live_tick)

    def on_toggle_ram_live(self) -> None:
        if self.ram_live_var.get():
            self.refresh_ram_data_async(render_when_done=True, silent=True)

    def _poll_ui_queue(self) -> None:
        try:
            while True:
                msg_type, payload = self.ui_queue.get_nowait()
                if msg_type == "PROGRESS":
                    text, val = payload
                    self.status_label.configure(text=text)
                    self.progress_bar.set(val)
                elif msg_type == "TRASH_DISK_READY":
                    t_bytes, d_info, fda = payload
                    self.has_full_disk_access = fda
                    self.disk_usage = d_info
                    self.disk_usage_bar.set(d_info.used_ratio)
                    self.disk_usage_label.configure(text=self._format_disk_usage_text(d_info))
                    self._update_trash_card_ui(t_bytes)
                elif msg_type == "SCAN_DONE":
                    self._on_scan_complete(payload)
                elif msg_type == "CLEAN_DONE":
                    self._on_clean_complete(payload)
                elif msg_type == "EMPTY_TRASH_DONE":
                    self._on_empty_trash_complete(payload)
                elif msg_type == "TM_PURGE_DONE":
                    ok, msg, snaps = payload
                    self.is_busy = False
                    self.tm_snapshots = snaps
                    self._update_tm_sidebar_card()
                    self.status_label.configure(
                        text=f"{'✓' if ok else '⚠️'} {msg}",
                        text_color=COLOR_SUCCESS_GREEN if ok else COLOR_WARNING_AMBER,
                    )
                    self._refresh_trash_and_disk_async()
                    if self.active_filter == ModuleType.DOWNLOADS_TM:
                        self.render_results_list()
                elif msg_type == "QUICK_OPT_DONE":
                    self.status_label.configure(text=payload, text_color=COLOR_SUCCESS_GREEN)
                    self.progress_bar.set(1.0)
                    if hasattr(self, "quick_opt_btn") and self.quick_opt_btn.winfo_exists():
                        self.quick_opt_btn.configure(
                            state="normal",
                            text="✓ Finder y DNS Optimizados",
                            fg_color="#1F3D2B",
                            hover_color="#28523A",
                            text_color=COLOR_SUCCESS_GREEN,
                        )
                elif msg_type == "RAM_DATA_READY":
                    health, groups, should_render, custom_msg = payload
                    self.ram_refresh_in_flight = False
                    self.ram_health = health
                    self.ram_groups = groups
                    if health:
                        self.ram_history.append(float(100 - health.free_percentage))
                        self.cpu_history.append(float(health.cpu_usage_pct))
                        self.gpu_history.append(float(health.gpu_device_pct))
                    ram_badge = self.nav_badges.get(ModuleType.RAM_MONITOR)
                    if ram_badge and health:
                        ram_badge.configure(text=f"{health.free_percentage}% libre")
                    if custom_msg:
                        self.status_label.configure(text=custom_msg, text_color=COLOR_SUCCESS_GREEN)
                        self._refresh_trash_and_disk_async()
                    if should_render and self.active_filter == ModuleType.RAM_MONITOR:
                        self.render_results_list()
                elif msg_type == "BOOT_DIAG_READY":
                    report, should_render, custom_msg = payload
                    self.boot_report = report
                    opt_badge = self.nav_badges.get(ModuleType.OPTIMIZATION)
                    if opt_badge and report and not self.all_items:
                        opt_badge.configure(
                            text=f"~{report.total_boot_sec}s",
                            text_color=(
                                COLOR_SUCCESS_GREEN
                                if report.overall_status == "green"
                                else COLOR_WARNING_AMBER
                                if report.overall_status == "amber"
                                else COLOR_DANGER_RED
                            ),
                        )
                    if custom_msg:
                        self.status_label.configure(text=custom_msg, text_color=COLOR_SUCCESS_GREEN)
                        self._refresh_trash_and_disk_async()
                    elif should_render and report:
                        ok_cards = sum(1 for c in report.cards if c.status == "ok")
                        self.status_label.configure(
                            text=(
                                f"✓ Auditoría completada ({datetime.now().strftime('%H:%M:%S')}): "
                                f"{ok_cards}/{len(report.cards)} comprobaciones óptimas • Arranque ~{report.total_boot_sec}s."
                            ),
                            text_color=COLOR_SUCCESS_GREEN if report.overall_status == "green" else COLOR_TEXT_PRIMARY,
                        )
                    self.progress_bar.set(1.0)
                    if should_render and self.active_filter == ModuleType.OPTIMIZATION:
                        self.render_results_list()
                elif msg_type == "SECURITY_STATUS_READY":
                    status_obj, should_render = payload
                    self.security_status = status_obj
                    self._update_security_sidebar_badge()
                    if should_render and self.active_filter == ModuleType.SECURITY:
                        self.render_results_list()
                elif msg_type == "SECURITY_OP_DONE":
                    ok, msg, status_obj = payload
                    self.security_busy = False
                    self.security_cancel_event = None
                    self.security_status = status_obj
                    self._update_security_sidebar_badge()
                    self._refresh_trash_and_disk_async()
                    self.status_label.configure(
                        text=f"{'✓' if ok else '⚠️'} {msg}",
                        text_color=COLOR_SUCCESS_GREEN if ok else COLOR_WARNING_AMBER,
                    )
                    self.progress_bar.set(1.0 if ok else 0.0)
                    if self.active_filter == ModuleType.SECURITY:
                        self.render_results_list()
                elif msg_type == "SECURITY_SCAN_DONE":
                    report, status_obj = payload
                    self.security_busy = False
                    self.security_cancel_event = None
                    self.security_report = report
                    self.security_status = status_obj
                    self._update_security_sidebar_badge()
                    if report.error_message:
                        self.status_label.configure(
                            text=f"⚠️ {report.error_message}",
                            text_color=COLOR_WARNING_AMBER,
                        )
                        self.progress_bar.set(0.0)
                    elif report.cancelled:
                        self.status_label.configure(
                            text="⏹ Escaneo de seguridad cancelado por el usuario.",
                            text_color=COLOR_TEXT_SECONDARY,
                        )
                        self.progress_bar.set(0.0)
                    elif report.findings:
                        self.status_label.configure(
                            text=(
                                f"⚠️ {len(report.findings)} alerta(s) detectada(s) en {report.duration_sec}s "
                                f"({report.files_scanned} archivos analizados)."
                            ),
                            text_color=COLOR_DANGER_RED,
                        )
                        self.progress_bar.set(1.0)
                    else:
                        self.status_label.configure(
                            text=(
                                f"✓ Equipo limpio: 0 amenazas en {report.files_scanned} archivos "
                                f"({report.duration_sec}s)."
                            ),
                            text_color=COLOR_SUCCESS_GREEN,
                        )
                        self.progress_bar.set(1.0)
                    if self.active_filter == ModuleType.SECURITY:
                        self.render_results_list()
        except queue.Empty:
            pass
        finally:
            self.after(60, self._poll_ui_queue)

    # -------------------------------------------------------------------------
    # Boot, Tweaks & RAM Async Workers
    # -------------------------------------------------------------------------
    def refresh_boot_diagnostics_async(
        self, render_when_done: bool = True, custom_status: Optional[str] = None
    ) -> None:
        if render_when_done and not custom_status:
            self.status_label.configure(
                text="⏳ Auditando tiempos de arranque (Kernel -> LoginWindow -> Finder), demonios y Spotlight...",
                text_color=COLOR_ACCENT_BLUE,
            )
            self.progress_bar.set(0.35)
            if hasattr(self, "reaudit_boot_btn") and self.reaudit_boot_btn.winfo_exists():
                self.reaudit_boot_btn.configure(state="disabled", text="⏳...")

        def worker() -> None:
            report = BootDiagnostics.run_diagnostics()
            self.ui_queue.put(("BOOT_DIAG_READY", (report, render_when_done, custom_status)))

        threading.Thread(target=worker, daemon=True).start()

    def run_boot_fix_action_async(self, action_key: str) -> None:
        self.status_label.configure(text="Aplicando corrección reversible de arranque...")

        def worker() -> None:
            msg = BootDiagnostics.execute_fix(action_key)
            report = BootDiagnostics.run_diagnostics()
            self.ui_queue.put(("BOOT_DIAG_READY", (report, True, msg)))

        threading.Thread(target=worker, daemon=True).start()

    def revert_tweaks_async(self) -> None:
        self.status_label.configure(text="↩️ Restaurando preferencias originales de macOS...")

        def worker() -> None:
            _, msg = revert_macos_optimizations()
            report = BootDiagnostics.run_diagnostics()
            self.ui_queue.put(("BOOT_DIAG_READY", (report, True, msg)))

        threading.Thread(target=worker, daemon=True).start()

    def run_quick_optimizations_async(self) -> None:
        self.status_label.configure(
            text="⏳ Ejecutando optimización de QuickLook, demonios y caché DNS...",
            text_color=COLOR_ACCENT_BLUE,
        )
        self.progress_bar.set(0.45)
        if hasattr(self, "quick_opt_btn") and self.quick_opt_btn.winfo_exists():
            self.quick_opt_btn.configure(state="disabled", text="⏳ Optimizando...")

        def worker() -> None:
            msg = run_quick_macos_optimizations()
            report = BootDiagnostics.run_diagnostics()
            self.ui_queue.put(("BOOT_DIAG_READY", (report, True, msg)))
            self.ui_queue.put(("QUICK_OPT_DONE", msg))

        threading.Thread(target=worker, daemon=True).start()

    def refresh_ram_data_async(
        self,
        render_when_done: bool = True,
        custom_status: Optional[str] = None,
        silent: bool = False,
    ) -> None:
        if self.ram_refresh_in_flight:
            return
        self.ram_refresh_in_flight = True
        if render_when_done and not custom_status and not silent:
            self.status_label.configure(
                text=f"Analizando Memoria ({self.ram_label}), Swap, CPU y GPU..."
            )

        def worker() -> None:
            health = RamOptimizer.get_ram_health()
            groups = RamOptimizer.get_top_ram_groups(limit=18)
            self.ui_queue.put(("RAM_DATA_READY", (health, groups, render_when_done, custom_status)))

        threading.Thread(target=worker, daemon=True).start()

    def free_single_ram_group_async(self, grp: AppRamGroup) -> None:
        self.status_label.configure(text=f"Liberando memoria RAM de «{grp.app_name}»...")

        def worker() -> None:
            _, _, msg = RamOptimizer.free_process_group(grp)
            health = RamOptimizer.get_ram_health()
            groups = RamOptimizer.get_top_ram_groups(limit=18)
            self.ui_queue.put(("RAM_DATA_READY", (health, groups, True, msg)))

        threading.Thread(target=worker, daemon=True).start()

    def run_turbo_ram_boost_async(self) -> None:
        self.status_label.configure(
            text="🚀 Ejecutando Modo Turbo RAM: reciclando demonios en segundo plano y limpiando cachés..."
        )

        def worker() -> None:
            _, _, msg = RamOptimizer.run_turbo_ram_boost()
            health = RamOptimizer.get_ram_health()
            groups = RamOptimizer.get_top_ram_groups(limit=18)
            self.ui_queue.put(("RAM_DATA_READY", (health, groups, True, msg)))

        threading.Thread(target=worker, daemon=True).start()

    # -------------------------------------------------------------------------
    # Storage Scan & Stop Scan
    # -------------------------------------------------------------------------
    def _on_scan_or_stop_clicked(self) -> None:
        if self.is_scanning:
            self.scanner.cancel()
            self.scan_btn.configure(state="disabled", text="⏳ Deteniendo...")
            self.status_label.configure(
                text="⏹ Deteniendo escaneo y mostrando resultados parciales...",
                text_color=COLOR_WARNING_AMBER,
            )
            return
        self._start_scan_thread()

    def _start_scan_thread(self) -> None:
        if self.is_busy:
            return
        self.is_busy = True
        self.is_scanning = True
        self.scan_btn.configure(
            state="normal",
            text="⏹ Detener Escaneo",
            fg_color=COLOR_DANGER_RED,
            hover_color=COLOR_DANGER_RED_HOVER,
        )
        self._set_trash_button_state(0)
        self.select_safe_btn.configure(state="disabled")
        self.clear_sel_btn.configure(state="disabled")
        self.progress_bar.set(0.03)

        def worker() -> None:
            summary = self.scanner.run_full_scan(
                progress_callback=lambda msg, p: self.ui_queue.put(("PROGRESS", (msg, p)))
            )
            self.ui_queue.put(("SCAN_DONE", summary))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_complete(self, summary: ScanSummary) -> None:
        was_cancelled = self.scanner.is_cancelled()
        self.is_busy = False
        self.is_scanning = False
        self.scan_btn.configure(
            state="normal",
            text="🔍 Analizar Datos del Sistema",
            fg_color=COLOR_ACCENT_BLUE,
            hover_color=COLOR_ACCENT_BLUE_HOVER,
        )

        self.all_items = [i for i in summary.items if i.safety_level != SafetyLevel.INSTALLED_APP]
        self.tm_snapshots = summary.tm_snapshots
        self.trash_bytes = summary.trash_bytes
        self.has_full_disk_access = summary.has_full_disk_access
        self.display_limit = 200
        self.checkbox_vars.clear()

        for item in self.all_items:
            item.selected = item.safety_level == SafetyLevel.SAFE
            self.checkbox_vars[item.id] = ctk.BooleanVar(value=item.selected)

        self._recalculate_sidebar_totals()
        self._update_trash_card_ui(self.trash_bytes)
        self._update_tm_sidebar_card()
        self._refresh_trash_and_disk_async()

        if self.all_items:
            self.select_safe_btn.configure(state="normal")
            self.clear_sel_btn.configure(state="normal")

        self._update_selected_summary()
        self.render_results_list()

        safe_total = sum(i.size_bytes for i in self.all_items if i.safety_level == SafetyLevel.SAFE)
        prefix = "Escaneo detenido (resultados parciales)" if was_cancelled else "Análisis completado"
        self.status_label.configure(
            text=f"{prefix}: Marcados automáticamente {format_size(safe_total)} 100% seguros.",
            text_color=COLOR_TEXT_PRIMARY,
        )
        self.progress_bar.set(1.0 if not was_cancelled else 0.0)

    def _update_tm_sidebar_card(self) -> None:
        snap_count = len(self.tm_snapshots)
        if snap_count == 0:
            self.tm_status_label.configure(
                text="✓ 0 instantáneas locales ocultas en `/`.",
                text_color=COLOR_SUCCESS_GREEN,
            )
        else:
            sample = "\n".join(f"• {s[-22:]}" for s in self.tm_snapshots[:2])
            more = f"\n(+{snap_count - 2} más)" if snap_count > 2 else ""
            self.tm_status_label.configure(
                text=f"⚠️ {snap_count} instantánea(s) local(es):\n{sample}{more}",
                text_color=COLOR_WARNING_AMBER,
            )

    def purge_tm_snapshots_async(self) -> None:
        if self.is_busy or not self.tm_snapshots:
            return
        self.is_busy = True
        self.status_label.configure(
            text="⏳ Solicitando permisos de administrador para purgar instantáneas locales de Time Machine...",
            text_color=COLOR_ACCENT_BLUE,
        )
        snaps_copy = list(self.tm_snapshots)

        def worker() -> None:
            ok, msg = purge_time_machine_snapshots(snaps_copy)
            remaining = SystemDataScanner._detect_time_machine_snapshots()
            self.ui_queue.put(("TM_PURGE_DONE", (ok, msg, remaining)))

        threading.Thread(target=worker, daemon=True).start()

    # -------------------------------------------------------------------------
    # Trash & Exclusions Actions
    # -------------------------------------------------------------------------
    def _update_trash_card_ui(self, trash_bytes: int) -> None:
        self.trash_bytes = trash_bytes
        self.trash_size_label.configure(
            text=format_size(trash_bytes),
            text_color=COLOR_WARNING_AMBER if trash_bytes > 0 else COLOR_SUCCESS_GREEN,
        )
        if trash_bytes > 0 and not self.is_busy:
            self.empty_trash_btn.configure(
                state="normal",
                fg_color=COLOR_DANGER_RED,
                text_color="#FFFFFF",
            )
        else:
            self.empty_trash_btn.configure(
                state="disabled",
                fg_color=COLOR_DISABLED_BTN_BG,
                text_color_disabled=COLOR_DISABLED_BTN_TEXT,
            )

    def _prompt_empty_macos_trash(self) -> None:
        if self.is_busy or self.trash_bytes <= 0:
            return
        ConfirmEmptyTrashDialog(
            parent=self,
            trash_size_str=format_size(self.trash_bytes),
            on_confirm=self._start_empty_trash_thread,
        )

    def _start_empty_trash_thread(self) -> None:
        self.is_busy = True
        self.empty_trash_btn.configure(
            state="disabled",
            fg_color=COLOR_DISABLED_BTN_BG,
            text="Vaciando...",
        )
        self.status_label.configure(text="Vaciando la Papelera de macOS y liberando bloques APFS...")

        def worker() -> None:
            ok, msg = empty_macos_trash()
            remaining = get_macos_trash_size()
            self.ui_queue.put(("EMPTY_TRASH_DONE", (ok, msg, remaining)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_empty_trash_complete(self, payload: tuple[bool, str, int]) -> None:
        self.is_busy = False
        _, msg, remaining = payload
        self.empty_trash_btn.configure(text="Vaciar Papelera")
        self._update_trash_card_ui(remaining)
        self._refresh_trash_and_disk_async()
        self._update_selected_summary()
        self.status_label.configure(text=f"✓ {msg}", text_color=COLOR_SUCCESS_GREEN)

    def exclude_scan_item(self, item: ScanItem) -> None:
        ok, msg = add_excluded_path(item.path)
        if ok:
            self.all_items = [i for i in self.all_items if i.id != item.id]
            self.checkbox_vars.pop(item.id, None)
            self._recalculate_sidebar_totals()
            self._update_selected_summary()
            self.render_results_list()
            self.status_label.configure(text=f"✓ {msg}", text_color=COLOR_SUCCESS_GREEN)

    def open_history_and_exclusions(self) -> None:
        def on_changed(msg: str) -> None:
            self.status_label.configure(text=f"✓ {msg}", text_color=COLOR_SUCCESS_GREEN)
            if self.active_filter == ModuleType.OPTIMIZATION:
                self.refresh_boot_diagnostics_async(render_when_done=True, custom_status=msg)
            else:
                self.render_results_list()

        HistoryAndExclusionsDialog(self, on_state_changed=on_changed)

    # -------------------------------------------------------------------------
    # Filtering, Search, Sorting & Pagination
    # -------------------------------------------------------------------------
    def _set_module_filter(self, module: ModuleType) -> None:
        self.active_filter = module
        self.display_limit = 200
        for mod, btn in self.nav_buttons.items():
            btn.configure(fg_color=COLOR_ACCENT_BLUE if mod == module else "transparent")

        # Show search/sort toolbar on cleaner tabs, hide on RAM/Security dedicated dashboards
        if module in (ModuleType.RAM_MONITOR, ModuleType.SECURITY):
            self.filter_toolbar.grid_remove()
        else:
            self.filter_toolbar.grid()

        if module == ModuleType.RAM_MONITOR:
            self.refresh_ram_data_async(render_when_done=True)
        elif module == ModuleType.OPTIMIZATION:
            self.refresh_boot_diagnostics_async(render_when_done=True)
        elif module == ModuleType.SECURITY:
            self._refresh_security_status_async(render_when_done=True)
        else:
            self.render_results_list()

    def _on_filter_criteria_changed(self) -> None:
        self.display_limit = 200
        if self.active_filter not in (ModuleType.RAM_MONITOR, ModuleType.SECURITY):
            self.render_results_list()

    def load_more_items(self) -> None:
        self.display_limit += 200
        self.render_results_list()

    def get_filtered_items(self) -> list[ScanItem]:
        items = [i for i in self.all_items if i.safety_level != SafetyLevel.INSTALLED_APP]
        if self.active_filter != ModuleType.ALL:
            items = [i for i in items if i.module == self.active_filter]

        safety_mode = self.safety_filter_var.get()
        if safety_mode == "Seguros":
            items = [i for i in items if i.safety_level == SafetyLevel.SAFE]
        elif safety_mode == "Revisar":
            items = [i for i in items if i.safety_level == SafetyLevel.REVIEW]

        query = self.search_query_var.get().strip().lower()
        if query:
            items = [
                i
                for i in items
                if query in i.name.lower()
                or query in i.abbreviated_path.lower()
                or query in i.category_tag.lower()
            ]

        if self.sort_mode_var.get() == "Más antiguos":
            items.sort(key=lambda x: (x.mtime if x.mtime > 0 else float("inf"), -x.size_bytes))
        else:
            items.sort(key=lambda x: x.size_bytes, reverse=True)

        return items

    def render_empty_state(self, message: str) -> None:
        for widget in self.results_scroll.winfo_children():
            widget.destroy()
        ctk.CTkLabel(
            self.results_scroll,
            text=message,
            font=ctk.CTkFont(family="SF Pro Text", size=14),
            text_color=COLOR_TEXT_SECONDARY,
            justify="center",
        ).pack(pady=100, padx=20)

    def render_results_list(self) -> None:
        for widget in self.results_scroll.winfo_children():
            widget.destroy()

        if self.active_filter == ModuleType.RAM_MONITOR:
            render_ram_monitor_view(self)
            return

        if self.active_filter == ModuleType.SECURITY:
            render_security_view(self)
            return

        filtered = self.get_filtered_items()
        self.count_label.configure(text=f"{len(filtered)} elemento(s) mostrados")

        if self.active_filter == ModuleType.OPTIMIZATION:
            render_optimization_banner(self, self.results_scroll)

        render_cleaner_items_view(self, filtered)

    # -------------------------------------------------------------------------
    # Module 7: Antivirus & Security Async Handlers
    # -------------------------------------------------------------------------
    def _update_security_sidebar_badge(self) -> None:
        badge = self.nav_badges.get(ModuleType.SECURITY)
        if not badge:
            return
        if self.security_report and self.security_report.findings:
            active_findings = [f for f in self.security_report.findings if not f.trashed]
            if active_findings:
                badge.configure(text=f"⚠️ {len(active_findings)}", text_color=COLOR_DANGER_RED)
                return
        if not self.security_status:
            badge.configure(text="...", text_color=COLOR_TEXT_SECONDARY)
            return
        if not self.security_status.clamav_installed:
            badge.configure(text="Sin motor", text_color=COLOR_WARNING_AMBER)
        elif not self.security_status.db_ready:
            badge.configure(text="Sin DB", text_color=COLOR_WARNING_AMBER)
        else:
            badge.configure(text="Listo", text_color=COLOR_SUCCESS_GREEN)

    def _refresh_security_status_async(self, render_when_done: bool = True) -> None:
        def worker() -> None:
            status_obj = get_engine_status()
            self.ui_queue.put(("SECURITY_STATUS_READY", (status_obj, render_when_done)))

        threading.Thread(target=worker, daemon=True).start()

    def install_clamav_async(self) -> None:
        if self.security_busy:
            return
        self.security_busy = True
        self.security_cancel_event = threading.Event()
        self.status_label.configure(
            text="⬇️ Instalando ClamAV vía Homebrew y descargando firmas...",
            text_color=COLOR_ACCENT_BLUE,
        )
        self.progress_bar.set(0.1)
        if self.active_filter == ModuleType.SECURITY:
            self.render_results_list()

        def worker() -> None:
            ok, msg = install_clamav_with_brew(
                progress_cb=lambda t, v: self.ui_queue.put(("PROGRESS", (t, v))),
                cancel_event=self.security_cancel_event,
            )
            status_obj = get_engine_status()
            self.ui_queue.put(("SECURITY_OP_DONE", (ok, msg, status_obj)))

        threading.Thread(target=worker, daemon=True).start()

    def update_virus_db_async(self) -> None:
        if self.security_busy:
            return
        self.security_busy = True
        self.security_cancel_event = threading.Event()
        self.status_label.configure(
            text="🔄 Actualizando base de datos de firmas de virus y troyanos...",
            text_color=COLOR_ACCENT_BLUE,
        )
        self.progress_bar.set(0.15)
        if self.active_filter == ModuleType.SECURITY:
            self.render_results_list()

        def worker() -> None:
            ok, msg = update_virus_database(
                progress_cb=lambda t, v: self.ui_queue.put(("PROGRESS", (t, v))),
                cancel_event=self.security_cancel_event,
            )
            status_obj = get_engine_status()
            self.ui_queue.put(("SECURITY_OP_DONE", (ok, msg, status_obj)))

        threading.Thread(target=worker, daemon=True).start()

    def run_security_scan_async(
        self,
        mode: str,
        targets: Optional[list[str]] = None,
        include_macos_audit: bool = True,
    ) -> None:
        if self.security_busy:
            return
        self.security_busy = True
        self.security_cancel_event = threading.Event()
        self.status_label.configure(text=f"🛡️ Iniciando {mode}...", text_color=COLOR_ACCENT_BLUE)
        self.progress_bar.set(0.05)
        if self.active_filter == ModuleType.SECURITY:
            self.render_results_list()

        def worker() -> None:
            report = run_security_scan(
                mode=mode,
                targets=targets,
                include_macos_audit=include_macos_audit,
                progress_cb=lambda t, v: self.ui_queue.put(("PROGRESS", (t, v))),
                cancel_event=self.security_cancel_event,
            )
            status_obj = get_engine_status()
            self.ui_queue.put(("SECURITY_SCAN_DONE", (report, status_obj)))

        threading.Thread(target=worker, daemon=True).start()

    def pick_and_scan_custom_target(self) -> None:
        if self.security_busy:
            return
        selected_dir = filedialog.askdirectory(
            title="Selecciona la carpeta a escanear contra virus y troyanos"
        )
        if not selected_dir:
            return
        self.run_security_scan_async(
            mode=f"Escaneo de Carpeta ({selected_dir.split('/')[-1] or selected_dir})",
            targets=[selected_dir],
            include_macos_audit=False,
        )

    def cancel_security_task(self) -> None:
        if self.security_cancel_event:
            self.security_cancel_event.set()
            self.status_label.configure(
                text="⏳ Deteniendo operación de seguridad...",
                text_color=COLOR_WARNING_AMBER,
            )

    def trash_security_finding_async(self, finding: ThreatFinding) -> None:
        """Moves threat to Trash asynchronously so administrator password prompts never freeze Tkinter."""
        if self.security_busy:
            return
        self.security_busy = True
        self.status_label.configure(
            text=f"⏳ Moviendo a la Papelera: {finding.name}...",
            text_color=COLOR_ACCENT_BLUE,
        )
        if self.active_filter == ModuleType.SECURITY:
            self.render_results_list()

        def worker() -> None:
            ok, msg = trash_threat_file(finding.path)
            if ok:
                finding.trashed = True
            status_obj = get_engine_status()
            self.ui_queue.put(("SECURITY_OP_DONE", (ok, msg, status_obj)))

        threading.Thread(target=worker, daemon=True).start()

    def ignore_security_finding(self, finding: ThreatFinding) -> None:
        ok, msg = ignore_finding_path(finding.path)
        if ok:
            finding.trashed = True
            self._update_security_sidebar_badge()
            self.status_label.configure(text=f"✓ {msg}", text_color=COLOR_SUCCESS_GREEN)
            if self.active_filter == ModuleType.SECURITY:
                self.render_results_list()
        else:
            self.status_label.configure(text=f"⚠️ {msg}", text_color=COLOR_WARNING_AMBER)

    def auto_fix_recommended_findings_async(self) -> None:
        """Runs batch remediation on a worker thread so UI remains responsive."""
        if self.security_busy or not self.security_report:
            return
        targets = [
            f
            for f in self.security_report.findings
            if not f.trashed and f.can_trash and f.recommendation in ("delete", "disable")
        ]
        if not targets:
            return
        self.security_busy = True
        self.status_label.configure(
            text=f"⏳ Solucionando {len(targets)} amenaza(s) recomendada(s)...",
            text_color=COLOR_ACCENT_BLUE,
        )
        if self.active_filter == ModuleType.SECURITY:
            self.render_results_list()

        def worker() -> None:
            fixed = 0
            failed = 0
            for idx, f in enumerate(targets):
                self.ui_queue.put(("PROGRESS", (f"Cuarentena en Papelera: {f.name}...", (idx + 1) / len(targets))))
                ok, _ = trash_threat_file(f.path)
                if ok:
                    f.trashed = True
                    fixed += 1
                else:
                    failed += 1
            status_obj = get_engine_status()
            if failed == 0:
                msg = f"Solucionado automáticamente: {fixed} amenaza(s) movida(s) a la Papelera."
            else:
                msg = f"{fixed} solucionada(s), {failed} no se pudieron mover (revisa permisos)."
            self.ui_queue.put(("SECURITY_OP_DONE", (failed == 0, msg, status_obj)))

        threading.Thread(target=worker, daemon=True).start()

    # -------------------------------------------------------------------------
    # Selection & Cleaning Actions
    # -------------------------------------------------------------------------
    def on_item_toggled(self, item: ScanItem, var: ctk.BooleanVar) -> None:
        item.selected = bool(var.get())
        self._update_selected_summary()

    def _select_safe_items(self) -> None:
        for item in self.all_items:
            is_safe = item.safety_level == SafetyLevel.SAFE
            item.selected = is_safe
            if item.id in self.checkbox_vars:
                self.checkbox_vars[item.id].set(is_safe)
        self._update_selected_summary()

    def _deselect_all(self) -> None:
        for item in self.all_items:
            item.selected = False
            if item.id in self.checkbox_vars:
                self.checkbox_vars[item.id].set(False)
        self._update_selected_summary()

    def _set_trash_button_state(self, selected_count: int) -> None:
        if selected_count > 0 and not self.is_busy:
            self.trash_btn.configure(
                state="normal",
                fg_color=COLOR_DANGER_RED,
                text_color="#FFFFFF",
                text=f"🗑️ Mover a la Papelera ({selected_count})",
            )
        else:
            self.trash_btn.configure(
                state="disabled",
                fg_color=COLOR_DISABLED_BTN_BG,
                text_color_disabled=COLOR_DISABLED_BTN_TEXT,
                text="🗑️ Mover a la Papelera (0)",
            )

    def _update_selected_summary(self) -> None:
        selected_items = [i for i in self.all_items if i.selected]
        sel_bytes = sum(i.size_bytes for i in selected_items)
        self.selected_summary_label.configure(
            text=f"Marcado ahora: {format_size(sel_bytes)} ({len(selected_items)} elem.)"
        )
        self._set_trash_button_state(len(selected_items))

    def _recalculate_sidebar_totals(self) -> None:
        module_bytes: dict[ModuleType, int] = {
            ModuleType.CACHES_LOGS: 0,
            ModuleType.DEV_JUNK: 0,
            ModuleType.APP_REMNANTS: 0,
            ModuleType.DOWNLOADS_TM: 0,
            ModuleType.OPTIMIZATION: 0,
        }
        total_bytes = 0
        for item in self.all_items:
            total_bytes += item.size_bytes
            module_bytes[item.module] = module_bytes.get(item.module, 0) + item.size_bytes
        module_bytes[ModuleType.ALL] = total_bytes

        self.total_gb_label.configure(text=format_size(total_bytes))
        safe_total = sum(i.size_bytes for i in self.all_items if i.safety_level == SafetyLevel.SAFE)
        self.safe_reclaim_label.configure(text=f"🟢 100% Seguro limpiar: {format_size(safe_total)}")

        for mod, badge in self.nav_badges.items():
            if mod in (ModuleType.RAM_MONITOR, ModuleType.SECURITY):
                continue
            badge.configure(text=format_size(module_bytes.get(mod, 0)))

    def _prompt_clean_selected(self) -> None:
        if self.is_busy:
            return
        selected_items = [i for i in self.all_items if i.selected]
        if not selected_items:
            return

        sel_bytes = sum(i.size_bytes for i in selected_items)
        review_items_selected = [
            i.name for i in selected_items if i.safety_level == SafetyLevel.REVIEW
        ]

        ConfirmTrashDialog(
            parent=self,
            items_count=len(selected_items),
            total_size_str=format_size(sel_bytes),
            review_items_selected=review_items_selected,
            on_confirm=lambda: self._start_clean_thread(selected_items),
        )

    def _start_clean_thread(self, selected_items: list[ScanItem]) -> None:
        self.is_busy = True
        self.scan_btn.configure(state="disabled")
        self.trash_btn.configure(
            state="disabled",
            fg_color=COLOR_DISABLED_BTN_BG,
            text="⏳ Moviendo a Papelera...",
        )
        self.select_safe_btn.configure(state="disabled")
        self.clear_sel_btn.configure(state="disabled")
        self.progress_bar.set(0.05)

        def worker() -> None:
            result = SafeCleaner.clean_items(
                selected_items,
                progress_callback=lambda msg, p: self.ui_queue.put(("PROGRESS", (msg, p))),
            )
            new_trash_bytes = get_macos_trash_size()
            self.ui_queue.put(("CLEAN_DONE", (result, new_trash_bytes)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_clean_complete(self, payload: tuple[CleanResult, int]) -> None:
        self.is_busy = False
        result, new_trash_bytes = payload
        self.scan_btn.configure(state="normal")

        removed_set = set(result.succeeded_ids)
        self.all_items = [i for i in self.all_items if i.id not in removed_set]
        for rem_id in removed_set:
            self.checkbox_vars.pop(rem_id, None)

        self._recalculate_sidebar_totals()
        self._update_trash_card_ui(new_trash_bytes)
        self._refresh_trash_and_disk_async()

        if self.all_items:
            self.select_safe_btn.configure(state="normal")
            self.clear_sel_btn.configure(state="normal")

        self._update_selected_summary()
        self.render_results_list()

        freed_str = format_size(result.bytes_freed)
        skip_note = (
            f" ({result.errors_skipped} protegidos/omitidos silenciosamente)"
            if result.errors_skipped > 0
            else ""
        )
        self.status_label.configure(
            text=(
                f"✓ {freed_str} enviados a la Papelera{skip_note}. "
                "Pulsa «Vaciar Papelera» en el panel izquierdo cuando quieras liberar el espacio APFS."
            ),
            text_color=COLOR_SUCCESS_GREEN,
        )
        self.progress_bar.set(1.0)
