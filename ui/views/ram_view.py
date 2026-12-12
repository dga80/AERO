from __future__ import annotations

from typing import TYPE_CHECKING
import customtkinter as ctk

from core.ram_optimizer import AppRamGroup
from core.utils import format_size
from ui.theme import (
    COLOR_ACCENT_BLUE,
    COLOR_BG_CARD,
    COLOR_BORDER,
    COLOR_DANGER_RED,
    COLOR_SUCCESS_GREEN,
    COLOR_TEXT_PRIMARY,
    COLOR_TEXT_SECONDARY,
    COLOR_WARNING_AMBER,
    create_telemetry_bento_card,
)

if TYPE_CHECKING:
    from ui.app_window import AeroSystemCleanerApp


def render_ram_monitor_view(app: AeroSystemCleanerApp) -> None:
    parent = app.results_scroll
    app.count_label.configure(text=f"{len(app.ram_groups)} grupos de procesos activos")

    health = app.ram_health
    if health is None:
        ctk.CTkLabel(
            parent,
            text=f"⏳ Leyendo telemetría de Memoria ({app.ram_label}), CPU y GPU...",
            font=ctk.CTkFont(family="SF Pro Text", size=14),
            text_color=COLOR_TEXT_SECONDARY,
        ).pack(pady=95)
        return

    if health.status_color == "green":
        accent = COLOR_SUCCESS_GREEN
        bg_tint = "#162920"
    elif health.status_color == "amber":
        accent = COLOR_WARNING_AMBER
        bg_tint = "#302310"
    else:
        accent = COLOR_DANGER_RED
        bg_tint = "#361918"

    hero = ctk.CTkFrame(
        parent,
        fg_color=bg_tint,
        corner_radius=12,
        border_width=1,
        border_color=accent,
    )
    hero.pack(fill="x", padx=8, pady=(6, 10))

    top_row = ctk.CTkFrame(hero, fg_color="transparent")
    top_row.pack(fill="x", padx=16, pady=(14, 12))

    left_info = ctk.CTkFrame(top_row, fg_color="transparent")
    left_info.pack(side="left", fill="x", expand=True)

    ctk.CTkLabel(
        left_info,
        text=f"CENTRO DE TELEMETRÍA EN VIVO • {app.chip_name.upper()} ({format_size(health.total_ram_bytes)})",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x")

    ctk.CTkLabel(
        left_info,
        text=health.status_badge,
        font=ctk.CTkFont(family="SF Pro Display", size=20, weight="bold"),
        text_color=accent,
        anchor="w",
    ).pack(fill="x", pady=(2, 2))

    ctk.CTkLabel(
        left_info,
        text=health.explanation,
        font=ctk.CTkFont(family="SF Pro Text", size=12),
        text_color=COLOR_TEXT_PRIMARY,
        justify="left",
        wraplength=490,
        anchor="w",
    ).pack(fill="x")

    btn_col = ctk.CTkFrame(top_row, fg_color="transparent")
    btn_col.pack(side="right", padx=(10, 0))

    ctk.CTkButton(
        btn_col,
        text="🚀 Activar Modo Turbo RAM",
        font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
        fg_color=COLOR_SUCCESS_GREEN,
        hover_color="#25A847",
        text_color="#0E1A12",
        width=220,
        height=36,
        corner_radius=8,
        command=app.run_turbo_ram_boost_async,
    ).pack(pady=(0, 6))

    controls_row = ctk.CTkFrame(btn_col, fg_color="transparent")
    controls_row.pack(fill="x")

    ctk.CTkSwitch(
        controls_row,
        text="En vivo (3s)",
        variable=app.ram_live_var,
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_TEXT_PRIMARY,
        progress_color=COLOR_SUCCESS_GREEN,
        command=app.on_toggle_ram_live,
    ).pack(side="left", padx=(0, 8))

    ctk.CTkButton(
        controls_row,
        text="🔄 Refrescar",
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color="#2E343B",
        hover_color="#3B424B",
        text_color=COLOR_TEXT_PRIMARY,
        width=98,
        height=28,
        corner_radius=7,
        command=lambda: app.refresh_ram_data_async(render_when_done=True),
    ).pack(side="right")

    # 3-Column Bento Grid with Live Sparklines: RAM | CPU | GPU
    bento_grid = ctk.CTkFrame(parent, fg_color="transparent")
    bento_grid.pack(fill="x", padx=8, pady=(0, 12))
    bento_grid.grid_columnconfigure((0, 1, 2), weight=1, uniform="bento")

    ram_used_ratio = min(1.0, max(0.05, (100 - health.free_percentage) / 100.0))
    create_telemetry_bento_card(
        parent=bento_grid,
        col=0,
        title="🧠 MEMORIA UNIFICADA & SWAP",
        main_value=f"{format_size(health.used_ram_bytes)} / {format_size(health.total_ram_bytes)}",
        sub_value=f"Comprimida: {format_size(health.compressed_ram_bytes)} • Swap: {format_size(health.swap_used_bytes)}",
        progress=ram_used_ratio,
        bar_color=accent,
        sparkline_values=app.ram_history,
    )

    cpu_ratio = min(1.0, max(0.04, health.cpu_usage_pct / 100.0))
    cpu_color = (
        COLOR_DANGER_RED
        if health.cpu_usage_pct >= 75 or health.cpu_load_1m >= 8.0
        else COLOR_WARNING_AMBER
        if health.cpu_usage_pct >= 40 or health.cpu_load_1m >= 4.0
        else COLOR_ACCENT_BLUE
    )
    create_telemetry_bento_card(
        parent=bento_grid,
        col=1,
        title=f"⚡ CPU {app.chip_name.upper()} ({health.cpu_cores} NÚCLEOS)",
        main_value=f"{health.cpu_usage_pct}% Carga  (Load: {health.cpu_load_1m})",
        sub_value=f"Top CPU: {health.top_cpu_process}",
        progress=cpu_ratio,
        bar_color=cpu_color,
        sparkline_values=app.cpu_history,
    )

    gpu_ratio = min(1.0, max(0.03, health.gpu_device_pct / 100.0))
    gpu_color = (
        COLOR_DANGER_RED
        if health.gpu_device_pct >= 80
        else COLOR_WARNING_AMBER
        if health.gpu_device_pct >= 45
        else "#BF5AF2"
    )
    create_telemetry_bento_card(
        parent=bento_grid,
        col=2,
        title=f"🎮 GPU INTEGRADA METAL ({app.chip_name.upper()})",
        main_value=f"{health.gpu_device_pct}% Uso Motor Gráfico",
        sub_value=f"Renderer: {health.gpu_renderer_pct}% • Tiler: {health.gpu_tiler_pct}% • VRAM: {format_size(health.gpu_vram_bytes)}",
        progress=gpu_ratio,
        bar_color=gpu_color,
        sparkline_values=app.gpu_history,
    )

    ctk.CTkLabel(
        parent,
        text="TOP APLICACIONES Y DEMONIOS EN SEGUNDO PLANO (Agrupados por consumo de RAM y CPU):",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x", padx=12, pady=(2, 4))

    for grp in app.ram_groups:
        create_ram_group_row(app, parent, grp)


def create_ram_group_row(
    app: AeroSystemCleanerApp, parent: ctk.CTkScrollableFrame, grp: AppRamGroup
) -> None:
    if grp.is_recyclable_daemon:
        border_col = "#244A32"
        pill_bg = "#1B3B28"
        pill_fg = COLOR_SUCCESS_GREEN
        pill_text = "🟢 Demonio Reciclable (Seguro liberar)"
    elif grp.is_protected:
        border_col = COLOR_BORDER
        pill_bg = "#2C2C34"
        pill_fg = COLOR_TEXT_SECONDARY
        pill_text = "🔒 Sistema / Sesión Activa"
    else:
        border_col = "#3E3828"
        pill_bg = "#3A2810"
        pill_fg = COLOR_WARNING_AMBER
        pill_text = f"🟡 {grp.category}"

    card = ctk.CTkFrame(
        parent,
        fg_color=COLOR_BG_CARD,
        corner_radius=10,
        border_width=1,
        border_color=border_col,
    )
    card.pack(fill="x", padx=8, pady=4)
    card.grid_columnconfigure(0, weight=1)

    info_frame = ctk.CTkFrame(card, fg_color="transparent")
    info_frame.grid(row=0, column=0, padx=14, pady=10, sticky="ew")

    top_line = ctk.CTkFrame(info_frame, fg_color="transparent")
    top_line.pack(fill="x", anchor="w")

    ctk.CTkLabel(
        top_line,
        text=grp.app_name,
        font=ctk.CTkFont(family="SF Pro Text", size=14, weight="bold"),
        text_color=COLOR_TEXT_PRIMARY,
        anchor="w",
    ).pack(side="left")

    proc_label = (
        f"  {grp.process_count} procesos agrupados  "
        if grp.process_count > 1
        else "  1 proceso  "
    )
    ctk.CTkLabel(
        top_line,
        text=proc_label,
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color="#32323A",
        text_color=COLOR_TEXT_SECONDARY,
        corner_radius=6,
    ).pack(side="left", padx=(8, 0))

    ctk.CTkLabel(
        top_line,
        text=f"  {pill_text}  ",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        fg_color=pill_bg,
        text_color=pill_fg,
        corner_radius=6,
    ).pack(side="left", padx=(6, 0))

    if grp.total_cpu_pct >= 1.0:
        cpu_pill_bg = "#3D1C1A" if grp.total_cpu_pct >= 25.0 else "#222E3D"
        cpu_pill_fg = "#FF8A80" if grp.total_cpu_pct >= 25.0 else COLOR_ACCENT_BLUE
        ctk.CTkLabel(
            top_line,
            text=f"  ⚡ CPU {grp.total_cpu_pct:.0f}%  ",
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            fg_color=cpu_pill_bg,
            text_color=cpu_pill_fg,
            corner_radius=6,
        ).pack(side="left", padx=(6, 0))

    ctk.CTkLabel(
        info_frame,
        text=grp.description,
        font=ctk.CTkFont(family="SF Pro Text", size=12),
        text_color="#D0D0D6",
        justify="left",
        wraplength=510,
        anchor="w",
    ).pack(fill="x", pady=(4, 0))

    right_frame = ctk.CTkFrame(card, fg_color="transparent")
    right_frame.grid(row=0, column=1, padx=(8, 14), pady=10, sticky="e")

    size_col = (
        COLOR_DANGER_RED
        if grp.total_rss_bytes >= 1024 ** 3
        else COLOR_WARNING_AMBER
        if grp.total_rss_bytes >= 250 * (1024 ** 2)
        else COLOR_TEXT_PRIMARY
    )
    ctk.CTkLabel(
        right_frame,
        text=format_size(grp.total_rss_bytes),
        font=ctk.CTkFont(family="SF Pro Display", size=15, weight="bold"),
        text_color=size_col,
        width=95,
        anchor="e",
    ).pack(side="left", padx=(0, 12))

    if grp.is_recyclable_daemon and not grp.is_protected:
        ctk.CTkButton(
            right_frame,
            text="⚡ Liberar RAM",
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color="#1F3D2B",
            hover_color="#28523A",
            text_color=COLOR_SUCCESS_GREEN,
            width=125,
            height=30,
            corner_radius=7,
            command=lambda g=grp: app.free_single_ram_group_async(g),
        ).pack(side="left")
    elif grp.is_protected:
        ctk.CTkLabel(
            right_frame,
            text="Protegido",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            text_color=COLOR_TEXT_SECONDARY,
            width=125,
            anchor="center",
        ).pack(side="left")
    else:
        ctk.CTkButton(
            right_frame,
            text="Cerrar App",
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            fg_color="#3A2828",
            hover_color=COLOR_DANGER_RED,
            text_color=COLOR_TEXT_PRIMARY,
            width=125,
            height=30,
            corner_radius=7,
            command=lambda g=grp: app.free_single_ram_group_async(g),
        ).pack(side="left")
