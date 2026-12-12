from __future__ import annotations

from typing import TYPE_CHECKING
import customtkinter as ctk

from core.boot_diagnostics import BootIssueCard
from core.utils import has_recorded_tweaks
from ui.theme import (
    COLOR_ACCENT_BLUE,
    COLOR_ACCENT_BLUE_HOVER,
    COLOR_BG_CARD,
    COLOR_DANGER_RED,
    COLOR_DANGER_RED_HOVER,
    COLOR_DISABLED_BTN_BG,
    COLOR_DISABLED_BTN_TEXT,
    COLOR_SUCCESS_GREEN,
    COLOR_TEXT_PRIMARY,
    COLOR_TEXT_SECONDARY,
    COLOR_WARNING_AMBER,
    create_telemetry_bento_card,
)

if TYPE_CHECKING:
    from ui.app_window import AeroSystemCleanerApp


def render_optimization_banner(app: AeroSystemCleanerApp, parent: ctk.CTkScrollableFrame) -> None:
    report = app.boot_report
    if report is None:
        ctk.CTkLabel(
            parent,
            text="⏳ Auditando tiempos de arranque, demonios e indexación de Spotlight...",
            font=ctk.CTkFont(family="SF Pro Text", size=14),
            text_color=COLOR_TEXT_SECONDARY,
        ).pack(pady=90)
        return

    if report.overall_status == "green":
        accent = COLOR_SUCCESS_GREEN
        bg_tint = "#162920"
    elif report.overall_status == "amber":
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

    left_col = ctk.CTkFrame(top_row, fg_color="transparent")
    left_col.pack(side="left", fill="x", expand=True)

    ctk.CTkLabel(
        left_col,
        text=f"CRONÓMETRO DE ARRANQUE Y AUDITORÍA DE INICIO DE SESIÓN ({app.chip_name.upper()})",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x")

    ctk.CTkLabel(
        left_col,
        text=report.overall_badge,
        font=ctk.CTkFont(family="SF Pro Display", size=20, weight="bold"),
        text_color=accent,
        anchor="w",
    ).pack(fill="x", pady=(2, 2))

    ctk.CTkLabel(
        left_col,
        text=report.overall_summary,
        font=ctk.CTkFont(family="SF Pro Text", size=12),
        text_color=COLOR_TEXT_PRIMARY,
        justify="left",
        wraplength=500,
        anchor="w",
    ).pack(fill="x")

    right_col = ctk.CTkFrame(top_row, fg_color="transparent")
    right_col.pack(side="right", padx=(10, 0))

    app.quick_opt_btn = ctk.CTkButton(
        right_col,
        text="⚡ Optimizar Finder y DNS",
        font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
        fg_color=COLOR_ACCENT_BLUE,
        hover_color=COLOR_ACCENT_BLUE_HOVER,
        text_color="#FFFFFF",
        width=205,
        height=32,
        corner_radius=8,
        command=app.run_quick_optimizations_async,
    )
    app.quick_opt_btn.pack(pady=(0, 5))

    btn_sub_row = ctk.CTkFrame(right_col, fg_color="transparent")
    btn_sub_row.pack(fill="x")

    app.reaudit_boot_btn = ctk.CTkButton(
        btn_sub_row,
        text="🔄 Re-auditar",
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color="#2E343B",
        hover_color="#3B424B",
        text_color=COLOR_TEXT_PRIMARY,
        width=98,
        height=28,
        corner_radius=7,
        command=lambda: app.refresh_boot_diagnostics_async(render_when_done=True),
    )
    app.reaudit_boot_btn.pack(side="left", padx=(0, 6))

    can_revert = has_recorded_tweaks()
    ctk.CTkButton(
        btn_sub_row,
        text="↩️ Revertir",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        fg_color="#3A2810" if can_revert else COLOR_DISABLED_BTN_BG,
        hover_color="#523816",
        text_color=COLOR_WARNING_AMBER if can_revert else COLOR_DISABLED_BTN_TEXT,
        text_color_disabled=COLOR_DISABLED_BTN_TEXT,
        width=101,
        height=28,
        corner_radius=7,
        state="normal" if can_revert else "disabled",
        command=app.revert_tweaks_async,
    ).pack(side="right")

    # 2. Boot Phases 3-Column Strip
    phases_grid = ctk.CTkFrame(parent, fg_color="transparent")
    phases_grid.pack(fill="x", padx=8, pady=(0, 10))
    phases_grid.grid_columnconfigure((0, 1, 2), weight=1, uniform="boot_phases")

    create_telemetry_bento_card(
        parent=phases_grid,
        col=0,
        title="1️⃣ FASE KERNEL ➔ LOGINWINDOW",
        main_value=f"{report.kernel_to_login_sec} seg",
        sub_value="Arranque APFS, drivers y demonios base",
        progress=min(1.0, max(0.08, report.kernel_to_login_sec / 45.0)),
        bar_color=COLOR_SUCCESS_GREEN if report.kernel_to_login_sec <= 22 else COLOR_WARNING_AMBER,
    )

    create_telemetry_bento_card(
        parent=phases_grid,
        col=1,
        title="2️⃣ FASE CONTRASEÑA ➔ ESCRITORIO",
        main_value=f"{report.login_to_desktop_sec} seg",
        sub_value="Carga de Dock, Finder y perfil de usuario",
        progress=min(1.0, max(0.08, report.login_to_desktop_sec / 25.0)),
        bar_color=COLOR_SUCCESS_GREEN if report.login_to_desktop_sec <= 8 else COLOR_DANGER_RED,
    )

    create_telemetry_bento_card(
        parent=phases_grid,
        col=2,
        title="⏱️ TIEMPO ACTIVO DESDE ARRANQUE",
        main_value=report.uptime_str,
        sub_value=f"Total arranque medido: ~{report.total_boot_sec}s",
        progress=0.35,
        bar_color=COLOR_ACCENT_BLUE,
    )

    ctk.CTkLabel(
        parent,
        text="AUDITORÍA DE FRENOS DE ARRANQUE Y ACTIVIDAD EN SEGUNDO PLANO:",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x", padx=12, pady=(2, 4))

    for b_card in report.cards:
        create_boot_issue_card(app, parent, b_card)

    if app.get_filtered_items():
        ctk.CTkLabel(
            parent,
            text="AGENTES HUÉRFANOS Y CACHÉS DE ESTADO DE VENTANAS EN DISCO:",
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(10, 4))


def create_boot_issue_card(
    app: AeroSystemCleanerApp, parent: ctk.CTkScrollableFrame, item: BootIssueCard
) -> None:
    if item.status == "ok":
        border_col = "#244A32"
        pill_bg = "#1B3B28"
        pill_fg = COLOR_SUCCESS_GREEN
    elif item.status == "warn":
        border_col = "#5E4318"
        pill_bg = "#3A2810"
        pill_fg = COLOR_WARNING_AMBER
    else:
        border_col = "#7A2E2A"
        pill_bg = "#3D1C1A"
        pill_fg = "#FF8A80"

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
        text=item.title,
        font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
        text_color=COLOR_TEXT_PRIMARY,
        anchor="w",
    ).pack(side="left")

    ctk.CTkLabel(
        top_line,
        text=f"  {item.status_badge}  ",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        fg_color=pill_bg,
        text_color=pill_fg,
        corner_radius=6,
    ).pack(side="left", padx=(8, 0))

    ctk.CTkLabel(
        top_line,
        text=f"  {item.metric_text}  ",
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color="#32323A",
        text_color=COLOR_TEXT_SECONDARY,
        corner_radius=6,
    ).pack(side="left", padx=(6, 0))

    ctk.CTkLabel(
        info_frame,
        text=item.description,
        font=ctk.CTkFont(family="SF Pro Text", size=12),
        text_color="#D0D0D6",
        justify="left",
        wraplength=540,
        anchor="w",
    ).pack(fill="x", pady=(4, 0))

    if item.action_label and item.action_key:
        right_frame = ctk.CTkFrame(card, fg_color="transparent")
        right_frame.grid(row=0, column=1, padx=(8, 14), pady=10, sticky="e")

        ctk.CTkButton(
            right_frame,
            text=item.action_label,
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_ACCENT_BLUE if item.status != "crit" else COLOR_DANGER_RED,
            hover_color=COLOR_ACCENT_BLUE_HOVER if item.status != "crit" else COLOR_DANGER_RED_HOVER,
            text_color="#FFFFFF",
            width=185,
            height=32,
            corner_radius=7,
            command=lambda k=item.action_key: app.run_boot_fix_action_async(k),
        ).pack(side="right")
