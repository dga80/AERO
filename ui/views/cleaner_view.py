from __future__ import annotations

from typing import TYPE_CHECKING
import customtkinter as ctk

from core.models import ModuleType, SafetyLevel, ScanItem
from core.utils import format_age, format_size, open_full_disk_access_settings, reveal_in_finder
from ui.theme import (
    COLOR_ACCENT_BLUE,
    COLOR_ACCENT_BLUE_HOVER,
    COLOR_BG_CARD,
    COLOR_BG_CARD_HOVER,
    COLOR_BORDER,
    COLOR_DANGER_RED,
    COLOR_SUCCESS_GREEN,
    COLOR_TEXT_PRIMARY,
    COLOR_TEXT_SECONDARY,
    COLOR_WARNING_AMBER,
)

if TYPE_CHECKING:
    from ui.app_window import AeroSystemCleanerApp


def render_tcc_permission_banner(parent: ctk.CTkScrollableFrame) -> None:
    """Renders a non-intrusive guidance banner when macOS TCC restricts Full Disk Access."""
    banner = ctk.CTkFrame(
        parent,
        fg_color="#302310",
        corner_radius=10,
        border_width=1,
        border_color=COLOR_WARNING_AMBER,
    )
    banner.pack(fill="x", padx=8, pady=(6, 8))

    row = ctk.CTkFrame(banner, fg_color="transparent")
    row.pack(fill="x", padx=14, pady=10)

    info = ctk.CTkFrame(row, fg_color="transparent")
    info.pack(side="left", fill="x", expand=True)

    ctk.CTkLabel(
        info,
        text="🔒 Permiso recomendado: Acceso Total al Disco (TCC de macOS)",
        font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
        text_color=COLOR_WARNING_AMBER,
        anchor="w",
    ).pack(fill="x")

    ctk.CTkLabel(
        info,
        text=(
            "macOS está limitando la lectura directa de ~/.Trash y algunos contenedores protegidos. "
            "Habilita AERO (o tu Terminal) en Acceso Total al Disco para máxima precisión."
        ),
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        text_color=COLOR_TEXT_PRIMARY,
        justify="left",
        wraplength=560,
        anchor="w",
    ).pack(fill="x", pady=(2, 0))

    ctk.CTkButton(
        row,
        text="⚙️ Abrir Ajustes",
        width=140,
        height=30,
        corner_radius=7,
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        fg_color=COLOR_WARNING_AMBER,
        hover_color="#D98300",
        text_color="#121214",
        command=open_full_disk_access_settings,
    ).pack(side="right", padx=(10, 0))


def render_tm_info_banner(app: AeroSystemCleanerApp, parent: ctk.CTkScrollableFrame) -> None:
    snap_count = len(app.tm_snapshots)
    banner = ctk.CTkFrame(
        parent,
        fg_color="#1D283A",
        corner_radius=10,
        border_width=1,
        border_color=COLOR_ACCENT_BLUE,
    )
    banner.pack(fill="x", padx=8, pady=(6, 10))

    row = ctk.CTkFrame(banner, fg_color="transparent")
    row.pack(fill="x", padx=14, pady=10)

    left = ctk.CTkFrame(row, fg_color="transparent")
    left.pack(side="left", fill="x", expand=True)

    ctk.CTkLabel(
        left,
        text=f"Time Machine (`tmutil listlocalsnapshots /`): {snap_count} instantánea(s) local(es)",
        font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
        text_color=COLOR_TEXT_PRIMARY,
        anchor="w",
    ).pack(fill="x", pady=(0, 2))

    if snap_count > 0:
        snaps_str = ", ".join(app.tm_snapshots[:4])
        if snap_count > 4:
            snaps_str += f" (+{snap_count - 4} más)"
        detail = (
            f"Instantáneas activas: {snaps_str}\n"
            "macOS las libera bajo presión de disco, o puedes purgarlas ahora mismo con permisos de administrador."
        )
    else:
        detail = "No hay instantáneas locales de Time Machine reteniendo espacio oculto en este momento."

    ctk.CTkLabel(
        left,
        text=detail,
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        text_color=COLOR_TEXT_SECONDARY,
        justify="left",
        wraplength=560,
        anchor="w",
    ).pack(fill="x")

    if snap_count > 0:
        ctk.CTkButton(
            row,
            text=f"⚡ Purgar ({snap_count})",
            width=145,
            height=32,
            corner_radius=7,
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_ACCENT_BLUE,
            hover_color=COLOR_ACCENT_BLUE_HOVER,
            text_color="#FFFFFF",
            state="disabled" if app.is_busy else "normal",
            command=app.purge_tm_snapshots_async,
        ).pack(side="right", padx=(10, 0))


def render_cleaner_items_view(app: AeroSystemCleanerApp, filtered: list[ScanItem]) -> None:
    """Renders the filtered/sorted ScanItem cards with pagination and per-item ignore/Finder actions."""
    parent = app.results_scroll

    if not app.has_full_disk_access and app.active_filter in (ModuleType.ALL, ModuleType.APP_REMNANTS):
        render_tcc_permission_banner(parent)

    if app.active_filter == ModuleType.DOWNLOADS_TM:
        render_tm_info_banner(app, parent)

    if not filtered:
        if app.active_filter == ModuleType.OPTIMIZATION:
            return
        empty_msg = (
            "Ningún resultado coincide con la búsqueda o filtro actual."
            if app.all_items
            else (
                "Haz clic en «🔍 Analizar Datos del Sistema» para escanear tu disco APFS,\n"
                f"o entra en «🚀 6. Monitor RAM, CPU y GPU» a la izquierda para optimizar tus {app.ram_label} de RAM en vivo."
            )
        )
        ctk.CTkLabel(
            parent,
            text=empty_msg,
            font=ctk.CTkFont(family="SF Pro Text", size=14),
            text_color=COLOR_TEXT_SECONDARY,
            justify="center",
        ).pack(pady=95, padx=20)
        return

    display_items = filtered[: app.display_limit]
    for item in display_items:
        create_item_row(app, parent, item)

    remaining = len(filtered) - len(display_items)
    if remaining > 0:
        more_btn = ctk.CTkButton(
            parent,
            text=f"Mostrar {min(200, remaining)} elementos más ({remaining} restantes)...",
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_BG_CARD_HOVER,
            hover_color=COLOR_BORDER,
            text_color=COLOR_TEXT_PRIMARY,
            height=34,
            corner_radius=8,
            command=app.load_more_items,
        )
        more_btn.pack(pady=12)


def create_item_row(app: AeroSystemCleanerApp, parent: ctk.CTkScrollableFrame, item: ScanItem) -> None:
    if item.safety_level == SafetyLevel.SAFE:
        border_col = "#244A32"
        badge_bg = "#1B3B28"
        badge_fg = COLOR_SUCCESS_GREEN
    else:
        border_col = COLOR_WARNING_AMBER
        badge_bg = "#3A2810"
        badge_fg = COLOR_WARNING_AMBER

    card = ctk.CTkFrame(
        parent,
        fg_color=COLOR_BG_CARD,
        corner_radius=10,
        border_width=1,
        border_color=border_col,
    )
    card.pack(fill="x", padx=8, pady=5)
    card.grid_columnconfigure(1, weight=1)

    var = app.checkbox_vars.get(item.id)
    if var is None:
        var = ctk.BooleanVar(value=item.selected)
        app.checkbox_vars[item.id] = var

    cb = ctk.CTkCheckBox(
        card,
        text="",
        variable=var,
        width=24,
        checkbox_width=20,
        checkbox_height=20,
        corner_radius=6,
        fg_color=COLOR_SUCCESS_GREEN if item.safety_level == SafetyLevel.SAFE else COLOR_ACCENT_BLUE,
        command=lambda i=item, v=var: app.on_item_toggled(i, v),
    )
    cb.grid(row=0, column=0, rowspan=3, padx=(14, 8), pady=12, sticky="ns")

    info_frame = ctk.CTkFrame(card, fg_color="transparent")
    info_frame.grid(row=0, column=1, padx=4, pady=10, sticky="ew")

    top_line = ctk.CTkFrame(info_frame, fg_color="transparent")
    top_line.pack(fill="x", anchor="w")

    ctk.CTkLabel(
        top_line,
        text=item.name,
        font=ctk.CTkFont(family="SF Pro Text", size=14, weight="bold"),
        text_color=COLOR_TEXT_PRIMARY,
        anchor="w",
    ).pack(side="left")

    ctk.CTkLabel(
        top_line,
        text=f"  {item.safety_badge}  ",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        fg_color=badge_bg,
        text_color=badge_fg,
        corner_radius=6,
    ).pack(side="left", padx=(8, 0))

    if item.category_tag:
        ctk.CTkLabel(
            top_line,
            text=f"  {item.category_tag}  ",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            fg_color="#32323A",
            text_color=COLOR_TEXT_SECONDARY,
            corner_radius=6,
        ).pack(side="left", padx=(6, 0))

    age_txt = format_age(item.mtime)
    if age_txt:
        ctk.CTkLabel(
            top_line,
            text=f"  🕒 {age_txt}  ",
            font=ctk.CTkFont(family="SF Pro Text", size=10),
            fg_color="#282830",
            text_color=COLOR_TEXT_SECONDARY,
            corner_radius=6,
        ).pack(side="left", padx=(6, 0))

    ctk.CTkLabel(
        info_frame,
        text=item.abbreviated_path,
        font=ctk.CTkFont(family="SF Mono", size=11),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x", pady=(2, 0))

    if item.description:
        ctk.CTkLabel(
            info_frame,
            text=item.description,
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            text_color="#D0D0D6",
            justify="left",
            wraplength=455,
            anchor="w",
        ).pack(fill="x", pady=(3, 0))

    if item.warning_label:
        warn_color = COLOR_SUCCESS_GREEN if item.safety_level == SafetyLevel.SAFE else COLOR_WARNING_AMBER
        ctk.CTkLabel(
            info_frame,
            text=item.warning_label,
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            text_color=warn_color,
            justify="left",
            wraplength=455,
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

    right_frame = ctk.CTkFrame(card, fg_color="transparent")
    right_frame.grid(row=0, column=2, padx=(6, 14), pady=10, sticky="e")

    size_color = (
        COLOR_DANGER_RED
        if item.size_bytes >= 1024 ** 3
        else COLOR_WARNING_AMBER
        if item.size_bytes >= 250 * 1024 ** 2
        else COLOR_TEXT_PRIMARY
    )
    ctk.CTkLabel(
        right_frame,
        text=format_size(item.size_bytes),
        font=ctk.CTkFont(family="SF Pro Display", size=15, weight="bold"),
        text_color=size_color,
        width=90,
        anchor="e",
    ).pack(side="left", padx=(0, 10))

    ctk.CTkButton(
        right_frame,
        text="Finder",
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color="#32323A",
        hover_color="#42424E",
        text_color=COLOR_TEXT_PRIMARY,
        width=64,
        height=28,
        corner_radius=7,
        command=lambda p=item.path: reveal_in_finder(p),
    ).pack(side="left", padx=(0, 6))

    ctk.CTkButton(
        right_frame,
        text="Ignorar",
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color="#2A2A32",
        hover_color="#3A3A46",
        text_color=COLOR_TEXT_SECONDARY,
        width=62,
        height=28,
        corner_radius=7,
        command=lambda i=item: app.exclude_scan_item(i),
    ).pack(side="left")
