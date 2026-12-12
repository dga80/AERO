from __future__ import annotations

from typing import TYPE_CHECKING
import customtkinter as ctk

from core.security_scanner import ThreatFinding, get_ignored_paths
from core.utils import format_size, reveal_in_finder
from ui.theme import (
    COLOR_ACCENT_BLUE,
    COLOR_ACCENT_BLUE_HOVER,
    COLOR_BG_CARD,
    COLOR_BG_CARD_HOVER,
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

if TYPE_CHECKING:
    from ui.app_window import AeroSystemCleanerApp


def render_security_view(app: AeroSystemCleanerApp) -> None:
    parent = app.results_scroll
    status_obj = app.security_status
    if status_obj is None:
        ctk.CTkLabel(
            parent,
            text="⏳ Verificando motor ClamAV, base de firmas y protecciones nativas de macOS...",
            font=ctk.CTkFont(family="SF Pro Text", size=14),
            text_color=COLOR_TEXT_SECONDARY,
        ).pack(pady=95)
        return

    active_findings = (
        [f for f in app.security_report.findings if not f.trashed]
        if app.security_report
        else []
    )
    if app.security_report:
        app.count_label.configure(
            text=f"{len(active_findings)} alerta(s) activa(s) • {app.security_report.files_scanned} archivos analizados"
        )
    else:
        app.count_label.configure(text="Escáner Antivirus y Auditoría macOS")

    if active_findings:
        accent = COLOR_DANGER_RED
        bg_tint = "#361918"
        hero_title = f"⚠️ {len(active_findings)} Posible(s) Amenaza(s) Detectada(s)"
    elif status_obj.clamav_installed and status_obj.db_ready:
        accent = COLOR_SUCCESS_GREEN
        bg_tint = "#162920"
        hero_title = "🛡️ Motor Antivirus ClamAV + Auditoría macOS Listos"
    else:
        accent = COLOR_WARNING_AMBER
        bg_tint = "#302310"
        hero_title = (
            "⚙️ Motor ClamAV no instalado (Auditoría macOS disponible)"
            if not status_obj.clamav_installed
            else "📥 Base de datos de firmas pendiente de descarga"
        )

    hero = ctk.CTkFrame(
        parent,
        fg_color=bg_tint,
        corner_radius=12,
        border_width=1,
        border_color=accent,
    )
    hero.pack(fill="x", padx=8, pady=(6, 8))

    top_row = ctk.CTkFrame(hero, fg_color="transparent")
    top_row.pack(fill="x", padx=16, pady=(14, 10))

    left_info = ctk.CTkFrame(top_row, fg_color="transparent")
    left_info.pack(side="left", fill="x", expand=True)

    ctk.CTkLabel(
        left_info,
        text="PROTECCIÓN CONTRA VIRUS, TROYANOS Y PERSISTENCIA MACOS",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x")

    ctk.CTkLabel(
        left_info,
        text=hero_title,
        font=ctk.CTkFont(family="SF Pro Display", size=19, weight="bold"),
        text_color=accent,
        anchor="w",
    ).pack(fill="x", pady=(2, 2))

    if status_obj.clamav_installed:
        db_info = (
            f"Base de datos: {status_obj.db_files_count} archivo(s) ({format_size(status_obj.db_total_size_bytes)}) "
            f"• Última actualización: {status_obj.db_last_updated}"
            if status_obj.db_ready
            else "Base de datos vacía. Pulsa «Actualizar Base de Datos» para descargar firmas oficiales."
        )
    else:
        db_info = (
            "ClamAV permite detectar virus y troyanos con firmas actualizables. "
            + (
                "Pulsa «Instalar ClamAV + DB» para configurarlo con Homebrew."
                if status_obj.brew_path
                else "Instala Homebrew o ClamAV para habilitar el escaneo por firmas."
            )
        )

    ctk.CTkLabel(
        left_info,
        text=db_info,
        font=ctk.CTkFont(family="SF Pro Text", size=12),
        text_color=COLOR_TEXT_PRIMARY,
        anchor="w",
        wraplength=540,
        justify="left",
    ).pack(fill="x", pady=(2, 0))

    if app.security_busy:
        ctk.CTkButton(
            top_row,
            text="⏹ Detener",
            width=120,
            height=36,
            corner_radius=8,
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_DANGER_RED,
            hover_color=COLOR_DANGER_RED_HOVER,
            command=app.cancel_security_task,
        ).pack(side="right", padx=(12, 0))
    elif not status_obj.clamav_installed:
        ctk.CTkButton(
            top_row,
            text="⬇️ Instalar ClamAV + DB",
            width=175,
            height=36,
            corner_radius=8,
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_ACCENT_BLUE,
            hover_color=COLOR_ACCENT_BLUE_HOVER,
            state="normal" if status_obj.brew_path else "disabled",
            command=app.install_clamav_async,
        ).pack(side="right", padx=(12, 0))
    else:
        ctk.CTkButton(
            top_row,
            text="🔄 Actualizar Base de Datos",
            width=190,
            height=36,
            corner_radius=8,
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_ACCENT_BLUE,
            hover_color=COLOR_ACCENT_BLUE_HOVER,
            command=app.update_virus_db_async,
        ).pack(side="right", padx=(12, 0))

    # Native macOS Security Posture Strip (SIP, Gatekeeper, XProtect, FileVault)
    if status_obj.posture:
        posture = status_obj.posture
        p_strip = ctk.CTkFrame(
            parent,
            fg_color=COLOR_BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        p_strip.pack(fill="x", padx=8, pady=(0, 8))
        p_row = ctk.CTkFrame(p_strip, fg_color="transparent")
        p_row.pack(fill="x", padx=14, pady=8)

        ctk.CTkLabel(
            p_row,
            text="BLINDAJE NATIVO MACOS:",
            font=ctk.CTkFont(family="SF Pro Text", size=10, weight="bold"),
            text_color=COLOR_TEXT_SECONDARY,
        ).pack(side="left", padx=(0, 10))

        pills = [
            ("SIP", posture.sip_enabled, "🟢 SIP Activo" if posture.sip_enabled else "🔴 SIP Desactivado"),
            ("Gatekeeper", posture.gatekeeper_enabled, "🟢 Gatekeeper Activo" if posture.gatekeeper_enabled else "🟠 Gatekeeper Off"),
            ("XProtect", True, f"🟢 XProtect {posture.xprotect_version}"),
            ("FileVault", posture.filevault_enabled, "🟢 FileVault On" if posture.filevault_enabled else "🟡 FileVault Off"),
        ]
        for _, ok_flag, label_txt in pills:
            ctk.CTkLabel(
                p_row,
                text=f"  {label_txt}  ",
                font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
                fg_color="#1B3B28" if ok_flag else "#3A2810",
                text_color=COLOR_SUCCESS_GREEN if ok_flag else COLOR_WARNING_AMBER,
                corner_radius=6,
            ).pack(side="left", padx=(0, 6))

        trusted_count = len(get_ignored_paths())
        if trusted_count > 0:
            ctk.CTkButton(
                p_row,
                text=f"✓ Confiables ({trusted_count})",
                width=120,
                height=24,
                corner_radius=6,
                font=ctk.CTkFont(family="SF Pro Text", size=11),
                fg_color=COLOR_BG_CARD_HOVER,
                hover_color=COLOR_BORDER,
                command=app.open_history_and_exclusions,
            ).pack(side="right")

    # Scan Actions Bar
    actions_card = ctk.CTkFrame(
        parent,
        fg_color=COLOR_BG_CARD,
        corner_radius=12,
        border_width=1,
        border_color=COLOR_BORDER,
    )
    actions_card.pack(fill="x", padx=8, pady=(0, 12))

    actions_inner = ctk.CTkFrame(actions_card, fg_color="transparent")
    actions_inner.pack(fill="x", padx=14, pady=12)

    can_clamscan = (not app.security_busy) and status_obj.clamav_installed and status_obj.db_ready
    can_audit = not app.security_busy

    ctk.CTkButton(
        actions_inner,
        text="⚡ Escaneo Rápido (Descargas, Escritorio y Arranque)",
        height=36,
        corner_radius=8,
        font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
        fg_color=COLOR_SUCCESS_GREEN if can_clamscan else COLOR_DISABLED_BTN_BG,
        hover_color="#25B84B",
        text_color="#111113" if can_clamscan else COLOR_DISABLED_BTN_TEXT,
        state="normal" if can_clamscan else "disabled",
        command=lambda: app.run_security_scan_async("Escaneo Rápido", include_macos_audit=True),
    ).pack(side="left", padx=(0, 8))

    ctk.CTkButton(
        actions_inner,
        text="📁 Escanear Carpeta...",
        height=36,
        corner_radius=8,
        font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
        fg_color=COLOR_BG_CARD_HOVER,
        hover_color=COLOR_BORDER,
        state="normal" if can_clamscan else "disabled",
        command=app.pick_and_scan_custom_target,
    ).pack(side="left", padx=(0, 8))

    ctk.CTkButton(
        actions_inner,
        text="🔎 Auditoría macOS (Sin ClamAV)",
        height=36,
        corner_radius=8,
        font=ctk.CTkFont(family="SF Pro Text", size=12),
        fg_color=COLOR_BG_CARD_HOVER,
        hover_color=COLOR_BORDER,
        state="normal" if can_audit else "disabled",
        command=lambda: app.run_security_scan_async("audit_only", include_macos_audit=True),
    ).pack(side="left")

    if not app.security_report:
        info_card = ctk.CTkFrame(
            parent,
            fg_color=COLOR_BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        info_card.pack(fill="x", padx=8, pady=4)
        ctk.CTkLabel(
            info_card,
            text=(
                "Qué analiza esta sección:\n"
                "• Firmas oficiales de ClamAV (virus, troyanos, adware y scripts maliciosos) con base de datos actualizable.\n"
                "• Auditoría nativa de macOS: LaunchAgents/LaunchDaemons sospechosos, scripts ocultos y binarios sin firma en zonas de riesgo.\n"
                "• Verificación de blindaje del sistema: SIP (`csrutil`), Gatekeeper (`spctl`), firmas XProtect y cifrado FileVault.\n\n"
                "Nota: Este es un escáner bajo demanda; puedes gestionar rutas marcadas como «Confiar» desde Historial y Exclusiones."
            ),
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            text_color=COLOR_TEXT_SECONDARY,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=16, pady=16)
        return

    rep = app.security_report
    summary_text = (
        f"Último análisis ({rep.mode}) • {rep.started_at} • Duración: {rep.duration_sec}s • "
        f"Archivos analizados: {rep.files_scanned}"
    )
    ctk.CTkLabel(
        parent,
        text=summary_text,
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x", padx=12, pady=(2, 8))

    if rep.error_message:
        err_card = ctk.CTkFrame(
            parent,
            fg_color="#302310",
            corner_radius=10,
            border_width=1,
            border_color=COLOR_WARNING_AMBER,
        )
        err_card.pack(fill="x", padx=8, pady=4)
        ctk.CTkLabel(
            err_card,
            text=f"⚠️ {rep.error_message}",
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            text_color=COLOR_WARNING_AMBER,
            anchor="w",
        ).pack(fill="x", padx=14, pady=12)
        return

    if not active_findings:
        clean_card = ctk.CTkFrame(
            parent,
            fg_color="#162920",
            corner_radius=12,
            border_width=1,
            border_color=COLOR_SUCCESS_GREEN,
        )
        clean_card.pack(fill="x", padx=8, pady=6)
        ctk.CTkLabel(
            clean_card,
            text="✓ No se detectaron virus, troyanos ni persistencia sospechosa en las rutas analizadas.",
            font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
            text_color=COLOR_SUCCESS_GREEN,
            anchor="w",
        ).pack(fill="x", padx=16, pady=16)
        return

    recommended_fixable = [
        f for f in active_findings if f.can_trash and f.recommendation in ("delete", "disable")
    ]
    if recommended_fixable:
        auto_card = ctk.CTkFrame(
            parent,
            fg_color="#2A1B1A",
            corner_radius=12,
            border_width=1,
            border_color=COLOR_DANGER_RED,
        )
        auto_card.pack(fill="x", padx=8, pady=(0, 8))

        auto_row = ctk.CTkFrame(auto_card, fg_color="transparent")
        auto_row.pack(fill="x", padx=14, pady=10)

        ctk.CTkLabel(
            auto_row,
            text=(
                f"🧠 Asistente Automático AERO: {len(recommended_fixable)} elemento(s) recomendado(s) "
                "para eliminar/desactivar de forma segura (se envían a la Papelera, nunca se borran a ciegas)."
            ),
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
            wraplength=540,
            justify="left",
        ).pack(side="left", fill="x", expand=True)

        ctk.CTkButton(
            auto_row,
            text=f"🛡️ Solucionar {len(recommended_fixable)} Ahora",
            width=185,
            height=34,
            corner_radius=8,
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_DANGER_RED,
            hover_color=COLOR_DANGER_RED_HOVER,
            state="disabled" if app.security_busy else "normal",
            command=app.auto_fix_recommended_findings_async,
        ).pack(side="right", padx=(10, 0))

    for finding in active_findings:
        create_threat_card(app, parent, finding)


def create_threat_card(
    app: AeroSystemCleanerApp, parent: ctk.CTkScrollableFrame, finding: ThreatFinding
) -> None:
    is_critical = finding.severity == "critical"
    border_col = COLOR_DANGER_RED if is_critical else COLOR_WARNING_AMBER

    card = ctk.CTkFrame(
        parent,
        fg_color=COLOR_BG_CARD,
        corner_radius=10,
        border_width=1,
        border_color=border_col,
    )
    card.pack(fill="x", padx=8, pady=4)

    row = ctk.CTkFrame(card, fg_color="transparent")
    row.pack(fill="x", padx=14, pady=10)

    left = ctk.CTkFrame(row, fg_color="transparent")
    left.pack(side="left", fill="x", expand=True)

    badge_text = f"{'🔴 CRÍTICO' if is_critical else '🟠 REVISAR'} • {finding.source}"
    ctk.CTkLabel(
        left,
        text=f"{badge_text} — {finding.threat_name}",
        font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
        text_color=border_col,
        anchor="w",
    ).pack(fill="x")

    ctk.CTkLabel(
        left,
        text=finding.path,
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        text_color=COLOR_TEXT_PRIMARY,
        anchor="w",
    ).pack(fill="x", pady=(2, 1))

    ctk.CTkLabel(
        left,
        text=f"{finding.recommendation_badge}  •  Firma: {finding.publisher}",
        font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
        text_color=COLOR_SUCCESS_GREEN if finding.recommendation == "review" else border_col,
        anchor="w",
    ).pack(fill="x", pady=(4, 1))

    if finding.recommendation_reason:
        ctk.CTkLabel(
            left,
            text=f"💡 Qué hacer: {finding.recommendation_reason}",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
            wraplength=580,
            justify="left",
        ).pack(fill="x", pady=(1, 2))

    ctk.CTkLabel(
        left,
        text=finding.detail,
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
        wraplength=580,
        justify="left",
    ).pack(fill="x")

    btns = ctk.CTkFrame(row, fg_color="transparent")
    btns.pack(side="right", padx=(10, 0))

    ctk.CTkButton(
        btns,
        text="Finder",
        width=60,
        height=28,
        corner_radius=6,
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color=COLOR_BG_CARD_HOVER,
        hover_color=COLOR_BORDER,
        command=lambda p=finding.path: reveal_in_finder(p),
    ).pack(side="left", padx=(0, 6))

    ctk.CTkButton(
        btns,
        text="✓ Confiar",
        width=74,
        height=28,
        corner_radius=6,
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        fg_color="#1F3D2B",
        hover_color="#28523A",
        text_color=COLOR_SUCCESS_GREEN,
        state="disabled" if app.security_busy else "normal",
        command=lambda f=finding: app.ignore_security_finding(f),
    ).pack(side="left", padx=(0, 6))

    if finding.can_trash:
        trash_label = "🗑️ Desactivar" if finding.path.endswith(".plist") else "🗑️ Papelera"
        ctk.CTkButton(
            btns,
            text=trash_label,
            width=98,
            height=28,
            corner_radius=6,
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            fg_color=COLOR_DANGER_RED,
            hover_color=COLOR_DANGER_RED_HOVER,
            state="disabled" if app.security_busy else "normal",
            command=lambda f=finding: app.trash_security_finding_async(f),
        ).pack(side="left")
