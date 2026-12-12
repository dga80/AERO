from tkinter import filedialog
from typing import Callable
import customtkinter as ctk

from core.security_scanner import get_ignored_paths, remove_ignored_path
from core.utils import (
    abbreviate_path,
    add_custom_project_root,
    add_excluded_path,
    format_size,
    get_cleaning_history,
    get_project_roots,
    has_recorded_tweaks,
    load_excluded_paths,
    remove_excluded_path,
    revert_macos_optimizations,
)
from ui.theme import (
    COLOR_ACCENT_BLUE,
    COLOR_ACCENT_BLUE_HOVER,
    COLOR_BG_CARD,
    COLOR_BG_CARD_HOVER,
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


class ConfirmTrashDialog(ctk.CTkToplevel):
    """Native-styled modal confirmation dialog before sending items to the macOS Trash."""

    def __init__(
        self,
        parent: ctk.CTk,
        items_count: int,
        total_size_str: str,
        review_items_selected: list[str],
        on_confirm: Callable[[], None],
    ) -> None:
        super().__init__(parent)
        self.title("Confirmar limpieza segura")
        height = 335 if review_items_selected else 250
        self.geometry(f"500x{height}")
        self.resizable(False, False)
        self.configure(fg_color=COLOR_BG_SIDEBAR)
        self.transient(parent)
        self.grab_set()

        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - 250
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (height // 2)
        self.geometry(f"+{max(x, 100)}+{max(y, 100)}")

        self.on_confirm = on_confirm

        container = ctk.CTkFrame(self, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=24, pady=20)

        ctk.CTkLabel(
            container,
            text=f"¿Enviar {items_count} elemento(s) a la Papelera?",
            font=ctk.CTkFont(family="SF Pro Display", size=17, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(
            container,
            text=(
                f"Espacio que se moverá a la Papelera: {total_size_str}\n"
                "Todo se envía a la Papelera de tu Mac (no se destruye permanentemente), "
                "por lo que siempre podrás restaurarlo o vaciar la Papelera después."
            ),
            font=ctk.CTkFont(family="SF Pro Text", size=13),
            text_color=COLOR_TEXT_SECONDARY,
            justify="left",
            wraplength=450,
            anchor="w",
        ).pack(fill="x", pady=(0, 10))

        if review_items_selected:
            preview = ", ".join(review_items_selected[:3])
            if len(review_items_selected) > 3:
                preview += f" (+{len(review_items_selected) - 3} más)"
            warn_frame = ctk.CTkFrame(
                container,
                fg_color="#3A2810",
                corner_radius=8,
                border_width=1,
                border_color=COLOR_WARNING_AMBER,
            )
            warn_frame.pack(fill="x", pady=(0, 12))
            ctk.CTkLabel(
                warn_frame,
                text=(
                    f"🟡 Incluye elementos de revisión manual ({preview}).\n"
                    "Verifica que no necesites esos entornos, archivos o carpetas antes de vaciar la Papelera."
                ),
                font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
                text_color=COLOR_WARNING_AMBER,
                justify="left",
                wraplength=425,
            ).pack(padx=12, pady=10, anchor="w")

        btn_frame = ctk.CTkFrame(container, fg_color="transparent")
        btn_frame.pack(fill="x", side="bottom")

        ctk.CTkButton(
            btn_frame,
            text="Cancelar",
            fg_color="#3A3A40",
            hover_color="#484850",
            text_color=COLOR_TEXT_PRIMARY,
            width=120,
            height=36,
            corner_radius=8,
            command=self.destroy,
        ).pack(side="right", padx=(10, 0))

        ctk.CTkButton(
            btn_frame,
            text="Sí, mover a la Papelera",
            fg_color=COLOR_DANGER_RED,
            hover_color=COLOR_DANGER_RED_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
            width=190,
            height=36,
            corner_radius=8,
            command=self._confirm,
        ).pack(side="right")

    def _confirm(self) -> None:
        self.grab_release()
        self.destroy()
        self.on_confirm()


class ConfirmEmptyTrashDialog(ctk.CTkToplevel):
    """Modal confirmation before permanently emptying the macOS Trash (~/.Trash)."""

    def __init__(
        self,
        parent: ctk.CTk,
        trash_size_str: str,
        on_confirm: Callable[[], None],
    ) -> None:
        super().__init__(parent)
        self.title("Vaciar Papelera del Mac")
        self.geometry("460x235")
        self.resizable(False, False)
        self.configure(fg_color=COLOR_BG_SIDEBAR)
        self.transient(parent)
        self.grab_set()

        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - 230
        y = parent.winfo_y() + (parent.winfo_height() // 2) - 118
        self.geometry(f"+{max(x, 100)}+{max(y, 100)}")

        self.on_confirm = on_confirm

        container = ctk.CTkFrame(self, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=24, pady=20)

        ctk.CTkLabel(
            container,
            text=f"¿Vaciar definitivamente la Papelera ({trash_size_str})?",
            font=ctk.CTkFont(family="SF Pro Display", size=16, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        ctk.CTkLabel(
            container,
            text=(
                "Al vaciar la Papelera de macOS, estos archivos se eliminarán de forma definitiva "
                "y los gigas pasarán inmediatamente a estar libres en tu disco APFS."
            ),
            font=ctk.CTkFont(family="SF Pro Text", size=13),
            text_color=COLOR_TEXT_SECONDARY,
            justify="left",
            wraplength=410,
            anchor="w",
        ).pack(fill="x", pady=(0, 14))

        btn_frame = ctk.CTkFrame(container, fg_color="transparent")
        btn_frame.pack(fill="x", side="bottom")

        ctk.CTkButton(
            btn_frame,
            text="Cancelar",
            fg_color="#3A3A40",
            hover_color="#484850",
            text_color=COLOR_TEXT_PRIMARY,
            width=115,
            height=35,
            corner_radius=8,
            command=self.destroy,
        ).pack(side="right", padx=(10, 0))

        ctk.CTkButton(
            btn_frame,
            text="Vaciar Papelera ahora",
            fg_color=COLOR_DANGER_RED,
            hover_color=COLOR_DANGER_RED_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="SF Pro Text", size=13, weight="bold"),
            width=185,
            height=35,
            corner_radius=8,
            command=self._confirm,
        ).pack(side="right")

    def _confirm(self) -> None:
        self.grab_release()
        self.destroy()
        self.on_confirm()


class HistoryAndExclusionsDialog(ctk.CTkToplevel):
    """Modal manager for Cleaning History, Reversible Tweaks, Scanner Exclusions & Antivirus Allowlist."""

    def __init__(
        self,
        parent: ctk.CTk,
        on_state_changed: Callable[[str], None],
    ) -> None:
        super().__init__(parent)
        self.title("Historial, Exclusiones y Ajustes Reversibles — AERO")
        self.geometry("720x590")
        self.minsize(640, 500)
        self.configure(fg_color=COLOR_BG_SIDEBAR)
        self.transient(parent)
        self.grab_set()

        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - 360
        y = parent.winfo_y() + (parent.winfo_height() // 2) - 295
        self.geometry(f"+{max(x, 80)}+{max(y, 80)}")

        self.on_state_changed = on_state_changed

        self.body = ctk.CTkScrollableFrame(
            self,
            fg_color=COLOR_BG_SIDEBAR,
            corner_radius=0,
        )
        self.body.pack(fill="both", expand=True, padx=16, pady=(14, 10))

        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.pack(fill="x", padx=20, pady=(0, 14))

        self.feedback_lbl = ctk.CTkLabel(
            footer,
            text="",
            font=ctk.CTkFont(family="SF Pro Text", size=12),
            text_color=COLOR_SUCCESS_GREEN,
            anchor="w",
        )
        self.feedback_lbl.pack(side="left")

        ctk.CTkButton(
            footer,
            text="Cerrar",
            width=110,
            height=34,
            corner_radius=8,
            fg_color="#3A3A40",
            hover_color="#484850",
            command=self.destroy,
        ).pack(side="right")

        self._render_sections()

    def _render_sections(self) -> None:
        for w in self.body.winfo_children():
            w.destroy()

        # 1. History & Revert Tweaks Card
        lifetime_bytes, events = get_cleaning_history()
        hist_card = ctk.CTkFrame(
            self.body,
            fg_color=COLOR_BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        hist_card.pack(fill="x", padx=6, pady=(4, 10))

        h_top = ctk.CTkFrame(hist_card, fg_color="transparent")
        h_top.pack(fill="x", padx=14, pady=(12, 6))

        ctk.CTkLabel(
            h_top,
            text=f"📜 Historial Acumulado: {format_size(lifetime_bytes)} enviados a Papelera",
            font=ctk.CTkFont(family="SF Pro Display", size=15, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(side="left")

        can_revert = has_recorded_tweaks()
        ctk.CTkButton(
            h_top,
            text="↩️ Revertir Ajustes macOS",
            width=195,
            height=30,
            corner_radius=7,
            font=ctk.CTkFont(family="SF Pro Text", size=12, weight="bold"),
            fg_color=COLOR_WARNING_AMBER if can_revert else COLOR_DISABLED_BTN_BG,
            hover_color="#D98300",
            text_color="#121214" if can_revert else COLOR_DISABLED_BTN_TEXT,
            text_color_disabled=COLOR_DISABLED_BTN_TEXT,
            state="normal" if can_revert else "disabled",
            command=self._handle_revert_tweaks,
        ).pack(side="right")

        if events:
            for ev in events[:6]:
                size_part = f" ({format_size(ev['bytes_freed'])})" if ev.get("bytes_freed", 0) > 0 else ""
                line_txt = f"• [{ev.get('timestamp', '')}] {ev.get('action', '')} — {ev.get('items_count', 0)} elem.{size_part}"
                ctk.CTkLabel(
                    hist_card,
                    text=line_txt,
                    font=ctk.CTkFont(family="SF Pro Text", size=11),
                    text_color=COLOR_TEXT_SECONDARY,
                    anchor="w",
                ).pack(fill="x", padx=16, pady=1)
            ctk.CTkFrame(hist_card, fg_color="transparent", height=8).pack()
        else:
            ctk.CTkLabel(
                hist_card,
                text="Aún no se han registrado acciones de limpieza u optimización.",
                font=ctk.CTkFont(family="SF Pro Text", size=12),
                text_color=COLOR_TEXT_SECONDARY,
                anchor="w",
            ).pack(fill="x", padx=14, pady=(0, 12))

        # 2. Global Scanner Exclusions & Custom Project Folders
        excl_card = ctk.CTkFrame(
            self.body,
            fg_color=COLOR_BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        excl_card.pack(fill="x", padx=6, pady=(0, 10))

        e_top = ctk.CTkFrame(excl_card, fg_color="transparent")
        e_top.pack(fill="x", padx=14, pady=(12, 6))

        ctk.CTkLabel(
            e_top,
            text="🛡️ Carpetas Excluidas del Escáner (Lista Blanca)",
            font=ctk.CTkFont(family="SF Pro Display", size=14, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(side="left")

        ctk.CTkButton(
            e_top,
            text="+ Excluir Carpeta...",
            width=145,
            height=28,
            corner_radius=7,
            font=ctk.CTkFont(family="SF Pro Text", size=11, weight="bold"),
            fg_color=COLOR_ACCENT_BLUE,
            hover_color=COLOR_ACCENT_BLUE_HOVER,
            command=self._pick_exclusion_folder,
        ).pack(side="right", padx=(6, 0))

        ctk.CTkButton(
            e_top,
            text="+ Carpeta Proyectos...",
            width=155,
            height=28,
            corner_radius=7,
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            fg_color=COLOR_BG_CARD_HOVER,
            hover_color=COLOR_BORDER,
            command=self._pick_project_root_folder,
        ).pack(side="right")

        proj_roots = [abbreviate_path(p) for p in get_project_roots()]
        roots_txt = ", ".join(proj_roots) if proj_roots else "Ninguna detectada"
        ctk.CTkLabel(
            excl_card,
            text=f"Raíces de proyectos inspeccionadas: {roots_txt}",
            font=ctk.CTkFont(family="SF Pro Text", size=11),
            text_color=COLOR_TEXT_SECONDARY,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(0, 6))

        excluded = sorted(load_excluded_paths())
        if not excluded:
            ctk.CTkLabel(
                excl_card,
                text="No hay rutas excluidas. Puedes pulsar «Ignorar» en cualquier resultado del escáner.",
                font=ctk.CTkFont(family="SF Pro Text", size=12),
                text_color=COLOR_TEXT_SECONDARY,
                anchor="w",
            ).pack(fill="x", padx=14, pady=(0, 12))
        else:
            for p in excluded:
                row = ctk.CTkFrame(excl_card, fg_color="transparent")
                row.pack(fill="x", padx=14, pady=2)
                ctk.CTkLabel(
                    row,
                    text=abbreviate_path(p),
                    font=ctk.CTkFont(family="SF Mono", size=11),
                    text_color=COLOR_TEXT_PRIMARY,
                    anchor="w",
                ).pack(side="left", fill="x", expand=True)
                ctk.CTkButton(
                    row,
                    text="Quitar",
                    width=68,
                    height=24,
                    corner_radius=6,
                    font=ctk.CTkFont(family="SF Pro Text", size=11),
                    fg_color="#3A2828",
                    hover_color=COLOR_DANGER_RED,
                    command=lambda path=p: self._remove_exclusion(path),
                ).pack(side="right")
            ctk.CTkFrame(excl_card, fg_color="transparent", height=8).pack()

        # 3. Security Trusted Paths (ignored_paths.json)
        sec_card = ctk.CTkFrame(
            self.body,
            fg_color=COLOR_BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        sec_card.pack(fill="x", padx=6, pady=(0, 6))

        ctk.CTkLabel(
            sec_card,
            text="✓ Rutas Confiables del Escáner Antivirus",
            font=ctk.CTkFont(family="SF Pro Display", size=14, weight="bold"),
            text_color=COLOR_TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(12, 6))

        trusted = get_ignored_paths()
        if not trusted:
            ctk.CTkLabel(
                sec_card,
                text="Ninguna alerta marcada como confiable actualmente.",
                font=ctk.CTkFont(family="SF Pro Text", size=12),
                text_color=COLOR_TEXT_SECONDARY,
                anchor="w",
            ).pack(fill="x", padx=14, pady=(0, 12))
        else:
            for tp in trusted:
                row = ctk.CTkFrame(sec_card, fg_color="transparent")
                row.pack(fill="x", padx=14, pady=2)
                ctk.CTkLabel(
                    row,
                    text=abbreviate_path(tp),
                    font=ctk.CTkFont(family="SF Mono", size=11),
                    text_color=COLOR_TEXT_PRIMARY,
                    anchor="w",
                ).pack(side="left", fill="x", expand=True)
                ctk.CTkButton(
                    row,
                    text="Revocar",
                    width=74,
                    height=24,
                    corner_radius=6,
                    font=ctk.CTkFont(family="SF Pro Text", size=11),
                    fg_color="#3A2828",
                    hover_color=COLOR_DANGER_RED,
                    command=lambda path=tp: self._revoke_trusted(path),
                ).pack(side="right")
            ctk.CTkFrame(sec_card, fg_color="transparent", height=8).pack()

    def _handle_revert_tweaks(self) -> None:
        ok, msg = revert_macos_optimizations()
        self.feedback_lbl.configure(
            text=msg,
            text_color=COLOR_SUCCESS_GREEN if ok else COLOR_WARNING_AMBER,
        )
        self._render_sections()
        self.on_state_changed(msg)

    def _pick_exclusion_folder(self) -> None:
        d = filedialog.askdirectory(title="Selecciona carpeta para excluir siempre del escáner")
        if d:
            _, msg = add_excluded_path(d)
            self.feedback_lbl.configure(text=msg, text_color=COLOR_SUCCESS_GREEN)
            self._render_sections()
            self.on_state_changed(msg)

    def _pick_project_root_folder(self) -> None:
        d = filedialog.askdirectory(title="Selecciona tu carpeta raíz de proyectos (ej. ~/Developer)")
        if d:
            add_custom_project_root(d)
            msg = f"Añadida carpeta de proyectos: {abbreviate_path(d)}"
            self.feedback_lbl.configure(text=msg, text_color=COLOR_SUCCESS_GREEN)
            self._render_sections()
            self.on_state_changed(msg)

    def _remove_exclusion(self, path: str) -> None:
        _, msg = remove_excluded_path(path)
        self.feedback_lbl.configure(text=msg, text_color=COLOR_SUCCESS_GREEN)
        self._render_sections()
        self.on_state_changed(msg)

    def _revoke_trusted(self, path: str) -> None:
        _, msg = remove_ignored_path(path)
        self.feedback_lbl.configure(text=msg, text_color=COLOR_SUCCESS_GREEN)
        self._render_sections()
        self.on_state_changed(msg)
