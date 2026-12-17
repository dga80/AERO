"""Security & Malware Scanner Window for AERO PC."""

from __future__ import annotations

import threading
from pathlib import Path
from tkinter import filedialog
from typing import Optional

import customtkinter as ctk

from core.malware_scanner import (
    QUARANTINE_DIR,
    ScanSummary,
    ThreatFinding,
    quarantine_threat,
    run_malware_scan,
    trash_threat,
)

COLOR_BG_MAIN = "#121215"
COLOR_BG_CARD = "#1E1E24"
COLOR_BORDER = "#2E2E36"
COLOR_ACCENT = "#0A84FF"
COLOR_DANGER = "#FF453A"
COLOR_SUCCESS = "#30D158"
COLOR_WARNING = "#FFD60A"
COLOR_TEXT = "#F5F5F7"
COLOR_TEXT_DIM = "#8E8E93"


class SecurityScannerWindow(ctk.CTkToplevel):
    """Interactive MalwareBazaar + Local Heuristic Antivirus Scanner."""

    def __init__(self, parent: ctk.CTk) -> None:
        super().__init__(parent)
        self.title("🛡️ Escáner Antivirus — MalwareBazaar (abuse.ch) + Heurística")
        self.geometry("820x600")
        self.minsize(720, 500)
        self.configure(fg_color=COLOR_BG_MAIN)
        self.transient(parent)

        self._cancel_event: Optional[threading.Event] = None
        self._scanning = False

        self._build_ui()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # Header
        header = ctk.CTkFrame(self, fg_color=COLOR_BG_CARD, corner_radius=12, border_width=1, border_color=COLOR_BORDER)
        header.grid(row=0, column=0, sticky="ew", padx=16, pady=(16, 8))

        ctk.CTkLabel(
            header,
            text="🛡️ Detector de Virus, Troyanos y Amenazas",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=COLOR_TEXT,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(12, 2))

        ctk.CTkLabel(
            header,
            text="Base de datos gratuita MalwareBazaar (abuse.ch) por hash SHA-256 + heurística local (doble extensión y persistencia).",
            font=ctk.CTkFont(size=12),
            text_color=COLOR_TEXT_DIM,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(0, 10))

        # Controls
        ctrl = ctk.CTkFrame(self, fg_color=COLOR_BG_CARD, corner_radius=12, border_width=1, border_color=COLOR_BORDER)
        ctrl.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 8))

        btn_row = ctk.CTkFrame(ctrl, fg_color="transparent")
        btn_row.pack(fill="x", padx=12, pady=10)

        self.quick_scan_btn = ctk.CTkButton(
            btn_row,
            text="⚡ Escaneo Rápido",
            fg_color=COLOR_ACCENT,
            font=ctk.CTkFont(size=13, weight="bold"),
            height=36,
            command=lambda: self._start_scan(custom_dir=None, full_pc=False),
        )
        self.quick_scan_btn.pack(side="left", padx=(0, 8))

        self.full_scan_btn = ctk.CTkButton(
            btn_row,
            text="🖥️ Escaneo Completo (Todo el PC)",
            fg_color="#1F3D2B",
            hover_color="#28523A",
            text_color=COLOR_SUCCESS,
            font=ctk.CTkFont(size=13, weight="bold"),
            height=36,
            command=lambda: self._start_scan(custom_dir=None, full_pc=True),
        )
        self.full_scan_btn.pack(side="left", padx=(0, 8))

        self.folder_scan_btn = ctk.CTkButton(
            btn_row,
            text="📁 Escanear Carpeta...",
            fg_color="#2E2E36",
            hover_color="#3A3A44",
            height=36,
            command=self._choose_folder_and_scan,
        )
        self.folder_scan_btn.pack(side="left", padx=(0, 8))

        self.stop_btn = ctk.CTkButton(
            btn_row,
            text="⏹ Detener",
            fg_color=COLOR_DANGER,
            height=36,
            width=90,
            state="disabled",
            command=self._stop_scan,
        )
        self.stop_btn.pack(side="left")

        self.online_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            btn_row,
            text="Consultar MalwareBazaar Online",
            variable=self.online_var,
            font=ctk.CTkFont(size=12),
            text_color=COLOR_TEXT,
        ).pack(side="right", padx=8)

        # Progress & Status
        self.status_label = ctk.CTkLabel(
            ctrl,
            text="Listo para escanear. Cuarentena: " + str(QUARANTINE_DIR),
            font=ctk.CTkFont(size=11),
            text_color=COLOR_TEXT_DIM,
            anchor="w",
        )
        self.status_label.pack(fill="x", padx=14, pady=(0, 4))

        self.progress_bar = ctk.CTkProgressBar(ctrl, height=6)
        self.progress_bar.pack(fill="x", padx=14, pady=(0, 10))
        self.progress_bar.set(0)

        # Results list
        self.results_frame = ctk.CTkScrollableFrame(
            self,
            fg_color=COLOR_BG_CARD,
            corner_radius=12,
            border_width=1,
            border_color=COLOR_BORDER,
        )
        self.results_frame.grid(row=2, column=0, sticky="nsew", padx=16, pady=(0, 16))

        self._show_empty_state("Pulsa 'Escaneo Rápido' o elige una carpeta para buscar amenazas.")

    def _show_empty_state(self, msg: str, color: str = COLOR_TEXT_DIM) -> None:
        for w in self.results_frame.winfo_children():
            w.destroy()
        ctk.CTkLabel(
            self.results_frame,
            text=msg,
            font=ctk.CTkFont(size=13),
            text_color=color,
        ).pack(pady=40)

    def _choose_folder_and_scan(self) -> None:
        folder = filedialog.askdirectory(title="Seleccionar carpeta para escanear")
        if folder:
            self._start_scan(custom_dir=Path(folder))

    def _start_scan(self, custom_dir: Optional[Path], full_pc: bool = False) -> None:
        if self._scanning:
            return
        self._scanning = True
        self._cancel_event = threading.Event()
        self.quick_scan_btn.configure(state="disabled")
        self.full_scan_btn.configure(state="disabled")
        self.folder_scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.progress_bar.set(0)
        self._show_empty_state("Escaneando archivos y consultando base de datos...", COLOR_TEXT)

        def worker() -> None:
            summary = run_malware_scan(
                custom_dir=custom_dir,
                full_pc=full_pc,
                check_online=self.online_var.get(),
                progress_cb=lambda msg, pct: self.after(0, self._on_progress, msg, pct),
                cancel_event=self._cancel_event,
            )
            self.after(0, self._on_scan_complete, summary)

        threading.Thread(target=worker, daemon=True).start()

    def _stop_scan(self) -> None:
        if self._cancel_event:
            self._cancel_event.set()
        self.status_label.configure(text="Deteniendo escaneo...")

    def _on_progress(self, msg: str, pct: int) -> None:
        self.status_label.configure(text=msg)
        self.progress_bar.set(pct / 100.0)

    def _on_scan_complete(self, summary: ScanSummary) -> None:
        self._scanning = False
        self.quick_scan_btn.configure(state="normal")
        self.full_scan_btn.configure(state="normal")
        self.folder_scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.progress_bar.set(1.0)

        note = f" | {summary.online_db_note}" if summary.online_db_note else ""
        self.status_label.configure(
            text=(
                f"Completado en {summary.duration_seconds}s — "
                f"{summary.files_scanned} archivos analizados, "
                f"{summary.hashes_checked_online} hashes consultados en MalwareBazaar, "
                f"{len(summary.threats_found)} amenazas detectadas.{note}"
            )
        )

        if not summary.threats_found:
            self._show_empty_state("✅ No se detectaron virus, troyanos ni amenazas conocidas.", COLOR_SUCCESS)
            return

        for w in self.results_frame.winfo_children():
            w.destroy()

        for finding in summary.threats_found:
            self._render_finding_card(finding)

    def _render_finding_card(self, finding: ThreatFinding) -> None:
        card = ctk.CTkFrame(
            self.results_frame,
            fg_color="#25252D",
            corner_radius=10,
            border_width=1,
            border_color=COLOR_DANGER if finding.severity == "CRÍTICO" else COLOR_WARNING,
        )
        card.pack(fill="x", padx=8, pady=6)

        top = ctk.CTkFrame(card, fg_color="transparent")
        top.pack(fill="x", padx=12, pady=(8, 2))

        ctk.CTkLabel(
            top,
            text=f"[{finding.severity}] {finding.threat_type}",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=COLOR_DANGER if finding.severity == "CRÍTICO" else COLOR_WARNING,
        ).pack(side="left")

        ctk.CTkLabel(
            top,
            text=finding.source,
            font=ctk.CTkFont(size=11),
            text_color=COLOR_TEXT_DIM,
        ).pack(side="right")

        ctk.CTkLabel(
            card,
            text=f"Archivo: {finding.path}",
            font=ctk.CTkFont(size=11),
            text_color=COLOR_TEXT,
            anchor="w",
        ).pack(fill="x", padx=12)

        ctk.CTkLabel(
            card,
            text=f"Detalle: {finding.details} | SHA-256: {finding.sha256[:24]}...",
            font=ctk.CTkFont(size=11),
            text_color=COLOR_TEXT_DIM,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(0, 6))

        actions = ctk.CTkFrame(card, fg_color="transparent")
        actions.pack(fill="x", padx=12, pady=(0, 8))

        status_lbl = ctk.CTkLabel(actions, text="", font=ctk.CTkFont(size=11), text_color=COLOR_SUCCESS)
        status_lbl.pack(side="right", padx=8)

        def do_quarantine() -> None:
            ok, msg = quarantine_threat(finding)
            status_lbl.configure(text=msg, text_color=COLOR_SUCCESS if ok else COLOR_DANGER)

        def do_trash() -> None:
            ok, msg = trash_threat(finding)
            status_lbl.configure(text=msg, text_color=COLOR_SUCCESS if ok else COLOR_DANGER)

        if not finding.sha256.startswith("N/A (Registro)"):
            ctk.CTkButton(
                actions,
                text="🔒 Mover a Cuarentena",
                fg_color=COLOR_ACCENT,
                height=28,
                width=150,
                command=do_quarantine,
            ).pack(side="left", padx=(0, 8))

            ctk.CTkButton(
                actions,
                text="🗑️ Enviar a Papelera",
                fg_color=COLOR_DANGER,
                height=28,
                width=140,
                command=do_trash,
            ).pack(side="left")
