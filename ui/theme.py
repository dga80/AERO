from collections import deque
import tkinter as tk
from typing import Iterable, Optional
import customtkinter as ctk


# macOS Dark Mode Palette
COLOR_BG_MAIN = "#161618"
COLOR_BG_SIDEBAR = "#1E1E22"
COLOR_BG_CARD = "#242429"
COLOR_BG_CARD_HOVER = "#2C2C33"
COLOR_ACCENT_BLUE = "#0A84FF"
COLOR_ACCENT_BLUE_HOVER = "#0070E0"
COLOR_DANGER_RED = "#E0352B"
COLOR_DANGER_RED_HOVER = "#C2271E"
COLOR_DISABLED_BTN_BG = "#2A2A30"
COLOR_DISABLED_BTN_TEXT = "#7A7A85"
COLOR_WARNING_AMBER = "#FF9F0A"
COLOR_SUCCESS_GREEN = "#30D158"
COLOR_TEXT_PRIMARY = "#F5F5F7"
COLOR_TEXT_SECONDARY = "#98989D"
COLOR_BORDER = "#323238"


class SparklineCanvas(tk.Canvas):
    """Lightweight Tkinter Canvas rendering a smooth live telemetry sparkline (0..100%)."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        values: Iterable[float],
        line_color: str = COLOR_ACCENT_BLUE,
        bg_color: str = "#1B1B20",
        height: int = 34,
    ) -> None:
        super().__init__(
            master,
            height=height,
            bg=bg_color,
            highlightthickness=0,
            bd=0,
        )
        self._values = list(values)
        self._line_color = line_color
        self._bg_color = bg_color
        self._chart_height = height
        self.bind("<Configure>", lambda _e: self.redraw())

    def set_data(self, values: Iterable[float], line_color: Optional[str] = None) -> None:
        self._values = list(values)
        if line_color:
            self._line_color = line_color
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        w = max(self.winfo_width(), 120)
        h = max(self.winfo_height(), self._chart_height)
        pad = 3

        # Subtle baseline grid
        mid_y = h // 2
        self.create_line(0, mid_y, w, mid_y, fill="#282830", dash=(2, 3))

        pts = self._values
        if not pts:
            return
        if len(pts) == 1:
            pts = [pts[0], pts[0]]

        max_slots = max(len(pts) - 1, 1)
        coords: list[float] = []
        for idx, val in enumerate(pts):
            clamped = min(100.0, max(0.0, float(val)))
            x = (idx / max_slots) * (w - 2 * pad) + pad
            y = h - pad - (clamped / 100.0) * (h - 2 * pad)
            coords.extend((x, y))

        if len(coords) >= 4:
            poly_coords = [coords[0], h, *coords, coords[-2], h]
            self.create_polygon(*poly_coords, fill="#232936", outline="")
            self.create_line(*coords, fill=self._line_color, width=2, smooth=True)
            self.create_oval(
                coords[-2] - 2.5,
                coords[-1] - 2.5,
                coords[-2] + 2.5,
                coords[-1] + 2.5,
                fill=self._line_color,
                outline="",
            )


def create_telemetry_bento_card(
    parent: ctk.CTkFrame,
    col: int,
    title: str,
    main_value: str,
    sub_value: str,
    progress: float,
    bar_color: str,
    sparkline_values: Optional[deque[float]] = None,
) -> None:
    """Renders a standardized macOS Bento telemetry card with optional live sparkline history."""
    pad_x = (0, 6) if col == 0 else (6, 6) if col == 1 else (6, 0)
    card = ctk.CTkFrame(
        parent,
        fg_color=COLOR_BG_CARD,
        corner_radius=10,
        border_width=1,
        border_color=COLOR_BORDER,
    )
    card.grid(row=0, column=col, sticky="nsew", padx=pad_x, pady=2)

    ctk.CTkLabel(
        card,
        text=title,
        font=ctk.CTkFont(family="SF Pro Text", size=10, weight="bold"),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x", padx=14, pady=(10, 2))

    ctk.CTkLabel(
        card,
        text=main_value,
        font=ctk.CTkFont(family="SF Pro Display", size=16, weight="bold"),
        text_color=COLOR_TEXT_PRIMARY,
        anchor="w",
    ).pack(fill="x", padx=14)

    bar = ctk.CTkProgressBar(
        card,
        height=6,
        corner_radius=3,
        progress_color=bar_color,
        fg_color="#18181C",
    )
    bar.pack(fill="x", padx=14, pady=(6, 6))
    bar.set(progress)

    if sparkline_values is not None and len(sparkline_values) >= 1:
        spark = SparklineCanvas(
            card,
            values=sparkline_values,
            line_color=bar_color,
            bg_color="#1C1C21",
            height=30,
        )
        spark.pack(fill="x", padx=14, pady=(0, 6))

    ctk.CTkLabel(
        card,
        text=sub_value,
        font=ctk.CTkFont(family="SF Pro Text", size=11),
        text_color=COLOR_TEXT_SECONDARY,
        anchor="w",
    ).pack(fill="x", padx=14, pady=(0, 10))
