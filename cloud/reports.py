"""
Phase 4 Forensic Report Generator (JSON & Pure-Python Vector PDF 1.4).

Uses Python standard library only (zero paid APIs, zero external binary PDF engines).
Includes:
- Recursive credential/secret scrubbing before export.
- Structured JSON forensic report sharing identical normalized timestamps & evidence
  with the Time Machine UI, charts, relationship map, and PDF report.
- Multi-page PDF 1.4 report with non-overlapping full-width identifier rows, wrapped
  two-column metadata grids, and vector telemetry charts that honestly shade missing
  recording intervals without interpolating across gaps.
"""

import re
import textwrap
import time
from typing import Any, Dict, List, Optional, Tuple
import zlib

from cloud.dashboard import epoch_to_iso_utc
from cloud.reconstruction import FORENSIC_DISCLAIMER, sanitize_text, strip_sensitive_fields

REPORT_SCHEMA_VERSION = "4.2"


def _safe_filename_stem(incident: Dict[str, Any]) -> str:
    raw = str(incident.get("local_incident_id") or incident.get("id") or "incident")
    clean = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-")
    return (clean or "incident")[:64]


def make_report_filename(incident: Dict[str, Any], ext: str) -> str:
    stem = _safe_filename_stem(incident)
    safe_ext = "pdf" if ext.lower() == "pdf" else "json"
    return f"dbb-forensic-report-{stem}.{safe_ext}"


def build_forensic_json_report(
    reconstruction: Dict[str, Any],
    generated_at_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Builds a sanitized, self-contained forensic JSON investigation report."""
    now = float(generated_at_ts) if generated_at_ts is not None else time.time()
    inc = reconstruction["incident"]
    safe_id = _safe_filename_stem(inc)
    report_id = f"CLD-RPT-{safe_id}-{int(now)}"

    payload = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "report_id": report_id,
        "generated_at_utc": epoch_to_iso_utc(now),
        "origin": "REAL_CLOUD_TELEMETRY",
        "is_simulated": False,
        "incident": inc,
        "device": reconstruction["device"],
        "forensic_timestamps": reconstruction.get("timestamps", {}),
        "recording_window": reconstruction["window"],
        "recording_coverage": reconstruction["coverage"],
        "snapshot_metadata": reconstruction.get("snapshot_meta", {}),
        "deterministic_analysis": reconstruction["analysis"],
        "timeline_events": reconstruction["timeline"],
        "relationship_map": reconstruction["relationship_map"],
        "telemetry_series": reconstruction["telemetry_series"],
        "analysis_limitations": reconstruction["analysis"].get(
            "analysis_limitations", [FORENSIC_DISCLAIMER]
        ),
        "disclaimer": FORENSIC_DISCLAIMER,
    }
    return strip_sensitive_fields(payload)


# =============================================================================
# Pure-Python Standards-Compliant PDF 1.4 Vector Builder
# =============================================================================

_ASCII_REPLACEMENTS = {
    "\u2014": "--",
    "\u2013": "-",
    "\u2026": "...",
    "\u2192": "->",
    "\u2190": "<-",
    "\u2022": "*",
    "\u00b7": "|",
    "\u2265": ">=",
    "\u2264": "<=",
    "\u00a0": " ",
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
}


def _pdf_safe_text(text: Any, max_len: int = 1000) -> str:
    s = sanitize_text(text, max_len=max_len, allow_newlines=False)
    for src, dst in _ASCII_REPLACEMENTS.items():
        s = s.replace(src, dst)
    s = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in s)
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _fmt_num(val: Optional[float], suffix: str = "") -> str:
    if val is None:
        return "N/A"
    return f"{val:.1f}{suffix}"


def _fmt_bytes(val: Optional[int]) -> str:
    if val is None:
        return "N/A"
    b = float(max(0, int(val)))
    for unit in ("B", "KB", "MB", "GB"):
        if b < 1024.0 or unit == "GB":
            return f"{b:.1f} {unit}" if unit != "B" else f"{int(b)} B"
        b /= 1024.0
    return f"{b:.1f} GB"


class _ForensicPdfBuilder:
    """
    Lightweight A4 PDF 1.4 vector builder using built-in PDF base-14 fonts:
      F1 = Helvetica, F2 = Helvetica-Bold, F3 = Courier, F4 = Courier-Bold
    """

    PAGE_W = 595.0  # A4 width (pt)
    PAGE_H = 842.0  # A4 height (pt)
    MARGIN_L = 40.0
    MARGIN_R = 40.0
    MARGIN_T = 42.0
    MARGIN_B = 46.0

    def __init__(self, report_id: str, incident_label: str) -> None:
        self.report_id = report_id
        self.incident_label = incident_label
        self.pages: List[List[str]] = []
        self.cur: List[str] = []
        self.y: float = self.PAGE_H - self.MARGIN_T
        self.content_w: float = self.PAGE_W - self.MARGIN_L - self.MARGIN_R
        self._new_page()

    def _new_page(self) -> None:
        if self.cur:
            self.pages.append(self.cur)
        self.cur = []
        self.y = self.PAGE_H - self.MARGIN_T

    def ensure_space(self, needed_pt: float) -> None:
        if (self.y - needed_pt) < self.MARGIN_B:
            self._new_page()

    def _rect(
        self,
        x: float,
        y_bottom: float,
        w: float,
        h: float,
        fill_rgb: Optional[Tuple[float, float, float]] = None,
        stroke_rgb: Optional[Tuple[float, float, float]] = None,
        line_w: float = 0.6,
    ) -> None:
        ops: List[str] = ["q"]
        if fill_rgb is not None:
            ops.append(f"{fill_rgb[0]:.3f} {fill_rgb[1]:.3f} {fill_rgb[2]:.3f} rg")
        if stroke_rgb is not None:
            ops.append(f"{stroke_rgb[0]:.3f} {stroke_rgb[1]:.3f} {stroke_rgb[2]:.3f} RG")
            ops.append(f"{line_w:.2f} w")
        ops.append(f"{x:.2f} {y_bottom:.2f} {w:.2f} {h:.2f} re")
        if fill_rgb is not None and stroke_rgb is not None:
            ops.append("B")
        elif fill_rgb is not None:
            ops.append("f")
        else:
            ops.append("S")
        ops.append("Q")
        self.cur.append(" ".join(ops))

    def _line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        rgb: Tuple[float, float, float] = (0.75, 0.78, 0.82),
        line_w: float = 0.6,
        dashed: bool = False,
    ) -> None:
        dash = "[3 2] 0 d " if dashed else ""
        self.cur.append(
            f"q {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG {line_w:.2f} w {dash}"
            f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q"
        )

    def _text(
        self,
        x: float,
        y: float,
        text: Any,
        font: str = "F1",
        size: float = 9.0,
        rgb: Tuple[float, float, float] = (0.12, 0.15, 0.20),
    ) -> None:
        safe = _pdf_safe_text(text)
        self.cur.append(
            f"BT /{font} {size:.1f} Tf {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg "
            f"1 0 0 1 {x:.2f} {y:.2f} Tm ({safe}) Tj ET"
        )

    def draw_header_banner(
        self,
        title: str,
        report_id: str,
        incident_id: str,
        device_label: str,
        severity: str,
        verification: str,
        generated_utc: str,
    ) -> None:
        title_lines = textwrap.wrap(
            sanitize_text(title, max_len=240) or "Cloud Incident Investigation",
            width=78,
            break_long_words=True,
        ) or ["Cloud Incident Investigation"]
        meta_line_1 = f"Report ID: {report_id}  |  Incident: {incident_id}"
        meta_line_2 = f"Device: {device_label}  |  Generated (UTC): {generated_utc}"
        badge_line = f"SEVERITY: {severity}  |  CLASSIFICATION: {verification}"

        sub_lines: List[str] = []
        for raw_ln in (meta_line_1, meta_line_2):
            sub_lines.extend(
                textwrap.wrap(
                    sanitize_text(raw_ln, max_len=300),
                    width=102,
                    break_long_words=True,
                    break_on_hyphens=False,
                )
                or [""]
            )
        badge_lines = textwrap.wrap(
            sanitize_text(badge_line, max_len=240),
            width=102,
            break_long_words=True,
            break_on_hyphens=False,
        ) or [badge_line]

        banner_h = (
            24.0
            + len(title_lines) * 14.0
            + len(sub_lines) * 10.5
            + len(badge_lines) * 10.5
            + 10.0
        )
        y_bot = self.y - banner_h
        self._rect(
            self.MARGIN_L,
            y_bot,
            self.content_w,
            banner_h,
            fill_rgb=(0.06, 0.09, 0.13),
            stroke_rgb=(0.92, 0.62, 0.08),
            line_w=1.0,
        )
        cy = self.y - 16.0
        self._text(
            self.MARGIN_L + 12,
            cy,
            "DIGITAL BLACK BOX // CLOUD FORENSIC INVESTIGATION REPORT",
            font="F4",
            size=9.0,
            rgb=(0.96, 0.65, 0.10),
        )
        cy -= 15.0
        for tln in title_lines:
            self._text(
                self.MARGIN_L + 12,
                cy,
                tln,
                font="F2",
                size=10.5,
                rgb=(0.95, 0.97, 0.99),
            )
            cy -= 13.5
        cy -= 1.0
        for sln in sub_lines:
            self._text(
                self.MARGIN_L + 12,
                cy,
                sln,
                font="F3",
                size=7.4,
                rgb=(0.74, 0.81, 0.88),
            )
            cy -= 10.5
        for bln in badge_lines:
            self._text(
                self.MARGIN_L + 12,
                cy,
                bln,
                font="F4",
                size=7.3,
                rgb=(0.22, 0.82, 0.96),
            )
            cy -= 10.5
        self.y = y_bot - 14.0

    def draw_section_title(self, heading: str, min_follow_space: float = 48.0) -> None:
        # Reserve enough vertical space for the heading PLUS its following content block
        # so section headings are never orphaned at the bottom of a page.
        self.ensure_space(24.0 + max(0.0, float(min_follow_space)))
        self._rect(
            self.MARGIN_L,
            self.y - 16.0,
            self.content_w,
            16.0,
            fill_rgb=(0.93, 0.95, 0.97),
            stroke_rgb=(0.80, 0.84, 0.88),
            line_w=0.5,
        )
        self._rect(
            self.MARGIN_L,
            self.y - 16.0,
            3.5,
            16.0,
            fill_rgb=(0.88, 0.56, 0.06),
        )
        self._text(
            self.MARGIN_L + 9,
            self.y - 11.5,
            heading.upper(),
            font="F4",
            size=8.4,
            rgb=(0.08, 0.11, 0.16),
        )
        self.y -= 23.0

    def draw_kv_full_rows(self, rows: List[Tuple[str, str]]) -> None:
        """
        Draws single-column full-width key/value rows with generous width (up to 78 mono chars
        per line) so long UUIDs, agent IDs, SHA-256 hostname hashes, and UTC notes never overlap
        or clip into adjacent columns.
        """
        label_w = 132.0
        val_x = self.MARGIN_L + label_w
        max_chars = 76
        for k, v in rows:
            clean_v = sanitize_text(v, max_len=400) or "N/A"
            wrapped = textwrap.wrap(
                clean_v, width=max_chars, break_long_words=True, break_on_hyphens=False
            ) or ["N/A"]
            row_h = max(13.0, len(wrapped) * 10.2 + 2.5)
            self.ensure_space(row_h)
            self._text(self.MARGIN_L + 2, self.y, f"{k}:", font="F2", size=7.8, rgb=(0.33, 0.38, 0.46))
            cy = self.y
            for line in wrapped:
                self._text(val_x, cy, line, font="F3", size=7.6, rgb=(0.09, 0.12, 0.17))
                cy -= 10.2
            self.y -= row_h
        self.y -= 2.0

    def draw_kv_grid(self, rows: List[Tuple[str, str]]) -> None:
        """
        Draws a strictly bounded two-column grid with a 15 pt center gutter and safe wrapping
        (max 30 monospace chars per column line -> 136.8 pt <= 156 pt available), guaranteeing
        zero horizontal overlap between left and right columns.
        """
        gutter = 15.0
        col_w = (self.content_w - gutter) / 2.0  # 250.0 pt each
        label_w = 90.0
        max_chars = 30  # 30 * (0.6 * 7.6) = 136.8 pt <= (250 - 90 - 4) = 156 pt

        idx = 0
        while idx < len(rows):
            pair = rows[idx : idx + 2]
            wrapped_pair: List[Tuple[str, List[str]]] = []
            max_lines = 1
            for k, v in pair:
                clean_v = sanitize_text(v, max_len=240) or "N/A"
                lines = textwrap.wrap(
                    clean_v, width=max_chars, break_long_words=True, break_on_hyphens=False
                ) or ["N/A"]
                wrapped_pair.append((k, lines))
                max_lines = max(max_lines, len(lines))

            row_h = max(13.0, max_lines * 10.0 + 3.0)
            self.ensure_space(row_h)

            for col_i, (k, lines) in enumerate(wrapped_pair):
                x0 = self.MARGIN_L + col_i * (col_w + gutter)
                self._text(x0 + 2, self.y, f"{k}:", font="F2", size=7.8, rgb=(0.33, 0.38, 0.46))
                cy = self.y
                for ln in lines:
                    self._text(x0 + label_w, cy, ln, font="F3", size=7.6, rgb=(0.09, 0.12, 0.17))
                    cy -= 10.0

            self.y -= row_h
            idx += 2
        self.y -= 4.0

    def draw_wrapped_paragraph(
        self,
        text: str,
        font: str = "F1",
        size: float = 8.5,
        rgb: Tuple[float, float, float] = (0.14, 0.17, 0.22),
        indent: float = 0.0,
        wrap_chars: int = 94,
    ) -> None:
        clean = sanitize_text(text, max_len=2000)
        lines = textwrap.wrap(clean, width=max(30, wrap_chars)) or [""]
        for line in lines:
            self.ensure_space(12.0)
            self._text(self.MARGIN_L + indent, self.y, line, font=font, size=size, rgb=rgb)
            self.y -= 11.2
        self.y -= 3.0

    @staticmethod
    def estimate_callout_box_height(lines: List[str]) -> float:
        wrapped_count = 0
        for raw in lines:
            parts = textwrap.wrap(sanitize_text(raw, max_len=600), width=88) or [""]
            wrapped_count += len(parts)
        return 20.0 + wrapped_count * 10.5 + 8.0

    def draw_callout_box(
        self,
        title: str,
        lines: List[str],
        border_rgb: Tuple[float, float, float] = (0.85, 0.54, 0.05),
        fill_rgb: Tuple[float, float, float] = (0.99, 0.97, 0.92),
    ) -> None:
        wrapped: List[str] = []
        for raw in lines:
            parts = textwrap.wrap(sanitize_text(raw, max_len=600), width=88) or [""]
            for j, p in enumerate(parts):
                wrapped.append(("- " + p) if j == 0 else ("  " + p))
        box_h = 20.0 + len(wrapped) * 10.5 + 8.0
        self.ensure_space(min(box_h, 220.0))
        y_bot = self.y - box_h
        if y_bot < self.MARGIN_B:
            self._text(self.MARGIN_L + 4, self.y, title, font="F2", size=8.4, rgb=border_rgb)
            self.y -= 12.0
            for ln in wrapped:
                self.ensure_space(12.0)
                self._text(self.MARGIN_L + 8, self.y, ln, font="F1", size=8.0, rgb=(0.18, 0.20, 0.25))
                self.y -= 10.5
            self.y -= 6.0
            return

        self._rect(
            self.MARGIN_L,
            y_bot,
            self.content_w,
            box_h,
            fill_rgb=fill_rgb,
            stroke_rgb=border_rgb,
            line_w=0.8,
        )
        self._text(self.MARGIN_L + 8, self.y - 13, title, font="F2", size=8.4, rgb=border_rgb)
        cy = self.y - 25.0
        for ln in wrapped:
            self._text(self.MARGIN_L + 8, cy, ln, font="F1", size=8.0, rgb=(0.16, 0.19, 0.24))
            cy -= 10.5
        self.y = y_bot - 10.0

    def draw_telemetry_vector_chart(
        self,
        title: str,
        series: List[Dict[str, Any]],
        missing_intervals: List[Dict[str, Any]],
        timeline_start_offset: int,
        lines_spec: List[Tuple[str, str, Tuple[float, float, float]]],
        unit: str = "%",
        fixed_max: Optional[float] = 100.0,
    ) -> None:
        chart_h = 112.0
        header_h = 18.0
        total_h = chart_h + header_h + 18.0
        self.ensure_space(total_h)

        box_y_bot = self.y - total_h
        self._rect(
            self.MARGIN_L,
            box_y_bot,
            self.content_w,
            total_h,
            fill_rgb=(0.05, 0.07, 0.10),
            stroke_rgb=(0.20, 0.26, 0.34),
            line_w=0.8,
        )
        # Legend on right of header (draw first so title never collides with legend)
        leg_x = self.MARGIN_L + self.content_w - 8
        for key, lbl, rgb in reversed(lines_spec):
            tag = f"[{lbl}]"
            leg_x -= len(tag) * 4.5 + 8
            self._text(leg_x, self.y - 12, tag, font="F4", size=7.0, rgb=rgb)
        if missing_intervals:
            tag = "[MISSING WINDOW]"
            leg_x -= len(tag) * 4.5 + 10
            self._text(leg_x, self.y - 12, tag, font="F4", size=6.8, rgb=(0.94, 0.35, 0.35))

        max_title_w = max(80.0, (leg_x - 10.0) - (self.MARGIN_L + 8.0))
        max_title_chars = max(18, int(max_title_w / (0.60 * 7.6)))
        self._text(
            self.MARGIN_L + 8,
            self.y - 12,
            sanitize_text(title, max_len=max_title_chars),
            font="F4",
            size=7.6,
            rgb=(0.90, 0.94, 0.98),
        )

        pad_l = 38.0
        pad_r = 12.0
        pad_b = 18.0
        plot_x = self.MARGIN_L + pad_l
        plot_y = box_y_bot + pad_b
        plot_w = self.content_w - pad_l - pad_r
        plot_h = chart_h - 10.0

        start_off = min(-30, int(timeline_start_offset or -300))
        span = float(abs(start_off))

        def x_for_offset(off: float) -> float:
            clamped = max(float(start_off), min(0.0, float(off)))
            frac = (clamped - start_off) / span
            return plot_x + frac * plot_w

        # Shade missing recording intervals honestly
        for gap in missing_intervals:
            gx1 = x_for_offset(gap.get("start_offset", start_off))
            gx2 = x_for_offset(gap.get("end_offset", 0))
            if gx2 > gx1:
                self._rect(gx1, plot_y, gx2 - gx1, plot_h, fill_rgb=(0.24, 0.08, 0.10))

        has_any = any(
            any(s.get(key) is not None for s in series) for key, _, _ in lines_spec
        )
        max_y = fixed_max
        if max_y is None:
            peak = 1.0
            for s in series:
                for key, _, _ in lines_spec:
                    v = s.get(key)
                    if v is not None:
                        peak = max(peak, float(v))
            max_y = max(1.0, peak * 1.15)

        for step in range(5):
            frac = step / 4.0
            gy = plot_y + frac * plot_h
            self._line(plot_x, gy, plot_x + plot_w, gy, rgb=(0.16, 0.21, 0.28), line_w=0.4)
            lbl = f"{int(round(frac * max_y))}{unit}" if unit == "%" else f"{frac * max_y:.0f}"
            self._text(self.MARGIN_L + 4, gy - 2.5, lbl, font="F3", size=6.8, rgb=(0.58, 0.65, 0.72))

        if not has_any:
            self._text(
                plot_x + plot_w * 0.22,
                plot_y + plot_h * 0.48,
                "NO RECORDED TELEMETRY SAMPLES FOR THIS METRIC",
                font="F4",
                size=7.8,
                rgb=(0.78, 0.52, 0.52),
            )
        else:
            def y_for_val(v: float) -> float:
                clamped = max(0.0, min(max_y, float(v)))
                return plot_y + (clamped / max_y) * plot_h

            gap_break_sec = 10.0
            for key, _, rgb in lines_spec:
                pts = [
                    (float(s["offset_seconds"]), float(s["timestamp"]), float(s[key]))
                    for s in series
                    if s.get(key) is not None
                ]
                if not pts:
                    continue
                seg_ops: List[str] = [
                    "q",
                    f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG",
                    "1.20 w",
                ]
                prev_ts: Optional[float] = None
                for off, ts, val in pts:
                    px = x_for_offset(off)
                    py = y_for_val(val)
                    if prev_ts is None or (ts - prev_ts) > gap_break_sec:
                        seg_ops.append(f"{px:.2f} {py:.2f} m")
                    else:
                        seg_ops.append(f"{px:.2f} {py:.2f} l")
                    prev_ts = ts
                seg_ops.append("S Q")
                self.cur.append(" ".join(seg_ops))

                if len(pts) == 1:
                    px = x_for_offset(pts[0][0])
                    py = y_for_val(pts[0][2])
                    self._rect(px - 1.5, py - 1.5, 3.0, 3.0, fill_rgb=rgb)

        # X axis labels aligned to canonical [start_off, 0]
        win_abs = abs(start_off)
        for frac, text_lbl in (
            (0.0, f"T-{win_abs}s"),
            (0.25, f"T-{int(round(win_abs * 0.75))}s"),
            (0.5, f"T-{int(round(win_abs * 0.5))}s"),
            (0.75, f"T-{int(round(win_abs * 0.25))}s"),
            (1.0, "T-0s (DET)"),
        ):
            tx = plot_x + frac * plot_w - (32.0 if frac == 1.0 else (10.0 if frac > 0 else 0.0))
            self._text(tx, box_y_bot + 5, text_lbl, font="F3", size=6.6, rgb=(0.62, 0.69, 0.77))

        self.y = box_y_bot - 10.0

    def draw_table(
        self,
        headers: List[Tuple[str, float]],
        rows: List[List[str]],
        empty_message: str = "No records available.",
    ) -> None:
        self.ensure_space(32.0)
        self._rect(
            self.MARGIN_L,
            self.y - 14.0,
            self.content_w,
            14.0,
            fill_rgb=(0.12, 0.16, 0.22),
        )
        cx = self.MARGIN_L + 4
        for title, width in headers:
            self._text(cx, self.y - 10.2, title, font="F4", size=7.1, rgb=(0.95, 0.97, 1.0))
            cx += width
        self.y -= 17.0

        if not rows:
            self._text(self.MARGIN_L + 6, self.y - 3, empty_message, font="F1", size=8.0, rgb=(0.45, 0.50, 0.56))
            self.y -= 16.0
            return

        for r_idx, row in enumerate(rows):
            last_w = headers[-1][1]
            max_chars = max(22, int(last_w / 4.7))
            last_lines = textwrap.wrap(sanitize_text(row[-1], max_len=400), width=max_chars) or [""]
            row_h = max(13.0, len(last_lines) * 9.8 + 4.0)

            if (self.y - row_h) < self.MARGIN_B:
                self._new_page()
                self._rect(
                    self.MARGIN_L,
                    self.y - 14.0,
                    self.content_w,
                    14.0,
                    fill_rgb=(0.12, 0.16, 0.22),
                )
                hx = self.MARGIN_L + 4
                for title, width in headers:
                    self._text(hx, self.y - 10.2, title, font="F4", size=7.1, rgb=(0.95, 0.97, 1.0))
                    hx += width
                self.y -= 17.0

            if r_idx % 2 == 1:
                self._rect(
                    self.MARGIN_L,
                    self.y - row_h + 3.0,
                    self.content_w,
                    row_h,
                    fill_rgb=(0.96, 0.97, 0.98),
                )

            cx = self.MARGIN_L + 4
            for c_i, (cell, (_, width)) in enumerate(zip(row, headers)):
                if c_i == len(headers) - 1:
                    cy = self.y - 6.0
                    for ln in last_lines:
                        self._text(cx, cy, ln, font="F1", size=7.6, rgb=(0.12, 0.15, 0.20))
                        cy -= 9.8
                else:
                    lim = max(6, int((width - 6) / 4.6))
                    self._text(cx, self.y - 6.0, str(cell)[:lim], font="F3", size=7.3, rgb=(0.14, 0.18, 0.24))
                cx += width

            self._line(
                self.MARGIN_L,
                self.y - row_h + 3.0,
                self.MARGIN_L + self.content_w,
                self.y - row_h + 3.0,
                rgb=(0.86, 0.89, 0.92),
                line_w=0.4,
            )
            self.y -= row_h
        self.y -= 6.0

    def finalize_bytes(self) -> bytes:
        if self.cur:
            self.pages.append(self.cur)
            self.cur = []

        total_pages = len(self.pages)
        for idx, ops in enumerate(self.pages, start=1):
            ops.append(
                f"q 0.80 0.83 0.87 RG 0.5 w {self.MARGIN_L:.2f} 32.00 m "
                f"{self.PAGE_W - self.MARGIN_R:.2f} 32.00 l S Q"
            )
            footer_l = _pdf_safe_text(f"DIGITAL BLACK BOX // {self.report_id} // {self.incident_label}")
            footer_r = _pdf_safe_text(f"PAGE {idx} OF {total_pages}")
            ops.append(
                f"BT /F3 7.0 Tf 0.45 0.50 0.56 rg 1 0 0 1 {self.MARGIN_L:.2f} 20.00 Tm ({footer_l}) Tj ET"
            )
            ops.append(
                f"BT /F3 7.0 Tf 0.45 0.50 0.56 rg 1 0 0 1 {self.PAGE_W - self.MARGIN_R - 56:.2f} 20.00 Tm ({footer_r}) Tj ET"
            )

        objects: List[bytes] = []

        def add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        add_obj(b"<< /Type /Catalog /Pages 2 0 R >>")
        add_obj(b"")
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>")

        page_obj_nums: List[int] = []
        for ops in self.pages:
            stream_raw = ("\n".join(ops) + "\n").encode("ascii", errors="replace")
            compressed = zlib.compress(stream_raw, level=6)
            stream_obj = (
                f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + compressed
                + b"\nendstream"
            )
            content_id = add_obj(stream_obj)
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_W:.0f} {self.PAGE_H:.0f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            page_id = add_obj(page_dict)
            page_obj_nums.append(page_id)

        kids_ref = " ".join(f"{pid} 0 R" for pid in page_obj_nums)
        objects[1] = f"<< /Type /Pages /Kids [{kids_ref}] /Count {len(page_obj_nums)} >>".encode("ascii")

        out = bytearray()
        out.extend(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: List[int] = [0]
        for obj_num, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def build_forensic_pdf_report(
    reconstruction: Dict[str, Any],
    generated_at_ts: Optional[float] = None,
) -> bytes:
    """Generates a sanitized, multi-page vector PDF 1.4 forensic report."""
    report_data = build_forensic_json_report(reconstruction, generated_at_ts=generated_at_ts)
    inc = report_data["incident"]
    dev = report_data["device"]
    ts_info = report_data.get("forensic_timestamps") or {}
    cov = report_data["recording_coverage"]
    win = report_data["recording_window"]
    analysis = report_data["deterministic_analysis"]
    res = analysis["resource_summary"]
    series = report_data["telemetry_series"]
    events = report_data["timeline_events"]

    pdf = _ForensicPdfBuilder(
        report_id=report_data["report_id"],
        incident_label=inc.get("local_incident_id") or inc.get("id") or "INCIDENT",
    )

    pdf.draw_header_banner(
        title=inc.get("title", "Cloud Incident Investigation"),
        report_id=report_data["report_id"],
        incident_id=inc.get("local_incident_id") or inc.get("id") or "N/A",
        device_label=dev.get("label") or "Unknown Device",
        severity=inc.get("severity", "WARN"),
        verification=f"{inc.get('verification_status', 'SUSPECTED')} ({inc.get('classification', '')})",
        generated_utc=report_data["generated_at_utc"],
    )

    # 1. Incident Classification, Timestamps & Host Device Metadata
    pdf.draw_section_title("1. Incident Classification, Forensic Timestamps & Host Device Metadata")
    missing_tail_s = int(ts_info.get("missing_tail_seconds") or 0)
    interruption_desc = (
        f"After {ts_info.get('last_recorded_heartbeat_utc')} ({missing_tail_s}s missing interval before detection)"
        if missing_tail_s > 0 and ts_info.get("last_recorded_heartbeat_utc")
        else "None (telemetry continuous up to trigger)"
    )
    sample_span_desc = (
        f"{ts_info.get('earliest_sample_utc')} -> {ts_info.get('latest_sample_utc')}"
        if ts_info.get("earliest_sample_utc") and ts_info.get("latest_sample_utc")
        else "No recorded telemetry samples"
    )

    # Short paired metadata in bounded two-column grid
    pdf.draw_kv_grid(
        [
            ("Incident ID", inc.get("local_incident_id") or "N/A"),
            ("Origin", "REAL CLOUD TELEMETRY"),
            ("Verification", inc.get("verification_status") or "SUSPECTED"),
            ("Classification", inc.get("classification") or "N/A"),
            ("Incident Type", inc.get("incident_type") or "N/A"),
            ("Device Status", dev.get("status") or "UNKNOWN"),
            ("Device Label", dev.get("label") or "Unknown Device"),
            (
                "Logical CPUs",
                str(dev.get("cpu_count")) if dev.get("cpu_count") is not None else "N/A",
            ),
        ]
    )

    # Long identifiers & forensic timestamps in full-width rows (ZERO column overlap!)
    pdf.draw_kv_full_rows(
        [
            ("Cloud Incident UUID", inc.get("id") or "N/A"),
            ("Agent Device ID", dev.get("agent_device_id") or "N/A"),
            ("Hostname Hash (SHA)", dev.get("hostname_hash") or "N/A"),
            (
                "Host Platform",
                f"{dev.get('os_family')} {dev.get('os_release')} ({dev.get('architecture')})",
            ),
            ("Detection Time (UTC)", ts_info.get("detection_time_utc") or inc.get("occurred_at") or "N/A"),
            ("Last Heartbeat (UTC)", ts_info.get("last_recorded_heartbeat_utc") or "N/A"),
            ("Interruption Onset", interruption_desc),
            ("Recorded Sample Span", sample_span_desc),
        ]
    )
    if inc.get("summary"):
        pdf.draw_wrapped_paragraph(f"Incident Summary: {inc['summary']}", font="F1", size=8.4)

    # 2. Recording Completeness & Telemetry Graphs
    pdf.draw_section_title("2. Pre-Incident Telemetry, Recording Completeness & Vector Graphs")
    det_cov_pct = cov.get("detection_window_coverage_percent", cov.get("coverage_percent", 0.0))
    tl_cov_pct = cov.get("timeline_coverage_percent", det_cov_pct)
    cfg_win = cov.get("configured_window_seconds", 300)
    tl_start = win.get("timeline_start_offset", -cfg_win)

    pdf.draw_kv_grid(
        [
            ("Recording Status", f"{cov['recording_status']}"),
            ("Recorded Samples", str(cov["recorded_samples"])),
            (f"Detection {cfg_win}s Cov", f"{det_cov_pct}% ({cov['missing_seconds']}s missing)"),
            ("Full Timeline Cov", f"{tl_cov_pct}% (T{tl_start}s..T-0s)"),
            ("CPU Avg / Peak", f"{_fmt_num(res['cpu']['avg'], '%')} / {_fmt_num(res['cpu']['peak'], '%')}"),
            ("RAM Avg / Peak", f"{_fmt_num(res['memory']['avg'], '%')} / {_fmt_num(res['memory']['peak'], '%')}"),
            ("Disk Avg / Peak", f"{_fmt_num(res['disk']['avg'], '%')} / {_fmt_num(res['disk']['peak'], '%')}"),
            (
                "Network TX / RX",
                f"{_fmt_bytes(res['network']['total_sent_bytes'])} / {_fmt_bytes(res['network']['total_recv_bytes'])}",
            ),
        ]
    )

    if cov["missing_intervals"]:
        pdf.draw_callout_box(
            "INCOMPLETE RECORDING NOTICE (MISSING SAMPLES NOT FABRICATED)",
            [
                f"T{g['start_offset']}s to T{g['end_offset']}s ({g['duration_seconds']}s): {g['reason']}"
                for g in cov["missing_intervals"][:8]
            ],
            border_rgb=(0.82, 0.24, 0.24),
            fill_rgb=(0.99, 0.94, 0.94),
        )

    pdf.draw_telemetry_vector_chart(
        title="HISTORICAL CPU / MEMORY / DISK UTILIZATION (%)",
        series=series,
        missing_intervals=cov["missing_intervals"],
        timeline_start_offset=tl_start,
        lines_spec=[
            ("cpu_percent", "CPU%", (0.00, 0.82, 1.00)),
            ("memory_percent", "RAM%", (0.06, 0.73, 0.51)),
            ("disk_percent", "DISK%", (0.96, 0.62, 0.04)),
        ],
        unit="%",
        fixed_max=100.0,
    )

    pdf.draw_telemetry_vector_chart(
        title="NETWORK THROUGHPUT (KB/s · DELTA / ELAPSED TIME)",
        series=series,
        missing_intervals=cov["missing_intervals"],
        timeline_start_offset=tl_start,
        lines_spec=[
            ("net_recv_kbps", "RX KB/s", (0.00, 0.82, 1.00)),
            ("net_sent_kbps", "TX KB/s", (0.96, 0.62, 0.04)),
        ],
        unit="",
        fixed_max=None,
    )

    # 3. Top Observed Non-Idle Processes
    top_procs = analysis.get("top_processes") or []
    if top_procs:
        pdf.draw_section_title("3. Top Non-Idle Processes (Per-Sample Group Sum; PID 0 Excluded)")
        pdf.draw_table(
            headers=[
                ("PROCESS", 140.0),
                ("PIDS", 95.0),
                ("SAMPLES", 55.0),
                ("CPU AVG", 58.0),
                ("CPU PEAK", 62.0),
                ("1-PID PK", 52.0),
                ("RAM PEAK", 53.0),
            ],
            rows=[
                [
                    p["name"],
                    ",".join(str(pid) for pid in p["pids"]),
                    str(p["appearances"]),
                    f"{p['cpu_avg']}%",
                    f"{p['cpu_peak']}%",
                    f"{p.get('single_pid_cpu_peak', p['cpu_peak'])}%",
                    f"{p['mem_peak']}%",
                ]
                for p in top_procs
            ],
        )

    # 4. Deterministic Incident Analysis
    pdf.draw_section_title("4. Deterministic Analysis (Evidence vs. Suspected Factors)")
    pdf.draw_wrapped_paragraph(
        f"Executive Summary: {analysis['executive_summary']}",
        font="F2",
        size=8.4,
    )

    pdf.ensure_space(34.0)
    pdf.draw_wrapped_paragraph("Confirmed & Directly Observed Facts:", font="F2", size=8.3, rgb=(0.06, 0.45, 0.35))
    for item in analysis.get("confirmed_observations", []):
        off_str = f" [T{item['offset_seconds']}s]" if item.get("offset_seconds") is not None else ""
        pdf.draw_wrapped_paragraph(
            f"* [{item['tier']}]{off_str} {item['statement']}",
            font="F1",
            size=8.0,
            indent=8.0,
            wrap_chars=90,
        )

    if analysis.get("evidence_correlations"):
        pdf.ensure_space(34.0)
        pdf.draw_wrapped_paragraph("Chronological Evidence Correlations:", font="F2", size=8.3, rgb=(0.08, 0.38, 0.62))
        for item in analysis["evidence_correlations"]:
            off_str = f" [T{item['offset_seconds']}s]" if item.get("offset_seconds") is not None else ""
            pdf.draw_wrapped_paragraph(
                f"* [{item['severity']}]{off_str} {item['summary']}",
                font="F1",
                size=8.0,
                indent=8.0,
                wrap_chars=90,
            )

    pdf.ensure_space(34.0)
    pdf.draw_wrapped_paragraph(
        "Suspected Contributing Factors (Non-Definitive):",
        font="F2",
        size=8.3,
        rgb=(0.76, 0.44, 0.04),
    )
    for item in analysis.get("suspected_contributing_factors", []):
        pdf.draw_wrapped_paragraph(
            f"* [{item['confidence']}] {item['title']}: {item['rationale']}",
            font="F1",
            size=8.0,
            indent=8.0,
            wrap_chars=90,
        )

    # 5. Chronological Event Timeline
    pdf.draw_section_title(
        f"5. Canonical UTC Event Timeline ({len(events)} Event(s))",
        min_follow_space=52.0,
    )
    pdf.draw_table(
        headers=[
            ("UTC TIME", 60.0),
            ("OFFSET", 52.0),
            ("SEVERITY", 56.0),
            ("CATEGORY", 76.0),
            ("RECORDED EVENT", 271.0),
        ],
        rows=[
            [
                ev.get("event_time", "--"),
                f"T{ev.get('offset_seconds', 0)}s",
                ev.get("severity", "INFO"),
                ev.get("category", "SYSTEM"),
                ev.get("message", ""),
            ]
            for ev in events
        ],
        empty_message="No timeline events were attached to this incident.",
    )

    # 6. Analysis Limitations & Forensic Integrity Notice (keep heading together with callout box!)
    lim_lines = analysis.get("analysis_limitations") or [FORENSIC_DISCLAIMER]
    lim_box_h = pdf.estimate_callout_box_height(lim_lines)
    pdf.draw_section_title(
        "6. Analysis Limitations & Forensic Integrity Notice",
        min_follow_space=min(lim_box_h + 10.0, 230.0),
    )
    pdf.draw_callout_box(
        "EVIDENCE BOUNDARIES & LIMITATIONS",
        lim_lines,
        border_rgb=(0.82, 0.52, 0.06),
        fill_rgb=(0.99, 0.97, 0.92),
    )

    return pdf.finalize_bytes()
