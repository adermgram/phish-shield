"""
Email Phishing Detector
Run: python app.py
Install: pip install customtkinter mail-parser scikit-learn beautifulsoup4
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
import threading
import re
import os
import json
import pickle
from datetime import datetime
from email_analyzer import EmailAnalyzer

# ─────────────────────────────────────────────
# Theme
# ─────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

COLORS = {
    "bg":        "#0d0f14",
    "surface":   "#151820",
    "card":      "#1c2030",
    "border":    "#252a3a",
    "accent":    "#4f8ef7",
    "danger":    "#f7614f",
    "warning":   "#f7c34f",
    "success":   "#4ff7a0",
    "muted":     "#5a6380",
    "text":      "#e8eaf2",
    "subtext":   "#8890aa",
}

RISK_COLORS = {
    "LOW":      "#4ff7a0",
    "MEDIUM":   "#f7c34f",
    "HIGH":     "#f7614f",
    "CRITICAL": "#ff2d2d",
}


# ─────────────────────────────────────────────
# Widgets
# ─────────────────────────────────────────────

class RiskMeter(ctk.CTkCanvas):
    """Animated arc-style risk meter."""

    def __init__(self, master, **kwargs):
        super().__init__(master, width=200, height=120,
                         bg=COLORS["card"], highlightthickness=0, **kwargs)
        self._score = 0
        self._draw(0)

    def _draw(self, score):
        self.delete("all")
        # Background arc
        self.create_arc(20, 10, 180, 130, start=0, extent=180,
                        style="arc", outline=COLORS["border"], width=14)
        # Colored arc
        if score > 0:
            color = self._score_color(score)
            extent = int(score / 100 * 180)
            self.create_arc(20, 10, 180, 130, start=0, extent=extent,
                            style="arc", outline=color, width=14)
        # Score text
        color = self._score_color(score)
        self.create_text(100, 95, text=f"{score}%",
                         font=("Courier New", 26, "bold"), fill=color)
        level = self._level(score)
        self.create_text(100, 115, text=level,
                         font=("Courier New", 10), fill=color)

    def _score_color(self, s):
        if s < 30:   return COLORS["success"]
        if s < 60:   return COLORS["warning"]
        if s < 80:   return COLORS["danger"]
        return COLORS["danger"]

    def _level(self, s):
        if s < 30:  return "LOW RISK"
        if s < 60:  return "MEDIUM RISK"
        if s < 80:  return "HIGH RISK"
        return "CRITICAL"

    def animate_to(self, target):
        self._target = target
        self._animate()

    def _animate(self):
        if self._score < self._target:
            self._score = min(self._score + 2, self._target)
            self._draw(self._score)
            self.after(12, self._animate)
        elif self._score > self._target:
            self._score = max(self._score - 2, self._target)
            self._draw(self._score)
            self.after(12, self._animate)


class FlagRow(ctk.CTkFrame):
    def __init__(self, master, icon, text, severity="warning", **kwargs):
        super().__init__(master, fg_color=COLORS["surface"],
                         corner_radius=8, **kwargs)
        color = {
            "danger":  COLORS["danger"],
            "warning": COLORS["warning"],
            "success": COLORS["success"],
            "info":    COLORS["accent"],
        }.get(severity, COLORS["muted"])

        indicator = ctk.CTkFrame(self, width=4, fg_color=color, corner_radius=2)
        indicator.pack(side="left", fill="y", padx=(0, 10))

        ctk.CTkLabel(self, text=icon, font=("Segoe UI Emoji", 14),
                     text_color=color, width=28).pack(side="left")
        ctk.CTkLabel(self, text=text, font=("Courier New", 12),
                     text_color=COLORS["text"], wraplength=380,
                     justify="left").pack(side="left", padx=6, pady=8)


class URLRow(ctk.CTkFrame):
    def __init__(self, master, url, suspicious, **kwargs):
        super().__init__(master, fg_color=COLORS["surface"],
                         corner_radius=8, **kwargs)
        color = COLORS["danger"] if suspicious else COLORS["success"]
        tag   = "⚠ SUSPICIOUS" if suspicious else "✓ OK"

        ctk.CTkLabel(self, text=url[:55] + ("…" if len(url) > 55 else ""),
                     font=("Courier New", 11), text_color=COLORS["subtext"],
                     justify="left").pack(side="left", padx=10, pady=6)
        ctk.CTkLabel(self, text=tag, font=("Courier New", 10, "bold"),
                     text_color=color).pack(side="right", padx=10)


# ─────────────────────────────────────────────
# Main App
# ─────────────────────────────────────────────

class PhishingDetectorApp(ctk.CTk):

    def __init__(self):
        super().__init__()
        self.title("Phishing Detector")
        self.geometry("900x700")
        self.minsize(800, 620)
        self.configure(fg_color=COLORS["bg"])
        self.analyzer = EmailAnalyzer()
        self._build_ui()

    # ── Layout ──────────────────────────────────

    def _build_ui(self):
        # Header
        header = ctk.CTkFrame(self, fg_color=COLORS["surface"],
                              corner_radius=0, height=56)
        header.pack(fill="x")
        ctk.CTkLabel(header, text="⚡ PHISH SHIELD",
                     font=("Courier New", 18, "bold"),
                     text_color=COLORS["accent"]).pack(side="left", padx=20, pady=12)
        ctk.CTkLabel(header, text="Email Phishing Detector",
                     font=("Courier New", 11),
                     text_color=COLORS["muted"]).pack(side="left")

        # Body: left input, right results
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=16, pady=16)
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        self._build_input_panel(body)
        self._build_result_panel(body)

    def _build_input_panel(self, parent):
        frame = ctk.CTkFrame(parent, fg_color=COLORS["card"],
                             corner_radius=12)
        frame.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        frame.rowconfigure(1, weight=1)
        frame.columnconfigure(0, weight=1)

        # Title bar
        titlebar = ctk.CTkFrame(frame, fg_color="transparent")
        titlebar.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 6))
        ctk.CTkLabel(titlebar, text="EMAIL INPUT",
                     font=("Courier New", 11, "bold"),
                     text_color=COLORS["muted"]).pack(side="left")
        ctk.CTkButton(titlebar, text="📂 Load .eml",
                      font=("Courier New", 11),
                      fg_color=COLORS["border"], hover_color=COLORS["surface"],
                      corner_radius=6, height=28,
                      command=self._load_file).pack(side="right")
        ctk.CTkButton(titlebar, text="✕ Clear",
                      font=("Courier New", 11),
                      fg_color="transparent", hover_color=COLORS["border"],
                      text_color=COLORS["muted"],
                      corner_radius=6, height=28,
                      command=self._clear).pack(side="right", padx=6)

        # Textbox
        self.email_input = ctk.CTkTextbox(
            frame, font=("Courier New", 12),
            fg_color=COLORS["surface"], text_color=COLORS["text"],
            border_color=COLORS["border"], border_width=1,
            corner_radius=8, wrap="word",
        )
        self.email_input.grid(row=1, column=0, sticky="nsew", padx=14, pady=6)
        self.email_input.insert("1.0", "Paste raw email content here\n"
                                       "(headers + body)…")
        self.email_input.bind("<FocusIn>", self._clear_placeholder)

        # Analyze button
        self.analyze_btn = ctk.CTkButton(
            frame, text="🔍  ANALYZE EMAIL",
            font=("Courier New", 13, "bold"),
            fg_color=COLORS["accent"], hover_color="#3a6fd4",
            corner_radius=8, height=40,
            command=self._analyze_threaded,
        )
        self.analyze_btn.grid(row=2, column=0, sticky="ew",
                              padx=14, pady=(6, 14))

    def _build_result_panel(self, parent):
        frame = ctk.CTkFrame(parent, fg_color=COLORS["card"],
                             corner_radius=12)
        frame.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        frame.rowconfigure(2, weight=1)
        frame.columnconfigure(0, weight=1)

        # Meter + score
        top = ctk.CTkFrame(frame, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(14, 0))
        top.columnconfigure(0, weight=1)
        top.columnconfigure(1, weight=1)

        self.meter = RiskMeter(top)
        self.meter.grid(row=0, column=0, padx=20)

        info_frame = ctk.CTkFrame(top, fg_color="transparent")
        info_frame.grid(row=0, column=1, sticky="w")
        self.verdict_label = ctk.CTkLabel(
            info_frame, text="—", font=("Courier New", 22, "bold"),
            text_color=COLORS["muted"])
        self.verdict_label.pack(anchor="w")
        self.subject_label = ctk.CTkLabel(
            info_frame, text="No email analyzed yet",
            font=("Courier New", 11), text_color=COLORS["subtext"],
            wraplength=200, justify="left")
        self.subject_label.pack(anchor="w", pady=4)
        self.from_label = ctk.CTkLabel(
            info_frame, text="", font=("Courier New", 10),
            text_color=COLORS["muted"])
        self.from_label.pack(anchor="w")

        # Divider
        ctk.CTkFrame(frame, height=1, fg_color=COLORS["border"]).grid(
            row=1, column=0, sticky="ew", padx=14, pady=10)

        # Tabs
        self.tabview = ctk.CTkTabview(frame, fg_color="transparent",
                                      segmented_button_fg_color=COLORS["surface"],
                                      segmented_button_selected_color=COLORS["accent"],
                                      text_color=COLORS["subtext"],
                                      segmented_button_selected_hover_color="#3a6fd4")
        self.tabview.grid(row=2, column=0, sticky="nsew", padx=8, pady=(0, 14))
        self.tabview.add("Flags")
        self.tabview.add("URLs")
        self.tabview.add("Headers")

        # Flags scroll
        self.flags_scroll = ctk.CTkScrollableFrame(
            self.tabview.tab("Flags"), fg_color="transparent")
        self.flags_scroll.pack(fill="both", expand=True)

        # URLs scroll
        self.urls_scroll = ctk.CTkScrollableFrame(
            self.tabview.tab("URLs"), fg_color="transparent")
        self.urls_scroll.pack(fill="both", expand=True)

        # Headers textbox
        self.headers_text = ctk.CTkTextbox(
            self.tabview.tab("Headers"),
            font=("Courier New", 10),
            fg_color=COLORS["surface"], text_color=COLORS["subtext"],
            state="disabled")
        self.headers_text.pack(fill="both", expand=True)

    # ── Actions ──────────────────────────────────

    def _clear_placeholder(self, event):
        content = self.email_input.get("1.0", "end").strip()
        if content.startswith("Paste raw email"):
            self.email_input.delete("1.0", "end")

    def _clear(self):
        self.email_input.delete("1.0", "end")
        self.email_input.insert("1.0", "Paste raw email content here\n"
                                        "(headers + body)…")

    def _load_file(self):
        path = filedialog.askopenfilename(filetypes=[("Email files", "*.eml *.txt"),
                                                      ("All files", "*.*")])
        if path:
            with open(path, "r", errors="replace") as f:
                content = f.read()
            self.email_input.delete("1.0", "end")
            self.email_input.insert("1.0", content)

    def _analyze_threaded(self):
        self.analyze_btn.configure(state="disabled", text="Analyzing…")
        thread = threading.Thread(target=self._run_analysis, daemon=True)
        thread.start()

    def _run_analysis(self):
        raw = self.email_input.get("1.0", "end").strip()
        if not raw or raw.startswith("Paste raw email"):
            self.after(0, lambda: messagebox.showwarning(
                "No Input", "Please paste or load an email first."))
            self.after(0, self._reset_btn)
            return

        result = self.analyzer.analyze(raw)
        self.after(0, lambda: self._display_result(result))
        self.after(0, self._reset_btn)

    def _reset_btn(self):
        self.analyze_btn.configure(state="normal", text="🔍  ANALYZE EMAIL")

    def _display_result(self, r):
        score = r["score"]
        level = r["level"]
        color = RISK_COLORS.get(level, COLORS["muted"])

        # Meter
        self.meter.animate_to(score)

        # Verdict
        self.verdict_label.configure(text=level, text_color=color)
        self.subject_label.configure(text=r.get("subject", "(no subject)"))
        self.from_label.configure(text=r.get("sender", ""))

        # ── Flags tab ──
        for w in self.flags_scroll.winfo_children():
            w.destroy()

        if not r["flags"]:
            FlagRow(self.flags_scroll, "✅", "No suspicious signals detected.",
                    severity="success").pack(fill="x", pady=3)
        else:
            for flag in r["flags"]:
                FlagRow(self.flags_scroll,
                        flag["icon"], flag["text"],
                        flag["severity"]).pack(fill="x", pady=3)

        # ── URLs tab ──
        for w in self.urls_scroll.winfo_children():
            w.destroy()

        if not r["urls"]:
            ctk.CTkLabel(self.urls_scroll, text="No URLs found.",
                         text_color=COLORS["muted"],
                         font=("Courier New", 12)).pack(pady=20)
        else:
            for url, susp in r["urls"]:
                URLRow(self.urls_scroll, url, susp).pack(fill="x", pady=3)

        # ── Headers tab ──
        self.headers_text.configure(state="normal")
        self.headers_text.delete("1.0", "end")
        self.headers_text.insert("1.0", r.get("headers_raw", ""))
        self.headers_text.configure(state="disabled")


# ─────────────────────────────────────────────
if __name__ == "__main__":
    app = PhishingDetectorApp()
    app.mainloop()
