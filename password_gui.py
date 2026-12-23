#!/usr/bin/env python3
"""
Password Strength Checker - desktop window (Tkinter, built into Python)
Run:  py password_gui.py
Needs password_checker.py in the same folder.

Privacy: the password stays in this window. The only network call is the
optional breach check, which sends just 5 characters of a SHA-1 hash.
"""
import threading
import tkinter as tk
from tkinter import ttk

import password_checker as pc

COLORS = {"Very weak": "#dc2626", "Weak": "#ea580c", "Fair": "#d97706",
          "Strong": "#65a30d", "Very strong": "#16a34a"}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Strength Checker")
        self.geometry("560x640")
        self.minsize(520, 600)
        self.configure(padx=18, pady=14)
        self._breach_result = None
        self._build()

    # ------------------------------------------------------------------ UI
    def _build(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        self.configure(bg=style.lookup("TFrame", "background") or "#dcdad5")
        style.configure("Bar.Horizontal.TProgressbar", thickness=14)

        ttk.Label(self, text="Password Strength Checker", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(self, text="Type a password. It never leaves this window.",
                  foreground="#64748b").pack(anchor="w", pady=(0, 10))

        row = ttk.Frame(self)
        row.pack(fill="x")
        self.var = tk.StringVar()
        self.var.trace_add("write", lambda *_: self.refresh())
        self.entry = ttk.Entry(row, textvariable=self.var, show="\u2022", font=("Consolas", 13))
        self.entry.pack(side="left", fill="x", expand=True)
        self.show = tk.BooleanVar(value=False)
        ttk.Checkbutton(row, text="Show", variable=self.show, command=self._toggle).pack(side="left", padx=8)

        self.bar = ttk.Progressbar(self, maximum=100, style="Bar.Horizontal.TProgressbar")
        self.bar.pack(fill="x", pady=(12, 4))
        self.rating = ttk.Label(self, text="", font=("Segoe UI", 13, "bold"))
        self.rating.pack(anchor="w")
        self.bits = ttk.Label(self, text="", foreground="#475569")
        self.bits.pack(anchor="w")

        ttk.Label(self, text="Estimated time to crack", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(12, 2))
        self.times = ttk.Label(self, text="", justify="left", foreground="#334155")
        self.times.pack(anchor="w")

        ttk.Label(self, text="Feedback", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(12, 2))
        self.feedback = ttk.Label(self, text="", justify="left", wraplength=520, foreground="#334155")
        self.feedback.pack(anchor="w")

        ttk.Label(self, text="Breach check", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(12, 2))
        brow = ttk.Frame(self)
        brow.pack(fill="x")
        self.breach_btn = ttk.Button(brow, text="Check Have I Been Pwned", command=self.start_breach_check)
        self.breach_btn.pack(side="left")
        self.breach_lbl = ttk.Label(brow, text="", wraplength=330)
        self.breach_lbl.pack(side="left", padx=10)

        ttk.Separator(self).pack(fill="x", pady=14)
        ttk.Label(self, text="Generate a strong password", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        grow = ttk.Frame(self)
        grow.pack(fill="x", pady=6)
        ttk.Label(grow, text="Length").pack(side="left")
        self.length = tk.IntVar(value=16)
        ttk.Spinbox(grow, from_=8, to=64, width=5, textvariable=self.length).pack(side="left", padx=6)
        self.symbols = tk.BooleanVar(value=True)
        ttk.Checkbutton(grow, text="Symbols", variable=self.symbols).pack(side="left", padx=6)
        ttk.Button(grow, text="Generate", command=self.generate).pack(side="left", padx=6)
        ttk.Button(grow, text="Copy", command=self.copy).pack(side="left")
        self.note = ttk.Label(self, text="", foreground="#64748b")
        self.note.pack(anchor="w")

        self.refresh()

    # ------------------------------------------------------------- actions
    def _toggle(self):
        self.entry.configure(show="" if self.show.get() else "\u2022")

    def refresh(self):
        pw = self.var.get()
        r = pc.analyze(pw)
        color = COLORS.get(r["rating"], "#64748b")
        ttk.Style(self).configure("Bar.Horizontal.TProgressbar", background=color)
        self.bar["value"] = r["score"] if pw else 0
        self.rating.configure(text=r["rating"] if pw else "", foreground=color)
        self.bits.configure(text=f"{r['bits']} bits of entropy, {r['length']} characters" if pw else "")
        self.times.configure(text="\n".join(f"{n}: {t}" for n, t in r["crack_times"]) if pw else "")
        self.feedback.configure(text="\n".join(f"\u2022 {f}" for f in r["feedback"]) if pw else "")
        self.breach_lbl.configure(text="")  # result belongs to the previous text

    def start_breach_check(self):
        pw = self.var.get()
        if not pw:
            self.breach_lbl.configure(text="Type a password first.")
            return
        self.breach_btn.state(["disabled"])
        self.breach_lbl.configure(text="Checking...", foreground="#475569")
        self._breach_result = "pending"
        threading.Thread(target=self._worker, args=(pw,), daemon=True).start()
        self.after(150, self._poll)

    def _worker(self, pw):
        self._breach_result = ("done", pc.breach_count(pw))

    def _poll(self):
        if self._breach_result == "pending":
            self.after(150, self._poll)
            return
        _, count = self._breach_result
        self.breach_btn.state(["!disabled"])
        if count is None:
            self.breach_lbl.configure(text="Could not reach the service (offline?).", foreground="#475569")
        elif count == 0:
            self.breach_lbl.configure(text="Not found in known breaches.", foreground="#16a34a")
        else:
            self.breach_lbl.configure(text=f"Found {count:,} times in breaches. Do not use it.",
                                      foreground="#dc2626")

    def generate(self):
        try:
            pw = pc.generate(int(self.length.get()), symbols=self.symbols.get())
        except (ValueError, tk.TclError):
            self.note.configure(text="Length must be a number from 8 to 64.")
            return
        self.show.set(True)
        self._toggle()
        self.var.set(pw)
        self.note.configure(text="Generated with Python's secrets module.")

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.var.get())
        self.note.configure(text="Copied to clipboard.")


if __name__ == "__main__":
    App().mainloop()
