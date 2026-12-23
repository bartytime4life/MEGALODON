"""Native desktop view. All sampling runs on a single cancellable Tk timer."""
import ctypes
from datetime import datetime
import math
from pathlib import Path
import sqlite3
import sys
import tkinter as tk
from tkinter import messagebox, ttk

from .engine import Demo, INTERVAL, Live, Totals
from .inspection import Inspector
from .protection import Protection, alert_title, listener_context, recurrence
from .updates import DesktopUpdates

BG, PANEL, ROW, LINE = "#07141c", "#0c202b", "#112934", "#294956"
NAV, ACTIVE = "#041117", "#12393c"
TEXT, SOFT, DIM = "#deeff3", "#b4cad3", "#96b2bd"
SEA, BLUE, GOLD, RED = "#79efdc", "#77bdff", "#f4cd85", "#ff998f"
TCP = (("Application", 167), ("PID", 63), ("Type", 67), ("Local endpoint", 181),
       ("Remote endpoint", 200), ("State", 111), ("Scope", 124))
COLUMNS = {
    "Connections": TCP, "Listeners": TCP, "UDP": TCP,
    "Protection": (("Time", 80), ("Action", 92), ("Source", 109), ("Policy or signature", 345),
                   ("Source IP", 138), ("Destination IP", 140)),
    "Review": (("Time", 90), ("Priority", 80), ("Observation", 227),
               ("Application", 190), ("Endpoint", 265)),
    "History": (("Local time", 220), ("Established TCP", 180), ("Listening TCP", 180), ("Bound UDP", 180)),
    "Findings": (("Offset", 96), ("Priority", 95), ("MEGALODON rule", 240),
                 ("Source", 220), ("Destination", 220)),
    "Events": (("Offset", 92), ("Type", 76), ("Source", 220), ("Destination", 220),
               ("Bytes", 110), ("Flags", 90)),
}
HINTS = {
    "Protection": "Update Now checks the app and ET Open rules  /  Double-click a grouped alert for its timeline",
    "Connections": "All adapters  /  TCP sockets, including local and closing connections. A snapshot cannot establish direction.",
    "Listeners": "Local TCP binds  /  A listening socket does not establish that another device can reach it.",
    "UDP": "Local UDP bindings  /  Windows lists the local endpoint and owner here. Remote peers are unknown.",
    "Review": "This session  /  TCP listener changes and first observed apps after the baseline. Review signals are not proof of compromise.",
    "History": "Optional local history  /  Counts every 30 seconds. Older than 24 hours is trimmed when saving. No app names or addresses.",
    "Findings": "Synthetic findings only  /  These examples do not describe this PC. Choose Live to start reading Windows.",
    "Events": "MEGALODON sample  /  Synthetic packet metadata in time order. No live network data is collected.",
}


def units(value):
    if value is None:
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            return f"{value:,.0f} {unit}" if unit == "B" or value >= 100 else f"{value:.1f} {unit}"
        value /= 1000


def button(parent, title, command, color=PANEL):
    return tk.Button(parent, text=title, command=command, bg=color, fg=TEXT,
                     activebackground=LINE, activeforeground=TEXT, font=("Segoe UI", 10, "bold"),
                     padx=15, pady=6, relief="flat", borderwidth=0, highlightthickness=1,
                     highlightbackground=color, highlightcolor=SEA, cursor="hand2")


def label(parent, title="", size=10, fg=TEXT, weight="normal", **kwargs):
    return tk.Label(parent, text=title, font=("Segoe UI", size, weight),
                    bg=parent["bg"], fg=fg, anchor="w", **kwargs)


class Monitor:
    def __init__(self, window, folder, *, live=False, factory=Live):
        self.win, self.folder, self.factory = window, folder, factory
        self.sensor, self.defender = Inspector(), Protection()
        self.rule_update = DesktopUpdates()
        self.update_timer = None
        self.model = self.timer = self.db = None
        self.paused = self.live = False
        self.tab, self.sort, self.series = "", None, []
        self.scale = max(1.0, window.winfo_fpixels("1i") / 96)
        window.title("MEGALODON   /   Windows network monitor")
        window.configure(bg=BG)
        width = min(self.px(1160), window.winfo_screenwidth() - 50)
        height = min(self.px(780), window.winfo_screenheight() - self.px(86))
        window.geometry(f"{width}x{height}")
        window.minsize(min(width, self.px(880)), min(height, self.px(580)))
        window.protocol("WM_DELETE_WINDOW", self.close)
        window.report_callback_exception = self.handle_error
        self.style()
        self.build()
        self.switch(live)

    def px(self, n):
        return round(self.scale * n)

    def style(self):
        s = ttk.Style(self.win)
        s.theme_use("clam")
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT,
                    font=("Segoe UI", 10), rowheight=self.px(33), borderwidth=0, relief="flat")
        s.map("Treeview", background=[("selected", "#20545c")], foreground=[("selected", TEXT)])
        s.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), padding=(7, 8),
                    foreground=SOFT, background=ACTIVE, borderwidth=0, relief="flat")
        s.map("Treeview.Heading", background=[("active", "#365269")])
        s.configure("TScrollbar", troughcolor=PANEL, background=LINE, arrowcolor=TEXT,
                    bordercolor=BG, lightcolor=LINE, darkcolor=LINE, arrowsize=13)
        s.configure("TCombobox", arrowcolor=SEA, bordercolor=LINE, padding=4)
        s.map("TCombobox", fieldbackground=[("readonly", ROW)], foreground=[("readonly", TEXT)],
              selectbackground=[("readonly", ROW)], selectforeground=[("readonly", TEXT)],
              background=[("readonly", ROW)])

    def show_help(self, _event=None):
        if self.live:
            guide = (
                "Live | Start with Connections and Listeners. Check the sample time "
                "and any collection gaps.\n\n"
                "Protection | Check the source and time before comparing totals. "
                "Boot Monitor alerts count matches. Blocks count temporary rule additions. "
                "A match alone cannot establish a successful login.\n\n"
                "Updates | Read the desktop and rules results separately. "
                "After a desktop update, reopen from Start."
            )
        else:
            guide = (
                "Demo | These events are fictional. Select a finding and compare "
                "its time and endpoints with Events.\n\n"
                "Live uses this computer's network information. Switch only when "
                "authorized. Opening Help keeps your current mode."
            )
        messagebox.showinfo("MEGALODON | Field guide", guide, parent=self.win)

    def build(self):
        page = tk.Frame(self.win, bg=BG, padx=self.px(16), pady=self.px(10))
        page.pack(fill="both", expand=True)
        header = tk.Frame(page, bg=BG)
        header.pack(fill="x")
        mark = tk.Frame(header, bg=ACTIVE, highlightbackground="#257977", highlightthickness=1)
        mark.pack(side="left", padx=(0, self.px(10)))
        label(mark, "M", 15, SEA, "bold", padx=self.px(10), pady=self.px(4)).pack()
        brand = tk.Frame(header, bg=BG)
        brand.pack(side="left")
        label(brand, "M E G A L O D O N", 11, TEXT, "bold").pack(anchor="w")
        label(brand, "Local defense telemetry  /  Windows", 9, DIM).pack(anchor="w")
        modes = tk.Frame(header, bg=NAV, padx=3, pady=3)
        modes.pack(side="right")
        self.live_btn = button(modes, "Live", lambda: self.switch(True))
        self.demo_btn = button(modes, "Demo", lambda: self.switch(False))
        self.demo_btn.pack(side="left")
        self.live_btn.pack(side="left")
        help_btn = button(modes, "Help  F1", self.show_help, ROW)
        help_btn.configure(padx=8)
        help_btn.pack(side="left")
        self.win.bind("<F1>", self.show_help)
        self.pause_btn = button(header, "Pause", self.pause, ROW)
        self.security = tk.Frame(page, bg=NAV, padx=6, pady=2)
        self.packet_btn = button(self.security, "Inspect packets", self.toggle_inspection, ROW)
        self.packet_btn.configure(pady=3)
        self.packet_btn.pack(side="left")
        self.policy = label(self.security, size=9, weight="bold")
        self.policy.pack(side="right", padx=6)
        self.packet_status = label(self.security, size=9, fg=SOFT)
        self.packet_status.pack(side="left", padx=9)
        self.status = label(page, size=9, fg=GOLD, weight="bold", padx=9, pady=3)
        self.status.configure(bg=ROW, highlightbackground=LINE, highlightthickness=1)
        self.status.pack(fill="x", pady=self.px(7))
        self.tabs = tk.Frame(page, bg=NAV, padx=4, pady=3,
                             highlightbackground=LINE, highlightthickness=1)
        self.tabs.pack(fill="x", pady=(0, self.px(8)))
        self.stats = []
        metrics = tk.Frame(page, bg=BG)
        metrics.pack(fill="x")
        for i in range(4):
            metrics.columnconfigure(i, weight=1, uniform="card")
            card = tk.Frame(metrics, bg=PANEL, padx=12, pady=4,
                            highlightbackground=LINE, highlightthickness=1)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if not i else 7, 0))
            name = label(card, size=9, fg=SOFT, weight="bold")
            value = label(card, size=18, weight="bold")
            name.pack(fill="x")
            value.pack(fill="x")
            self.stats.append((name, value))
        graph = tk.Frame(page, bg=PANEL, padx=12, pady=5,
                         highlightbackground=LINE, highlightthickness=1)
        graph.pack(fill="x", pady=(8, 10))
        top = tk.Frame(graph, bg=PANEL)
        top.pack(fill="x")
        self.graph_title = label(top, size=10, weight="bold")
        self.graph_title.pack(side="left")
        self.rx_key = label(top, "● Receive", 9, SEA)
        self.tx_key = label(top, "● Send", 9, BLUE)
        self.adapter = ttk.Combobox(top, state="readonly", width=22, font=("Segoe UI", 9))
        self.adapter.bind("<<ComboboxSelected>>", self.select_adapter)
        self.legend = label(top, size=9, fg=SOFT)
        self.legend.pack(side="right", padx=12)
        self.chart = tk.Canvas(graph, bg=PANEL, height=self.px(104), highlightthickness=0)
        self.chart.pack(fill="x", pady=(3, 0))
        self.win.bind("<Configure>", self.resize, add="+")
        self.chart.bind("<Configure>", lambda _: self.draw())
        self.toolbar = tk.Frame(page, bg=BG)
        self.toolbar.pack(fill="x")
        self.section = label(self.toolbar, size=13, weight="bold")
        self.section.pack(side="left")
        self.query = tk.StringVar()
        self.search = tk.Entry(self.toolbar, textvariable=self.query, bg=ROW, fg=TEXT, relief="flat",
                               font=("Segoe UI", 10), width=24, insertbackground=SEA, highlightthickness=1,
                               highlightbackground=LINE, highlightcolor=SEA)
        self.search.pack(side="right", ipady=5)
        label(self.toolbar, "Filter ", 9, SOFT).pack(side="right")
        self.query.trace_add("write", lambda *_: self.render_rows())
        self.search.bind("<Escape>", lambda _: self.query.set(""))
        self.win.bind("<Control-f>", lambda _: self.search.focus_set())
        actions = tk.Frame(page, bg=BG)
        actions.pack(fill="x", pady=6)
        self.update_btn = button(actions, "Update Now", self.update_now, SEA)
        self.update_btn.config(fg=BG, disabledforeground=SOFT, pady=4)
        self.build_btn = button(actions, "App build", self.show_build, ROW)
        self.build_btn.config(pady=4)
        self.build_btn.pack(side="right", padx=(8, 0))
        self.hint = label(actions, size=9, fg=SOFT)
        self.hint.configure(justify="left")
        self.hint.bind("<Configure>", lambda e: self.hint.configure(wraplength=max(1, e.width - 6)))
        self.hint.pack(side="left", fill="x", expand=True)
        footer = tk.Frame(page, bg=BG)
        footer.pack(side="bottom", fill="x", pady=(8, 0))
        self.total = label(footer, size=9, fg=DIM)
        self.total.pack(side="left")
        self.save = tk.BooleanVar(value=False)
        self.keep = tk.Checkbutton(footer, variable=self.save, command=self.toggle_save, text="Save counts locally",
                                   bg=BG, fg=SOFT, activebackground=BG, activeforeground=TEXT, selectcolor=PANEL,
                                   cursor="hand2", font=("Segoe UI", 9))
        self.mode_note = label(footer, size=9, fg=SOFT)
        self.mode_note.pack(side="right")
        panel = tk.Frame(page, bg=PANEL)
        panel.pack(fill="both", expand=True)
        panel.rowconfigure(0, weight=1)
        panel.columnconfigure(0, weight=1)
        self.table = ttk.Treeview(panel, show="headings", selectmode="browse")
        sy = ttk.Scrollbar(panel, orient="vertical", command=self.table.yview)
        sx = ttk.Scrollbar(panel, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        self.table.tag_configure("odd", background=ROW)
        self.table.tag_configure("alert", foreground=GOLD)
        self.table.tag_configure("high", foreground=RED)
        self.table.bind("<Double-1>", self.inspect)
        self.table.bind("<Return>", self.inspect)
        self.buttons = {}

    def resize(self, event):
        if event.widget is not self.win:
            return
        # Leave room for the table on short displays and at high DPI.
        height = max(self.px(46), min(self.px(128), event.height - self.px(655)))
        if int(self.chart["height"]) != height:
            self.chart.configure(height=height)

    def cancel(self):
        if self.timer is not None:
            self.win.after_cancel(self.timer)
            self.timer = None

    def close(self):
        self.cancel()
        if self.update_timer is not None:
            self.win.after_cancel(self.update_timer)
        self.sensor.stop()
        self.defender.close()
        if self.db:
            self.db.close()
        self.win.destroy()

    def handle_error(self, typ, value, tb):
        self.cancel()
        self.sensor.stop()
        self.defender.close()
        self.paused = True
        self.pause_btn.config(text="Retry")
        self.status.config(text=f"Stopped  /  {typ.__name__}  /  Last data may be stale. Retry or switch modes.", fg=RED)

    def switch(self, live):
        if self.model is not None and self.live == live and not self.paused:
            return
        self.cancel()
        self.sensor.stop()
        self.defender.close()
        self.sensor, self.defender = Inspector(), Protection()
        self.security.pack_forget()
        self.adapter.config(state="readonly")
        if self.db:
            self.db.close()
        self.db, self.model, self.tab = None, None, ""
        self.save.set(False)
        self.series = []
        self.live, self.paused = live, False
        self.query.set("")
        self.table.delete(*self.table.get_children())
        self.total.config(text="")
        self.adapter.set("")
        self.adapter.config(values=())
        self.adapter.pack_forget()
        self.keep.pack_forget()
        self.pause_btn.pack_forget()
        self.draw()
        for title, value in self.stats:
            title.config(text="")
            value.config(text="—")
        for widget in self.tabs.winfo_children():
            widget.destroy()
        self.buttons.clear()
        self.live_btn.config(bg=SEA if live else NAV, fg=BG if live else SOFT)
        self.demo_btn.config(bg=NAV if live else GOLD, fg=SOFT if live else BG)
        self.win.title(f"MEGALODON   /   {'Live' if live else 'Demo'}   /   Windows monitor")
        tabs = ("Connections", "Listeners", "UDP", "Review", "Protection", "History") if live else ("Findings", "Events")
        for tab in tabs:
            slot = tk.Frame(self.tabs, bg=NAV, pady=0)
            slot.pack(side="left", expand=True, fill="both", padx=2)
            b = button(slot, tab, lambda t=tab: self.show_tab(t), NAV)
            b.configure(width=1, padx=1, pady=4)
            b.pack(fill="both", expand=True, pady=(0, self.px(2)))
            self.buttons[tab] = b
        if live:
            self.pause_btn.config(text="Pause")
            self.pause_btn.pack(side="right", padx=12)
            self.mode_note.config(text="  •  No packet recording")
            self.security.pack(fill="x", before=self.status, pady=(6, 0))
            self.keep.pack(side="right")
            self.graph_title.config(text="Adapter activity")
            self.rx_key.pack(side="left", padx=(16, 6))
            self.tx_key.pack(side="left")
            self.legend.config(text="2 s interval   /   Last 2 minutes")
            self.adapter.pack(side="right")
            self.status.config(text="Reading Windows counters…", fg=SEA)
            self.model = self.factory()
            self.show_tab(tabs[0])
            self.tick()
        else:
            self.mode_note.config(text="Sample data only")
            self.rx_key.pack_forget()
            self.tx_key.pack_forget()
            self.graph_title.config(text="Sample traffic by second")
            self.legend.config(text="Synthetic timeline   /   Bytes per second")
            self.status.config(text="DEMO    /    Synthetic data only. PC-wide Defender settings stay in effect.", fg=GOLD)
            self.model = Demo()
            self.series = self.model.series
            self.cards([("SAMPLE EVENTS", len(self.model.events), TEXT),
                        ("FINDINGS", len(self.model.findings), GOLD),
                        ("HIGH OR CRITICAL", sum(r[1] in ("HIGH", "CRITICAL") for r in self.model.findings), RED),
                        ("SAMPLE SIZE", units(sum(r[0] for r in self.series)), BLUE)])
            self.draw()
            self.show_tab(tabs[0])

    def cards(self, values):
        for (name, value), (title, data, color) in zip(self.stats, values):
            name.config(text=title)
            value.config(text=str(data) if data is not None else "—", fg=color)

    def pause(self):
        if self.paused:
            if self.model is None:
                self.switch(True)
                return
            self.model.last = None
            self.paused = False
            self.pause_btn.config(text="Pause")
            self.tick()
        else:
            self.paused = True
            self.cancel()
            self.sensor.stop("Inspection off")
            self.defender.close()
            self.security_state()
            self.pause_btn.config(text="Resume")
            self.status.config(text="PAUSED    /    Inspection stopped. Resume, then restart inspection if needed.", fg=GOLD)

    def security_state(self):
        active = bool(self.sensor.process)
        self.adapter.config(state="disabled" if active else "readonly")
        self.packet_btn.config(text="Stop inspection" if active else "Inspect packets",
                               state="disabled" if self.paused or self.model.chosen is None else "normal")
        self.packet_status.config(text=self.sensor.status, fg=SEA if active else SOFT)
        self.policy.config(text=self.defender.status, fg=SEA if self.defender.status == "Defender • Block" else GOLD)

    def toggle_inspection(self):
        if not self.live or self.paused or self.model is None:
            return
        if self.sensor.process:
            self.sensor.stop()
        elif self.model.chosen is not None:
            try:
                self.sensor.start(self.model.chosen)
            except (OSError, ValueError, KeyError, IndexError, RuntimeError):
                self.sensor.stop("Unavailable • check Npcap, Suricata and rules")
        self.security_state()
        self.show_tab("Protection")

    def tick(self):
        self.timer = None
        if not self.live or self.paused:
            return
        m = self.model
        snap = m.sample()
        self.sensor.poll(m.chosen)
        self.defender.poll()
        self.security_state()
        self.adapter.config(values=[a.name for a in snap.adapters])
        self.adapter.set(m.previous[m.chosen].name if m.chosen is not None else "No active adapter")
        notes = []
        if snap.gaps:
            notes.append("Unavailable " + ", ".join(snap.gaps))
        if not snap.adapters:
            notes.append("No adapter counters")
        stamp = datetime.fromtimestamp(m.timestamp).strftime("%H:%M:%S")
        self.status.config(text=f"{'PARTIAL' if notes else 'LIVE'}    /    {stamp}    /    " +
                           (" · ".join(notes) if notes else "Windows endpoint snapshots. Brief connections can be missed."),
                           fg=GOLD if notes else SEA)
        if self.save.get() and self.db:
            try:
                self.db.record(m.timestamp, m.counts)
            except sqlite3.Error:
                self.storage_error()
        self.buttons["Review"].config(text=f"Review ({len(m.review.items)})")
        self.update_rates()
        self.render_rows()
        self.timer = self.win.after(1000 * INTERVAL, self.tick)

    def select_adapter(self, _event):
        idx = self.adapter.current()
        if idx >= 0 and self.live:
            self.model.chosen = self.model.snap.adapters[idx].key
            self.update_rates()

    def update_rates(self):
        self.series = list(self.model.history.get(self.model.chosen, ()))
        rx, tx = self.series[-1] if self.series else (None, None)
        self.cards([("RECEIVE  /  SECOND", units(rx), SEA), ("SEND  /  SECOND", units(tx), BLUE),
                    ("ESTABLISHED TCP", self.model.counts[0], TEXT), ("BOUND UDP", self.model.counts[2], TEXT)])
        self.draw()

    def draw(self):
        c = self.chart
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 100:
            return
        left, bottom = self.px(78), h - self.px(10)
        maximum = max([1] + [v for row in self.series for v in row if v is not None])
        for y in (10, (bottom + 10) / 2, bottom):
            c.create_line(left, y, w, y, fill=LINE)
        c.create_text(1, 10, text=units(maximum) if self.series else "—", fill=DIM, anchor="w")
        c.create_text(1, bottom, text="0 B", fill=DIM, anchor="w")
        if self.live and not any(v is not None for pair in self.series for v in pair):
            c.create_text((left+w)/2, h/2, text="Waiting for consecutive adapter readings", fill=SOFT)
            return
        if not self.live:
            pitch = (w - left) / max(1, len(self.series))
            for i, (v, _) in enumerate(self.series):
                if v:
                    x = left + i * pitch
                    y = bottom - max(3, (bottom-10)*math.log1p(v)/math.log1p(maximum))
                    c.create_rectangle(x, y, x + pitch * .78, bottom, fill=GOLD, outline="")
            self.legend.config(text="Synthetic timeline   /   Bytes per second   /   Log scale")
            return
        for index, color in enumerate((SEA, BLUE)):
            prev = None
            for i, pair in enumerate(self.series):
                val = pair[index]
                if val is None:
                    prev = None
                    continue
                x = w - 5 - (len(self.series)-1-i)*(w-left-5)/59
                y = bottom - (bottom-10)*val/maximum
                if prev:
                    c.create_line(*prev, x, y, width=2, fill=color)
                if i == len(self.series)-1:
                    c.create_oval(x-3, y-3, x+3, y+3, fill=color, outline="")
                prev = (x, y)

    def toggle_save(self):
        if self.save.get():
            try:
                self.db = Totals(self.folder / "counts.sqlite3")
                if not self.paused:
                    self.db.record(self.model.timestamp, self.model.counts)
            except (OSError, ValueError, sqlite3.Error):
                self.storage_error()
        elif self.db:
            self.db.close()
            self.db = None
        self.render_rows()

    def storage_error(self):
        if self.db:
            self.db.close()
        self.db = None
        self.save.set(False)
        messagebox.showerror("Counts", "Cannot use the local counts database. Saving is off.", parent=self.win)

    def show_build(self):
        revision = self.rule_update.running
        details = (
            f"Desktop receipt at startup\n{revision}\n\n"
            "After an update, reopen from Start and compare the full revision "
            "with the selected installation. This local receipt cannot verify authenticity."
            if revision else
            "No valid desktop revision at startup. Check the installation source "
            "and use manual setup. The running revision is unknown."
        )
        messagebox.showinfo("MEGALODON | App build", details + "\n\nET Open updates separately.", parent=self.win)

    def update_now(self):
        if not self.live or self.tab != "Protection" or self.rule_update.process is not None:
            return
        self.rule_update.start()
        self.poll_rule_update()

    def poll_rule_update(self):
        # Pausing sampling or changing tabs must not cancel a requested update.
        self.update_timer = None
        self.rule_update.poll()
        if self.rule_update.process is not None:
            self.update_timer = self.win.after(500, self.poll_rule_update)
        elif self.live:
            self.defender.read_boot()
            if self.tab == "Protection":
                self.render_rows()
        self.show_update_state()

    def show_update_state(self):
        if self.tab != "Protection":
            return
        running = self.rule_update.process is not None
        self.update_btn.config(text="Updating…" if running else "Update Now",
                               state="disabled" if running else "normal", bg=LINE if running else SEA)
        message = self.rule_update.message
        color = SEA if self.rule_update.succeeded else GOLD
        build = self.rule_update.running[:8] or "manual install"
        self.hint.config(text=message or f"{build}  /  {HINTS[self.tab]}", fg=color if message else SOFT)

    def show_tab(self, tab):
        self.tab, self.sort = tab, None
        self.section.config(text=tab)
        if tab == "Protection":
            self.update_btn.pack(side="right", before=self.hint, padx=(8, 0))
            self.show_update_state()
        else:
            self.update_btn.pack_forget()
            self.hint.config(text=HINTS[tab], fg=SOFT)
        for name, btn in self.buttons.items():
            selected = tab == name
            btn.master.config(bg=SEA if selected else NAV)
            color = ACTIVE if selected else NAV
            btn.config(bg=color, highlightbackground=color, fg=TEXT if selected else SOFT)
        self.table.config(columns=[str(i) for i in range(len(COLUMNS[tab]))])
        for i, (title, width) in enumerate(COLUMNS[tab]):
            self.table.heading(str(i), text=title, anchor="w", command=lambda j=i: self.order(j))
            self.table.column(str(i), width=self.px(width), minwidth=self.px(width * .8), anchor="w")
        self.query.set("")
        self.table.yview_moveto(0)
        self.table.xview_moveto(0)

    def order(self, index):
        reverse = bool(self.sort and self.sort[0] == index and not self.sort[1])
        self.sort = (index, reverse)
        for i, (title, _) in enumerate(COLUMNS[self.tab]):
            self.table.heading(str(i), text=title + ((" ▼" if reverse else " ▲") if index == i else ""))
        self.render_rows()

    def render_rows(self):
        if not self.tab or self.model is None:
            return
        if not self.live:
            rows = self.model.events if self.tab == "Events" else self.model.findings
        elif not self.model.snap:
            rows = []
        elif self.tab == "Protection":
            rows = self.defender.boot_rows + self.defender.rows[:1] + list(self.sensor.events.rows) + self.defender.rows[1:]
        elif self.tab == "History":
            rows = []
            if self.db:
                try:
                    rows = [(datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S"),
                             *(n if n is not None else "—" for n in counts)) for t, *counts in self.db.rows()]
                except (sqlite3.Error, ValueError, OSError, OverflowError, TypeError):
                    self.storage_error()
        else:
            rows = self.model.rows(self.tab)
        q = self.query.get().strip().casefold()
        if q:
            rows = [r for r in rows if q in " ".join(map(str, r)).casefold()]
        if self.sort:
            idx, reverse = self.sort
            def key(row):
                value = str(row[idx]).replace(",", "").removeprefix("+").removesuffix(" s")
                try:
                    return (0, float(value))
                except ValueError:
                    return (1, value.casefold())
            rows = sorted(rows, key=key, reverse=reverse)
        text = f"{min(len(rows),1000):,} of {len(rows):,} rows   /   Double-click for details"
        if self.tab == "History" and not self.db:
            text = "Enable Save counts locally to start or view history."
        if self.tab == "Review" and not rows and not q:
            text = "No review items observed yet."
        self.total.config(text=text)
        old = self.table.get_children()
        selection = self.table.selection()
        for i, row in enumerate(rows[:1000]):
            tags = ["odd"] if i % 2 else []
            if row[1] in ("CRITICAL", "HIGH"):
                tags.append("high")
            elif row[1] == "MEDIUM" or (self.tab == "Protection" and row[2] == "Boot Suricata"):
                tags.append("alert")
            if i < len(old):
                if old[i] in selection and tuple(map(str, row)) != tuple(self.table.set(old[i]).values()):
                    self.table.selection_remove(old[i])
                self.table.item(old[i], values=row, tags=tags)
            else:
                self.table.insert("", "end", values=row, tags=tags)
        self.table.delete(*old[len(rows):])

    def inspect(self, _event):
        selected = self.table.selection()
        if selected:
            if self.tab == "Protection":
                row = tuple(self.table.set(selected[0], str(i)) for i in range(len(COLUMNS[self.tab])))
                group = self.defender.alert_details.get(row)
                if group:
                    self.alert_window(*group)
                    return
            detail = "\n".join(f"{name}    {self.table.set(selected[0], str(i))}"
                               for i, (name, _) in enumerate(COLUMNS[self.tab]))
            messagebox.showinfo(self.tab, detail, parent=self.win)

    def alert_window(self, sid, events):
        first, last = events[0][0], events[-1][0]
        span = last - first
        win = tk.Toplevel(self.win, bg=BG)
        win.title(alert_title(sid))
        win.transient(self.win)

        def close_details(_event=None):
            win.destroy()
            self.table.focus_set()

        win.bind("<Escape>", close_details)
        win.protocol("WM_DELETE_WINDOW", close_details)
        body = tk.Frame(win, bg=BG, padx=self.px(20), pady=self.px(16))
        body.pack(fill="both", expand=True)
        label(body, "BOOT SURICATA    /    RETAINED ALERTS", 9, SEA, "bold").pack(fill="x")
        label(body, alert_title(sid), 16, TEXT, "bold").pack(fill="x")
        summary = f"{len(events)} retained (20 max)   ·   Span {span // 60}m {span % 60}s"
        if len(events) > 1:
            summary += f"   ·   Mean gap {span / (len(events) - 1):.1f} s"
        label(body, summary, 10, GOLD).pack(fill="x", pady=6)
        counts = recurrence(events)
        chart = tk.Canvas(body, bg=PANEL, width=self.px(510), height=self.px(110), highlightthickness=0)
        chart.pack(fill="x")

        def draw_counts(event):
            chart.delete("all")
            step = event.width / len(counts)
            base = event.height - self.px(8)
            for i, count in enumerate(counts):
                x = (i + .5) * step
                top = base - (base - self.px(24)) * count / max(counts)
                width = min(step * .34, self.px(30))
                chart.create_rectangle(x - width, top, x + width, base, fill=SEA, outline="")
                chart.create_text(x, top - self.px(11), text=str(count), fill=TEXT)

        chart.bind("<Configure>", draw_counts)
        caption = "10 equal intervals, oldest to newest" if span else "One recorded second"
        label(body, caption + "   ·   Counts reflect retained alerts only", 9, SOFT).pack(fill="x")
        if sid == 2001219:
            label(body, listener_context(self.model.snap) + " · latest sample", 11, BLUE,
                  "bold").pack(fill="x", pady=(10, 0))
            label(body, "Review Listeners for TCP 22. This sample cannot establish past exposure.",
                  10, SOFT).pack(fill="x")
        label(body, "A shared signature cannot identify a sender, login or block decision.",
              10, SOFT).pack(fill="x", pady=6)
        # Keep the explanatory lines within the chart width at high DPI.
        for child in body.winfo_children():
            if isinstance(child, tk.Label):
                child.configure(wraplength=self.px(500), justify="left")
        log = tk.Text(body, height=min(5, len(events)), width=48, bg=PANEL, fg=TEXT,
                      font=("Consolas", 10), relief="flat", wrap="word", takefocus=True)
        for stamp, level in reversed(events):
            when = datetime.fromtimestamp(stamp).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
            log.insert("end", f"{when}    Severity {level}\n")
        log.config(state="disabled")
        scroll = ttk.Scrollbar(body, command=log.yview)
        log.config(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        log.pack(fill="both", expand=True)

        def navigate(event):
            if event.keysym in ("Home", "End"):
                log.yview_moveto(0 if event.keysym == "Home" else 1)
            else:
                log.yview_scroll(-1 if event.keysym == "Prior" else 1, "pages")
            return "break"

        for key in ("Home", "End", "Prior", "Next"):
            log.bind(f"<{key}>", navigate)
        win.minsize(self.px(550), self.px(350))
        log.focus_set()


def run(live, inspect=False):
    ctypes.windll.user32.SetProcessDPIAware()
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Start MEGALODON as a regular user")
    root = tk.Tk()
    folder = Path(sys.prefix).resolve().parent.parent / "windows"
    if not folder.is_dir() or folder.is_junction() or folder.is_symlink():
        raise RuntimeError("Windows monitor installation incomplete")
    try:
        root.iconbitmap(str(folder / "MEGALODON.ico"))
    except tk.TclError:
        pass
    app = Monitor(root, folder, live=live)
    if inspect:
        root.after_idle(app.toggle_inspection)
    root.mainloop()
