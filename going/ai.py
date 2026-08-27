"""
AI Security Monitor
--------------------
A desktop tool for tracking AI agents deployed inside an organization,
scoring their risk based on the access they've been granted, and keeping
an auditable activity log of every change.

Run with:  python ai_security_monitor.py
Default login on first run:  admin / admin123  (you'll be asked to keep
or change it the first time you log in).
"""

import tkinter as tk
from tkinter import messagebox, ttk, simpledialog, filedialog
import sqlite3
import hashlib
import hmac
import os
import csv
from datetime import datetime, date

DB_PATH = "security.db"

# =========================================================================
# DATABASE LAYER
# =========================================================================

class Database:
    """Thin wrapper around sqlite3 so the rest of the app never writes raw
    SQL inline. Keeps schema creation/migration in one place."""

    def __init__(self, path):
        self.conn = sqlite3.connect(path)
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.cur = self.conn.cursor()
        self._create_schema()
        self._migrate()
        self._seed_default_admin()

    # ---- schema -----------------------------------------------------
    def _create_schema(self):
        self.cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin'
            )
        """)

        self.cur.execute("""
            CREATE TABLE IF NOT EXISTS agents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                department TEXT,
                description TEXT,
                risk TEXT,
                score INTEGER,
                reasons TEXT,
                date_added TEXT,
                last_reviewed TEXT
            )
        """)

        self.cur.execute("""
            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT,
                agent TEXT,
                risk TEXT,
                performed_by TEXT,
                time TEXT
            )
        """)
        self.conn.commit()

    def _migrate(self):
        """Add columns that might be missing if upgrading from an older
        version of the schema, so existing security.db files don't break."""
        agent_cols = {row[1] for row in self.cur.execute("PRAGMA table_info(agents)")}
        for col, decl in [
            ("department", "TEXT"),
            ("description", "TEXT"),
            ("score", "INTEGER"),
            ("date_added", "TEXT"),
            ("last_reviewed", "TEXT"),
        ]:
            if col not in agent_cols:
                self.cur.execute(f"ALTER TABLE agents ADD COLUMN {col} {decl}")

        log_cols = {row[1] for row in self.cur.execute("PRAGMA table_info(activity_logs)")}
        if "performed_by" not in log_cols:
            self.cur.execute("ALTER TABLE activity_logs ADD COLUMN performed_by TEXT")

        self.conn.commit()

    def _seed_default_admin(self):
        self.cur.execute("SELECT COUNT(*) FROM users")
        if self.cur.fetchone()[0] == 0:
            salt, pw_hash = hash_password("admin123")
            self.cur.execute(
                "INSERT INTO users (username, salt, password_hash, role) VALUES (?,?,?,?)",
                ("admin", salt, pw_hash, "admin"),
            )
            self.conn.commit()


# =========================================================================
# PASSWORD HASHING  (PBKDF2-HMAC-SHA256, per-user random salt)
# =========================================================================

def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    pw_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return salt.hex(), pw_hash.hex()


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    _, candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, hash_hex)


# =========================================================================
# RISK ENGINE
# =========================================================================

RISK_FACTORS = [
    # (variable name, label, weight)
    ("internet", "Internet Access", 1),
    ("private", "Private / Customer Data Access", 3),
    ("files", "Local File System Access", 2),
    ("external", "External System / API Access", 2),
    ("autonomous", "Acts Autonomously (no human approval step)", 3),
    ("credentials", "Holds Stored Credentials / Secrets", 3),
]


def calculate_risk(flags: dict):
    """flags: dict of factor-name -> bool. Returns (level, score, reasons_str)."""
    score = 0
    reasons = []
    for key, label, weight in RISK_FACTORS:
        if flags.get(key):
            score += weight
            reasons.append(label)

    if score <= 2:
        level = "LOW"
    elif score <= 6:
        level = "MEDIUM"
    else:
        level = "HIGH"

    if not reasons:
        reasons.append("No special access granted")

    return level, score, ", ".join(reasons)


RISK_COLORS = {"LOW": "#2e7d32", "MEDIUM": "#e6a800", "HIGH": "#c62828"}


# =========================================================================
# APP
# =========================================================================

class SecurityMonitorApp:

    def __init__(self, root, db: Database):
        self.root = root
        self.db = db
        self.cur = db.cur
        self.conn = db.conn
        self.current_user = None

        self.root.title("AI Security Monitor")
        self.root.geometry("1150x780")
        self.root.minsize(950, 650)

        self._setup_style()
        self.root.withdraw()
        self.show_login()

    # ---------------------------------------------------------------
    # STYLE
    # ---------------------------------------------------------------
    def _setup_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=26, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
        style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(14, 8))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))

    # ---------------------------------------------------------------
    # LOGIN
    # ---------------------------------------------------------------
    def show_login(self):
        self.login_win = tk.Toplevel(self.root)
        self.login_win.title("Company Login")
        self.login_win.geometry("380x320")
        self.login_win.resizable(False, False)
        self.login_win.protocol("WM_DELETE_WINDOW", self.root.destroy)

        frame = ttk.Frame(self.login_win, padding=30)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="AI Security Monitor", font=("Segoe UI", 16, "bold")).pack(pady=(0, 20))

        ttk.Label(frame, text="Username").pack(anchor="w")
        self.username_entry = ttk.Entry(frame)
        self.username_entry.pack(fill="x", pady=(0, 10))
        self.username_entry.insert(0, "admin")

        ttk.Label(frame, text="Password").pack(anchor="w")
        self.password_entry = ttk.Entry(frame, show="*")
        self.password_entry.pack(fill="x", pady=(0, 20))
        self.password_entry.bind("<Return>", lambda e: self.attempt_login())

        ttk.Button(frame, text="Login", style="Accent.TButton", command=self.attempt_login).pack(fill="x")
        ttk.Label(frame, text="Default: admin / admin123", foreground="#888").pack(pady=(15, 0))

        self.username_entry.focus_set()

    def attempt_login(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get()

        self.cur.execute(
            "SELECT username, salt, password_hash FROM users WHERE username=?",
            (username,),
        )
        row = self.cur.fetchone()

        if row and verify_password(password, row[1], row[2]):
            self.current_user = row[0]
            self.login_win.destroy()
            self.root.deiconify()
            self.build_main_ui()
            if username == "admin" and password == "admin123":
                self.root.after(300, self.prompt_password_change)
        else:
            messagebox.showerror("Login Failed", "Wrong username or password", parent=self.login_win)
            self.password_entry.delete(0, tk.END)

    def prompt_password_change(self):
        if messagebox.askyesno(
            "Security Notice",
            "You're using the default password. Change it now?",
        ):
            self.change_password()

    def change_password(self):
        new_pw = simpledialog.askstring("Change Password", "Enter new password:", show="*", parent=self.root)
        if not new_pw:
            return
        if len(new_pw) < 6:
            messagebox.showwarning("Too Short", "Use at least 6 characters.")
            return
        salt, pw_hash = hash_password(new_pw)
        self.cur.execute(
            "UPDATE users SET salt=?, password_hash=? WHERE username=?",
            (salt, pw_hash, self.current_user),
        )
        self.conn.commit()
        messagebox.showinfo("Success", "Password updated.")

    # ---------------------------------------------------------------
    # MAIN UI
    # ---------------------------------------------------------------
    def build_main_ui(self):
        top_bar = ttk.Frame(self.root, padding=(15, 10))
        top_bar.pack(fill="x")

        ttk.Label(top_bar, text="AI Security Monitor", font=("Segoe UI", 18, "bold")).pack(side="left")
        ttk.Label(top_bar, text=f"Logged in as {self.current_user}", foreground="#666").pack(side="left", padx=15)
        ttk.Button(top_bar, text="Change Password", command=self.change_password).pack(side="right", padx=5)
        ttk.Button(top_bar, text="Log Out", command=self.log_out).pack(side="right")

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.dashboard_tab = ttk.Frame(notebook, padding=15)
        self.agents_tab = ttk.Frame(notebook, padding=15)
        self.logs_tab = ttk.Frame(notebook, padding=15)
        self.reports_tab = ttk.Frame(notebook, padding=15)

        notebook.add(self.dashboard_tab, text="Dashboard")
        notebook.add(self.agents_tab, text="AI Agents")
        notebook.add(self.logs_tab, text="Activity Log")
        notebook.add(self.reports_tab, text="Reports")

        self._build_dashboard_tab()
        self._build_agents_tab()
        self._build_logs_tab()
        self._build_reports_tab()

        self.load_agents()
        self.load_logs()
        self.update_dashboard()

    def log_out(self):
        for widget in self.root.winfo_children():
            widget.destroy()
        self.current_user = None
        self.root.withdraw()
        self.show_login()

    # ---------------------------------------------------------------
    # DASHBOARD TAB
    # ---------------------------------------------------------------
    def _build_dashboard_tab(self):
        cards = ttk.Frame(self.dashboard_tab)
        cards.pack(fill="x")

        self.stat_labels = {}
        specs = [("total", "Total Agents", "#37474f"), ("LOW", "Low Risk", RISK_COLORS["LOW"]),
                 ("MEDIUM", "Medium Risk", RISK_COLORS["MEDIUM"]), ("HIGH", "High Risk", RISK_COLORS["HIGH"])]

        for key, title, color in specs:
            card = tk.Frame(cards, bg="white", highlightbackground="#ddd", highlightthickness=1)
            card.pack(side="left", expand=True, fill="both", padx=8, ipady=15)
            tk.Label(card, text="0", font=("Segoe UI", 26, "bold"), fg=color, bg="white").pack()
            tk.Label(card, text=title, font=("Segoe UI", 10), fg="#555", bg="white").pack()
            self.stat_labels[key] = card.winfo_children()[0]

        ttk.Label(self.dashboard_tab, text="Risk Distribution", font=("Segoe UI", 13, "bold")).pack(
            anchor="w", pady=(25, 5)
        )
        self.dash_canvas = tk.Canvas(self.dashboard_tab, height=220, bg="white", highlightbackground="#ddd", highlightthickness=1)
        self.dash_canvas.pack(fill="x")

        ttk.Label(self.dashboard_tab, text="Recent Activity", font=("Segoe UI", 13, "bold")).pack(
            anchor="w", pady=(25, 5)
        )
        recent_cols = ("Action", "Agent", "Risk", "Time")
        self.recent_table = ttk.Treeview(self.dashboard_tab, columns=recent_cols, show="headings", height=6)
        for c in recent_cols:
            self.recent_table.heading(c, text=c)
            self.recent_table.column(c, width=150)
        self.recent_table.pack(fill="both", expand=True)

    def draw_risk_bar_chart(self, counts):
        c = self.dash_canvas
        c.delete("all")
        c.update_idletasks()
        width = max(c.winfo_width(), 400)
        height = 220
        levels = ["LOW", "MEDIUM", "HIGH"]
        max_count = max(counts.values()) if counts and max(counts.values()) > 0 else 1
        bar_width = width / (len(levels) * 3)
        gap = bar_width * 2

        for i, level in enumerate(levels):
            count = counts.get(level, 0)
            bar_h = (count / max_count) * 150
            x0 = gap + i * (bar_width + gap)
            y0 = height - 40 - bar_h
            x1 = x0 + bar_width
            y1 = height - 40
            c.create_rectangle(x0, y0, x1, y1, fill=RISK_COLORS[level], outline="")
            c.create_text((x0 + x1) / 2, y0 - 12, text=str(count), font=("Segoe UI", 11, "bold"))
            c.create_text((x0 + x1) / 2, height - 20, text=level, font=("Segoe UI", 10, "bold"))

    # ---------------------------------------------------------------
    # AGENTS TAB
    # ---------------------------------------------------------------
    def _build_agents_tab(self):
        form = ttk.LabelFrame(self.agents_tab, text="Agent Details", padding=15)
        form.pack(fill="x")

        grid = ttk.Frame(form)
        grid.pack(fill="x")

        ttk.Label(grid, text="Agent Name").grid(row=0, column=0, sticky="w", pady=4)
        self.agent_entry = ttk.Entry(grid, width=35)
        self.agent_entry.grid(row=0, column=1, sticky="w", padx=(10, 30))

        ttk.Label(grid, text="Department / Owner").grid(row=0, column=2, sticky="w", pady=4)
        self.department_entry = ttk.Entry(grid, width=30)
        self.department_entry.grid(row=0, column=3, sticky="w", padx=10)

        ttk.Label(grid, text="Description").grid(row=1, column=0, sticky="w", pady=4)
        self.description_entry = ttk.Entry(grid, width=35)
        self.description_entry.grid(row=1, column=1, sticky="w", padx=(10, 30))

        checks_frame = ttk.LabelFrame(form, text="Access & Behavior Flags", padding=10)
        checks_frame.pack(fill="x", pady=(15, 5))

        self.flag_vars = {}
        for i, (key, label, weight) in enumerate(RISK_FACTORS):
            var = tk.BooleanVar()
            self.flag_vars[key] = var
            ttk.Checkbutton(checks_frame, text=f"{label}  (+{weight})", variable=var).grid(
                row=i // 2, column=i % 2, sticky="w", padx=10, pady=3
            )

        btn_row = ttk.Frame(form)
        btn_row.pack(fill="x", pady=(15, 0))
        ttk.Button(btn_row, text="Add Agent", style="Accent.TButton", command=self.add_agent).pack(side="left", padx=3)
        ttk.Button(btn_row, text="Update Selected", command=self.edit_agent).pack(side="left", padx=3)
        ttk.Button(btn_row, text="Delete Selected", command=self.delete_agent).pack(side="left", padx=3)
        ttk.Button(btn_row, text="Clear Form", command=self.clear_agent_form).pack(side="left", padx=3)
        ttk.Button(btn_row, text="View Assessment", command=self.view_assessment).pack(side="left", padx=3)

        # search / filter bar
        search_row = ttk.Frame(self.agents_tab)
        search_row.pack(fill="x", pady=(15, 5))
        ttk.Label(search_row, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self.load_agents())
        ttk.Entry(search_row, textvariable=self.search_var, width=30).pack(side="left", padx=8)
        ttk.Label(search_row, text="Filter risk:").pack(side="left", padx=(15, 0))
        self.risk_filter_var = tk.StringVar(value="ALL")
        ttk.Combobox(
            search_row, textvariable=self.risk_filter_var, values=["ALL", "LOW", "MEDIUM", "HIGH"],
            width=10, state="readonly"
        ).pack(side="left", padx=8)
        self.risk_filter_var.trace_add("write", lambda *a: self.load_agents())

        cols = ("Agent", "Department", "Risk", "Score", "Reasons", "Added")
        self.agent_table = ttk.Treeview(self.agents_tab, columns=cols, show="headings", height=10)
        widths = {"Agent": 150, "Department": 120, "Risk": 70, "Score": 60, "Reasons": 320, "Added": 100}
        for c in cols:
            self.agent_table.heading(c, text=c, command=lambda col=c: self.sort_table(self.agent_table, col))
            self.agent_table.column(c, width=widths[c])
        self.agent_table.pack(fill="both", expand=True, pady=(5, 0))
        self.agent_table.bind("<<TreeviewSelect>>", self.populate_form_from_selection)

        self.agent_table.tag_configure("LOW", foreground=RISK_COLORS["LOW"])
        self.agent_table.tag_configure("MEDIUM", foreground=RISK_COLORS["MEDIUM"])
        self.agent_table.tag_configure("HIGH", foreground=RISK_COLORS["HIGH"])

    def clear_agent_form(self):
        self.agent_entry.delete(0, tk.END)
        self.department_entry.delete(0, tk.END)
        self.description_entry.delete(0, tk.END)
        for var in self.flag_vars.values():
            var.set(False)
        self.agent_table.selection_remove(self.agent_table.selection())

    def populate_form_from_selection(self, event=None):
        selected = self.agent_table.selection()
        if not selected:
            return
        agent_id = selected[0]
        self.cur.execute(
            "SELECT name, department, description FROM agents WHERE id=?", (agent_id,)
        )
        row = self.cur.fetchone()
        if not row:
            return
        self.agent_entry.delete(0, tk.END)
        self.agent_entry.insert(0, row[0] or "")
        self.department_entry.delete(0, tk.END)
        self.department_entry.insert(0, row[1] or "")
        self.description_entry.delete(0, tk.END)
        self.description_entry.insert(0, row[2] or "")

    def add_agent(self):
        name = self.agent_entry.get().strip()
        if not name:
            messagebox.showwarning("Warning", "Enter an AI agent name")
            return

        flags = {key: var.get() for key, var in self.flag_vars.items()}
        level, score, reasons = calculate_risk(flags)
        today = date.today().isoformat()

        self.cur.execute(
            """INSERT INTO agents (name, department, description, risk, score, reasons, date_added, last_reviewed)
               VALUES (?,?,?,?,?,?,?,?)""",
            (name, self.department_entry.get().strip(), self.description_entry.get().strip(),
             level, score, reasons, today, today),
        )
        self.conn.commit()

        self.add_log("Agent Added", name, level)
        self.clear_agent_form()
        self.load_agents()
        self.update_dashboard()

        messagebox.showinfo("Success", f"AI Agent saved\n\nRisk: {level} (score {score})\nReasons: {reasons}")

    def edit_agent(self):
        selected = self.agent_table.selection()
        if not selected:
            messagebox.showwarning("Warning", "Select an AI agent to update")
            return

        agent_id = selected[0]
        name = self.agent_entry.get().strip()
        if not name:
            messagebox.showwarning("Warning", "Enter an AI agent name")
            return

        flags = {key: var.get() for key, var in self.flag_vars.items()}
        level, score, reasons = calculate_risk(flags)
        today = date.today().isoformat()

        self.cur.execute(
            """UPDATE agents SET name=?, department=?, description=?, risk=?, score=?, reasons=?, last_reviewed=?
               WHERE id=?""",
            (name, self.department_entry.get().strip(), self.description_entry.get().strip(),
             level, score, reasons, today, agent_id),
        )
        self.conn.commit()

        self.add_log("Agent Updated", name, level)
        self.clear_agent_form()
        self.load_agents()
        self.update_dashboard()
        messagebox.showinfo("Success", "AI Agent updated")

    def delete_agent(self):
        selected = self.agent_table.selection()
        if not selected:
            messagebox.showwarning("Warning", "Select an AI agent to delete")
            return

        agent_id = selected[0]
        item = self.agent_table.item(agent_id)
        agent_name, risk = item["values"][0], item["values"][2]

        if not messagebox.askyesno("Confirm Delete", f"Delete '{agent_name}'? This cannot be undone."):
            return

        self.cur.execute("DELETE FROM agents WHERE id=?", (agent_id,))
        self.conn.commit()

        self.add_log("Agent Deleted", agent_name, risk)
        self.clear_agent_form()
        self.load_agents()
        self.update_dashboard()
        messagebox.showinfo("Success", "AI Agent deleted")

    def view_assessment(self):
        selected = self.agent_table.selection()
        if not selected:
            messagebox.showwarning("Warning", "Select an AI agent")
            return

        agent_id = selected[0]
        self.cur.execute(
            "SELECT name, department, description, risk, score, reasons, date_added, last_reviewed FROM agents WHERE id=?",
            (agent_id,),
        )
        row = self.cur.fetchone()
        if not row:
            return
        name, dept, desc, risk, score, reasons, added, reviewed = row

        win = tk.Toplevel(self.root)
        win.title("Security Assessment")
        win.geometry("520x520")
        frame = ttk.Frame(win, padding=20)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="SECURITY ASSESSMENT", font=("Segoe UI", 18, "bold")).pack(pady=(0, 15))
        for label, value in [
            ("Agent", name), ("Department / Owner", dept or "—"), ("Description", desc or "—"),
            ("Date Added", added or "—"), ("Last Reviewed", reviewed or "—"),
        ]:
            row_f = ttk.Frame(frame)
            row_f.pack(fill="x", pady=3)
            ttk.Label(row_f, text=f"{label}:", font=("Segoe UI", 10, "bold"), width=18).pack(side="left")
            ttk.Label(row_f, text=str(value)).pack(side="left")

        ttk.Label(
            frame, text=f"Risk Level: {risk}  (score {score})",
            font=("Segoe UI", 15, "bold"), foreground=RISK_COLORS.get(risk, "black")
        ).pack(pady=(15, 5))

        ttk.Label(frame, text="Risk Reasons", font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=(10, 3))
        reason_box = tk.Text(frame, height=6, wrap="word")
        reason_box.pack(fill="x")
        reason_box.insert(tk.END, reasons)
        reason_box.config(state="disabled")

        status = {
            "HIGH": "HIGH RISK — Immediate review recommended",
            "MEDIUM": "MEDIUM RISK — Review recommended",
            "LOW": "LOW RISK — Routine monitoring recommended",
        }[risk]
        ttk.Label(frame, text=status, font=("Segoe UI", 11, "bold"), foreground=RISK_COLORS.get(risk)).pack(pady=15)

    # ---------------------------------------------------------------
    # LOGS TAB
    # ---------------------------------------------------------------
    def _build_logs_tab(self):
        top = ttk.Frame(self.logs_tab)
        top.pack(fill="x")
        ttk.Label(top, text="All actions are recorded automatically.", foreground="#666").pack(side="left")
        ttk.Button(top, text="Export CSV", command=self.export_logs_csv).pack(side="right")

        cols = ("Action", "Agent", "Risk", "By", "Time")
        self.log_table = ttk.Treeview(self.logs_tab, columns=cols, show="headings", height=20)
        for c in cols:
            self.log_table.heading(c, text=c, command=lambda col=c: self.sort_table(self.log_table, col))
            self.log_table.column(c, width=150)
        self.log_table.pack(fill="both", expand=True, pady=10)

    def add_log(self, action, agent, risk):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.cur.execute(
            "INSERT INTO activity_logs (action, agent, risk, performed_by, time) VALUES (?,?,?,?,?)",
            (action, agent, risk, self.current_user, now),
        )
        self.conn.commit()
        self.load_logs()

    def export_logs_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not path:
            return
        self.cur.execute("SELECT action, agent, risk, performed_by, time FROM activity_logs ORDER BY id")
        rows = self.cur.fetchall()
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Action", "Agent", "Risk", "Performed By", "Time"])
            writer.writerows(rows)
        messagebox.showinfo("Exported", f"Activity log exported to:\n{path}")

    # ---------------------------------------------------------------
    # REPORTS TAB
    # ---------------------------------------------------------------
    def _build_reports_tab(self):
        ttk.Label(self.reports_tab, text="Security Report", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(
            self.reports_tab,
            text="Snapshot of every registered AI agent and its current risk posture.",
            foreground="#666",
        ).pack(anchor="w", pady=(0, 15))

        btn_row = ttk.Frame(self.reports_tab)
        btn_row.pack(fill="x", pady=(0, 10))
        ttk.Button(btn_row, text="Refresh", command=self.refresh_report).pack(side="left")
        ttk.Button(btn_row, text="Export CSV", command=self.export_report_csv).pack(side="left", padx=8)

        cols = ("Agent", "Department", "Risk", "Score", "Reasons", "Last Reviewed")
        self.report_table = ttk.Treeview(self.reports_tab, columns=cols, show="headings", height=16)
        for c in cols:
            self.report_table.heading(c, text=c)
            self.report_table.column(c, width=150)
        self.report_table.pack(fill="both", expand=True)

        self.report_summary_label = ttk.Label(self.reports_tab, font=("Segoe UI", 10, "italic"), foreground="#666")
        self.report_summary_label.pack(anchor="w", pady=10)

        self.refresh_report()

    def refresh_report(self):
        for row in self.report_table.get_children():
            self.report_table.delete(row)

        self.cur.execute(
            "SELECT name, department, risk, score, reasons, last_reviewed FROM agents ORDER BY score DESC"
        )
        rows = self.cur.fetchall()
        for name, dept, risk, score, reasons, reviewed in rows:
            self.report_table.insert(
                "", "end", values=(name, dept or "—", risk, score, reasons, reviewed or "—"),
                tags=(risk,) if risk else (),
            )
        self.report_table.tag_configure("LOW", foreground=RISK_COLORS["LOW"])
        self.report_table.tag_configure("MEDIUM", foreground=RISK_COLORS["MEDIUM"])
        self.report_table.tag_configure("HIGH", foreground=RISK_COLORS["HIGH"])

        self.report_summary_label.config(
            text=f"Report generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} — {len(rows)} agent(s) on record."
        )

    def export_report_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not path:
            return
        self.cur.execute(
            "SELECT name, department, risk, score, reasons, date_added, last_reviewed FROM agents ORDER BY score DESC"
        )
        rows = self.cur.fetchall()
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Agent", "Department", "Risk", "Score", "Reasons", "Date Added", "Last Reviewed"])
            writer.writerows(rows)
        messagebox.showinfo("Exported", f"Report exported to:\n{path}")

    # ---------------------------------------------------------------
    # SHARED LOADERS
    # ---------------------------------------------------------------
    def load_agents(self):
        for row in self.agent_table.get_children():
            self.agent_table.delete(row)

        query = "SELECT id, name, department, risk, score, reasons, date_added FROM agents WHERE 1=1"
        params = []

        search = getattr(self, "search_var", None)
        if search and search.get().strip():
            query += " AND (name LIKE ? OR department LIKE ?)"
            like = f"%{search.get().strip()}%"
            params += [like, like]

        risk_filter = getattr(self, "risk_filter_var", None)
        if risk_filter and risk_filter.get() != "ALL":
            query += " AND risk = ?"
            params.append(risk_filter.get())

        query += " ORDER BY id DESC"
        self.cur.execute(query, params)

        for agent_id, name, dept, risk, score, reasons, added in self.cur.fetchall():
            self.agent_table.insert(
                "", "end", iid=str(agent_id),
                values=(name, dept or "—", risk or "—", score if score is not None else "—",
                        reasons or "Not checked", added or "—"),
                tags=(risk,) if risk else (),
            )

    def load_logs(self):
        for row in self.log_table.get_children():
            self.log_table.delete(row)
        self.cur.execute("SELECT action, agent, risk, performed_by, time FROM activity_logs ORDER BY id DESC")
        rows = self.cur.fetchall()
        for r in rows:
            self.log_table.insert("", "end", values=r)

        if hasattr(self, "recent_table"):
            for row in self.recent_table.get_children():
                self.recent_table.delete(row)
            for action, agent, risk, by, time in rows[:8]:
                self.recent_table.insert("", "end", values=(action, agent, risk, time))

    def update_dashboard(self):
        self.cur.execute("SELECT COUNT(*) FROM agents")
        total = self.cur.fetchone()[0]

        counts = {}
        for level in ("LOW", "MEDIUM", "HIGH"):
            self.cur.execute("SELECT COUNT(*) FROM agents WHERE risk=?", (level,))
            counts[level] = self.cur.fetchone()[0]

        self.stat_labels["total"].config(text=str(total))
        self.stat_labels["LOW"].config(text=str(counts["LOW"]))
        self.stat_labels["MEDIUM"].config(text=str(counts["MEDIUM"]))
        self.stat_labels["HIGH"].config(text=str(counts["HIGH"]))

        self.draw_risk_bar_chart(counts)

    # ---------------------------------------------------------------
    # GENERIC COLUMN SORT
    # ---------------------------------------------------------------
    def sort_table(self, table, col):
        items = [(table.set(k, col), k) for k in table.get_children("")]
        reverse = getattr(table, "_last_sort", None) == (col, False)
        try:
            items.sort(key=lambda t: float(t[0]), reverse=reverse)
        except ValueError:
            items.sort(key=lambda t: t[0].lower(), reverse=reverse)
        for index, (_, k) in enumerate(items):
            table.move(k, "", index)
        table._last_sort = (col, reverse)


# =========================================================================
# ENTRY POINT
# =========================================================================

def main():
    db = Database(DB_PATH)
    root = tk.Tk()
    app = SecurityMonitorApp(root, db)
    root.mainloop()
    db.conn.close()


if __name__ == "__main__":
    main()