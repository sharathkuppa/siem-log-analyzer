import re
import csv
from collections import Counter
from tkinter import *
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText

import matplotlib.pyplot as plt

# ==========================================
# GLOBAL VARIABLES
# ==========================================

alerts = []
failed_ips = Counter()

# ==========================================
# LOAD LOG FILE
# ==========================================

def load_log():

    file_path = filedialog.askopenfilename(
        filetypes=[("Log Files", "*.log"), ("All Files", "*.*")]
    )

    if not file_path:
        return

    analyze_log(file_path)

# ==========================================
# ANALYZE LOG FILE
# ==========================================

def analyze_log(file_path):

    output_box.delete(1.0, END)
    alert_box.delete(1.0, END)

    alerts.clear()
    failed_ips.clear()

    try:

        with open(file_path, "r", encoding="utf-8") as file:
            logs = file.readlines()

        for line in logs:

            output_box.insert(END, line)

            match = re.search(
                r"Failed password.*from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)",
                line
            )

            if match:

                ip = match.group(1)

                failed_ips[ip] += 1

        detect_attacks()

        update_dashboard()

        status_var.set("Analysis Completed")

        messagebox.showinfo(
            "Success",
            "Log analysis completed successfully"
        )

    except Exception as e:

        messagebox.showerror(
            "Error",
            str(e)
        )

# ==========================================
# DETECT ATTACKS
# ==========================================

def detect_attacks():

    for ip, count in failed_ips.items():

        if count >= 3:

            msg = (
                f"[HIGH] Brute Force Attack Detected "
                f"from {ip} ({count} failed attempts)\n"
            )

            alerts.append(msg)

            alert_box.insert(END, msg)

# ==========================================
# UPDATE DASHBOARD
# ==========================================

def update_dashboard():

    total_alerts_var.set(len(alerts))

    suspicious_ips_var.set(len(failed_ips))

    risk_score_var.set(len(alerts) * 10)

# ==========================================
# EXPORT CSV
# ==========================================

def export_csv():

    if not alerts:

        messagebox.showwarning(
            "Warning",
            "No alerts available"
        )

        return

    with open(
        "reports/report.csv",
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow(["Alert"])

        for alert in alerts:

            writer.writerow([alert])

    messagebox.showinfo(
        "Saved",
        "CSV report exported successfully"
    )

# ==========================================
# EXPORT TXT
# ==========================================

def export_txt():

    if not alerts:

        messagebox.showwarning(
            "Warning",
            "No alerts available"
        )

        return

    with open(
        "reports/report.txt",
        "w",
        encoding="utf-8"
    ) as file:

        file.writelines(alerts)

    messagebox.showinfo(
        "Saved",
        "TXT report exported successfully"
    )

# ==========================================
# SHOW CHART
# ==========================================

def show_chart():

    if not failed_ips:

        messagebox.showwarning(
            "Warning",
            "No data available"
        )

        return

    ips = list(failed_ips.keys())

    counts = list(failed_ips.values())

    plt.figure(figsize=(8, 5))

    plt.bar(ips, counts)

    plt.xlabel("IP Address")

    plt.ylabel("Failed Attempts")

    plt.title("Suspicious IP Activity")

    plt.show()

# ==========================================
# GUI WINDOW
# ==========================================

root = Tk()

root.title("Advanced SIEM Log Analyzer Dashboard")

root.geometry("1250x750")

root.configure(bg="#f8f5f2")

# ==========================================
# TITLE
# ==========================================

title_label = Label(
    root,
    text="Advanced SIEM Log Analyzer Dashboard",
    font=("Segoe UI", 24, "bold"),
    bg="#f8f5f2",
    fg="#264653"
)

title_label.pack(pady=15)

# ==========================================
# TOP BUTTON FRAME
# ==========================================

top_frame = Frame(
    root,
    bg="#f8f5f2"
)

top_frame.pack(pady=10)

button_style = {
    "font": ("Segoe UI", 10, "bold"),
    "padx": 18,
    "pady": 8,
    "relief": FLAT,
    "cursor": "hand2"
}

Button(
    top_frame,
    text="Load Log File",
    command=load_log,
    bg="#a8dadc",
    fg="black",
    **button_style
).grid(row=0, column=0, padx=8)

Button(
    top_frame,
    text="Export CSV",
    command=export_csv,
    bg="#ffd6a5",
    fg="black",
    **button_style
).grid(row=0, column=1, padx=8)

Button(
    top_frame,
    text="Export TXT",
    command=export_txt,
    bg="#caffbf",
    fg="black",
    **button_style
).grid(row=0, column=2, padx=8)

Button(
    top_frame,
    text="Show Analytics",
    command=show_chart,
    bg="#f4a261",
    fg="black",
    **button_style
).grid(row=0, column=3, padx=8)

# ==========================================
# DASHBOARD CARDS
# ==========================================

dashboard_frame = Frame(
    root,
    bg="#f8f5f2"
)

dashboard_frame.pack(fill=X, padx=20, pady=10)

total_alerts_var = IntVar(value=0)

suspicious_ips_var = IntVar(value=0)

risk_score_var = IntVar(value=0)

def create_card(parent, title, variable, color):

    card = Frame(
        parent,
        bg="white",
        width=250,
        height=120,
        bd=1,
        relief=RIDGE
    )

    card.pack(
        side=LEFT,
        expand=True,
        fill=BOTH,
        padx=10
    )

    Label(
        card,
        text=title,
        font=("Segoe UI", 11, "bold"),
        bg="white",
        fg="#555555"
    ).pack(pady=(18, 5))

    Label(
        card,
        textvariable=variable,
        font=("Segoe UI", 28, "bold"),
        bg="white",
        fg=color
    ).pack()

create_card(
    dashboard_frame,
    "Total Alerts",
    total_alerts_var,
    "#e63946"
)

create_card(
    dashboard_frame,
    "Suspicious IPs",
    suspicious_ips_var,
    "#2a9d8f"
)

create_card(
    dashboard_frame,
    "Risk Score",
    risk_score_var,
    "#ff8800"
)

# ==========================================
# MAIN CONTENT AREA
# ==========================================

main_frame = Frame(
    root,
    bg="#f8f5f2"
)

main_frame.pack(fill=BOTH, expand=True, padx=20, pady=15)

# ==========================================
# LOG OUTPUT
# ==========================================

left_frame = Frame(
    main_frame,
    bg="white",
    bd=1,
    relief=RIDGE
)

left_frame.pack(
    side=LEFT,
    fill=BOTH,
    expand=True,
    padx=10
)

Label(
    left_frame,
    text="Log Output",
    font=("Segoe UI", 13, "bold"),
    bg="white",
    fg="#264653"
).pack(anchor=W, padx=10, pady=10)

output_box = ScrolledText(
    left_frame,
    font=("Consolas", 10),
    bg="#fffdf8",
    fg="#333333",
    relief=FLAT,
    padx=10,
    pady=10
)

output_box.pack(fill=BOTH, expand=True, padx=10, pady=10)

# ==========================================
# ALERT OUTPUT
# ==========================================

right_frame = Frame(
    main_frame,
    bg="white",
    bd=1,
    relief=RIDGE
)

right_frame.pack(
    side=RIGHT,
    fill=BOTH,
    expand=True,
    padx=10
)

Label(
    right_frame,
    text="Security Alerts",
    font=("Segoe UI", 13, "bold"),
    bg="white",
    fg="#e63946"
).pack(anchor=W, padx=10, pady=10)

alert_box = ScrolledText(
    right_frame,
    font=("Consolas", 10),
    bg="#fffdf8",
    fg="#d62828",
    relief=FLAT,
    padx=10,
    pady=10
)

alert_box.pack(fill=BOTH, expand=True, padx=10, pady=10)

# ==========================================
# STATUS BAR
# ==========================================

status_var = StringVar(value="Ready")

status_bar = Label(
    root,
    textvariable=status_var,
    bg="#264653",
    fg="white",
    anchor=W,
    padx=10,
    pady=5,
    font=("Segoe UI", 10)
)

status_bar.pack(fill=X, side=BOTTOM)

# ==========================================
# RUN APPLICATION
# ==========================================

root.mainloop()