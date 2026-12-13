
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP
from collections import Counter, defaultdict, deque
from datetime import datetime
import threading
import queue
import time
import csv


class SecurityDashboard:

    def __init__(self, root):

        self.root = root
        self.root.title("Network Security Monitoring Dashboard")
        self.root.geometry("1200x780")
        self.root.configure(bg="#101820")

        # Data storage
        self.packet_queue = queue.Queue()
        self.packets = []

        self.protocol_counts = Counter()
        self.source_counts = Counter()

        self.source_times = defaultdict(deque)
        self.alert_cooldowns = {}

        self.total_packets = 0
        self.total_bytes = 0

        self.sniffer = None
        self.running = False

        self.start_time = None

        # Configuration
        self.threshold_var = tk.StringVar(value="50")

        self.create_interface()

        self.root.after(200, self.update_dashboard)
        self.root.protocol("WM_DELETE_WINDOW", self.close_app)

    # ---------------------------------
    # CREATE DASHBOARD
    # ---------------------------------

    def create_interface(self):

        title = tk.Label(
            self.root,
            text="NETWORK SECURITY MONITORING",
            font=("Arial", 23, "bold"),
            fg="#00ff99",
            bg="#101820"
        )

        title.pack(pady=15)

        # Statistics section

        stats = tk.Frame(
            self.root,
            bg="#101820"
        )

        stats.pack(fill="x", padx=15)

        self.total_label = self.create_card(
            stats, "TOTAL PACKETS", "0", 0
        )

        self.tcp_label = self.create_card(
            stats, "TCP", "0", 1
        )

        self.udp_label = self.create_card(
            stats, "UDP", "0", 2
        )

        self.icmp_label = self.create_card(
            stats, "ICMP", "0", 3
        )

        self.rate_label = self.create_card(
            stats, "PACKETS / SEC", "0", 4
        )

        # Control buttons

        controls = tk.Frame(
            self.root,
            bg="#101820"
        )

        controls.pack(pady=15)

        tk.Button(
            controls,
            text="START MONITORING",
            bg="#00aa66",
            fg="white",
            command=self.start_capture,
            width=18,
            font=("Arial", 10, "bold")
        ).pack(side="left", padx=5)

        tk.Button(
            controls,
            text="STOP MONITORING",
            bg="#cc3333",
            fg="white",
            command=self.stop_capture,
            width=18,
            font=("Arial", 10, "bold")
        ).pack(side="left", padx=5)

        tk.Button(
            controls,
            text="EXPORT REPORT",
            bg="#2266cc",
            fg="white",
            command=self.export_csv,
            width=18,
            font=("Arial", 10, "bold")
        ).pack(side="left", padx=5)

        self.status_label = tk.Label(
            self.root,
            text="STATUS: STOPPED",
            fg="orange",
            bg="#101820",
            font=("Arial", 11, "bold")
        )

        self.status_label.pack(pady=5)

        # Configurable threshold

        settings = tk.Frame(
            self.root,
            bg="#101820"
        )

        settings.pack(pady=8)

        tk.Label(
            settings,
            text="Alert threshold (packets / 10 sec / source IP):",
            bg="#101820",
            fg="white"
        ).pack(side="left", padx=5)

        tk.Entry(
            settings,
            textvariable=self.threshold_var,
            width=8
        ).pack(side="left", padx=5)

        # Charts

        chart_frame = tk.Frame(
            self.root,
            bg="#101820"
        )

        chart_frame.pack(fill="x", padx=15, pady=10)

        self.chart = tk.Canvas(
            chart_frame,
            height=190,
            bg="#263746",
            highlightthickness=0
        )

        self.chart.pack(fill="x")

        # Packet table

        table_frame = tk.Frame(self.root)

        table_frame.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=5
        )

        columns = (
            "Time",
            "Source IP",
            "Destination IP",
            "Protocol",
            "Source Port",
            "Destination Port",
            "Size"
        )

        self.table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            height=8
        )

        for col in columns:

            self.table.heading(
                col,
                text=col
            )

            self.table.column(
                col,
                width=140,
                anchor="center"
            )

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.table.yview
        )

        self.table.configure(
            yscrollcommand=scrollbar.set
        )

        self.table.pack(
            side="left",
            fill="both",
            expand=True
        )

        scrollbar.pack(
            side="right",
            fill="y"
        )

        # Alert section

        tk.Label(
            self.root,
            text="SECURITY ALERTS",
            font=("Arial", 14, "bold"),
            fg="#ff5555",
            bg="#101820"
        ).pack(pady=5)

        self.alert_box = tk.Listbox(
            self.root,
            height=4,
            bg="#263746",
            fg="#ff7777",
            font=("Consolas", 10)
        )

        self.alert_box.pack(
            fill="x",
            padx=15,
            pady=5
        )

    # ---------------------------------
    # STATISTIC CARDS
    # ---------------------------------

    def create_card(self, parent, title, value, column):

        frame = tk.Frame(
            parent,
            bg="#263746",
            padx=10,
            pady=12
        )

        frame.grid(
            row=0,
            column=column,
            padx=5,
            sticky="ew"
        )

        parent.grid_columnconfigure(
            column,
            weight=1
        )

        tk.Label(
            frame,
            text=title,
            fg="white",
            bg="#263746",
            font=("Arial", 9, "bold")
        ).pack()

        label = tk.Label(
            frame,
            text=value,
            fg="#00ff99",
            bg="#263746",
            font=("Arial", 18, "bold")
        )

        label.pack()

        return label

    # ---------------------------------
    # PACKET CAPTURE
    # ---------------------------------

    def capture_packet(self, packet):

        if IP not in packet:
            return

        ip = packet[IP]

        protocol = "OTHER"
        source_port = "-"
        destination_port = "-"

        if TCP in packet:

            protocol = "TCP"

            source_port = packet[TCP].sport
            destination_port = packet[TCP].dport

        elif UDP in packet:

            protocol = "UDP"

            source_port = packet[UDP].sport
            destination_port = packet[UDP].dport

        elif ICMP in packet:

            protocol = "ICMP"

        record = {

            "Time": datetime.now().strftime("%H:%M:%S"),

            "Source IP": ip.src,

            "Destination IP": ip.dst,

            "Protocol": protocol,

            "Source Port": source_port,

            "Destination Port": destination_port,

            "Size": len(packet)
        }

        # Pass data to GUI thread

        self.packet_queue.put(record)

    # ---------------------------------
    # START MONITORING
    # ---------------------------------

    def start_capture(self):

        if self.running:
            return

        try:

            threshold = int(self.threshold_var.get())

            if threshold < 1:
                raise ValueError

        except ValueError:

            messagebox.showerror(
                "Invalid Threshold",
                "Enter a positive whole number."
            )

            return

        try:

            self.sniffer = AsyncSniffer(
                filter="ip",
                prn=self.capture_packet,
                store=False
            )

            self.sniffer.start()

            self.running = True
            self.start_time = time.monotonic()

            self.status_label.config(
                text="STATUS: MONITORING",
                fg="#00ff99"
            )

        except Exception as error:

            messagebox.showerror(
                "Capture Error",
                str(error)
            )

    # ---------------------------------
    # STOP MONITORING
    # ---------------------------------

    def stop_capture(self):

        if not self.running:
            return

        try:

            self.sniffer.stop()

            self.running = False

            self.status_label.config(
                text="STATUS: STOPPED",
                fg="orange"
            )

        except Exception as error:

            messagebox.showerror(
                "Stop Error",
                str(error)
            )

    # ---------------------------------
    # ANOMALY DETECTION
    # ---------------------------------

    def check_anomaly(self, record):

        source = record["Source IP"]

        now = time.monotonic()

        try:
            threshold = int(self.threshold_var.get())
        except ValueError:
            return

        timestamps = self.source_times[source]

        timestamps.append(now)

        # Keep only last 10 seconds

        while timestamps and now - timestamps[0] > 10:

            timestamps.popleft()

        packet_rate = len(timestamps)

        # Alert cooldown prevents repeated messages

        last_alert = self.alert_cooldowns.get(
            source, 0
        )

        if packet_rate > threshold and now - last_alert > 30:

            alert = (
                f"{datetime.now().strftime('%H:%M:%S')} "
                f"| HIGH TRAFFIC | {source} "
                f"| {packet_rate} packets / 10 sec"
            )

            self.alert_box.insert(
                "end",
                alert
            )

            self.alert_box.see("end")

            self.alert_cooldowns[source] = now

    # ---------------------------------
    # LIVE CHART
    # ---------------------------------

    def draw_chart(self):

        self.chart.delete("all")

        width = max(self.chart.winfo_width(), 400)

        height = 190

        protocols = [
            ("TCP", "#00cc88"),
            ("UDP", "#3388ff"),
            ("ICMP", "#bb77ff"),
            ("OTHER", "#ffaa33")
        ]

        values = [
            self.protocol_counts[p]
            for p, color in protocols
        ]

        maximum = max(max(values), 1)

        bar_width = min(
            75,
            (width - 80) / 4
        )

        gap = (width - 4 * bar_width) / 5

        for i, (name, color) in enumerate(protocols):

            value = self.protocol_counts[name]

            x = gap + i * (bar_width + gap)

            bar_height = (
                value / maximum * 105
            )

            y = 140 - bar_height

            self.chart.create_rectangle(
                x,
                y,
                x + bar_width,
                140,
                fill=color,
                outline=""
            )

            self.chart.create_text(
                x + bar_width / 2,
                y - 12,
                text=str(value),
                fill="white",
                font=("Arial", 10, "bold")
            )

            self.chart.create_text(
                x + bar_width / 2,
                160,
                text=name,
                fill="white",
                font=("Arial", 10)
            )

        self.chart.create_text(
            12,
            15,
            text="LIVE PROTOCOL DISTRIBUTION",
            fill="#00ff99",
            anchor="w",
            font=("Arial", 10, "bold")
        )

    # ---------------------------------
    # UPDATE DASHBOARD
    # ---------------------------------

    def update_dashboard(self):

        while True:

            try:

                record = self.packet_queue.get_nowait()

            except queue.Empty:

                break

            self.packets.append(record)

            self.total_packets += 1

            self.total_bytes += record["Size"]

            protocol = record["Protocol"]

            self.protocol_counts[protocol] += 1

            self.source_counts[
                record["Source IP"]
            ] += 1

            self.table.insert(
                "",
                "end",
                values=(
                    record["Time"],
                    record["Source IP"],
                    record["Destination IP"],
                    protocol,
                    record["Source Port"],
                    record["Destination Port"],
                    record["Size"]
                )
            )

            # Keep table manageable

            children = self.table.get_children()

            if len(children) > 250:

                self.table.delete(children[0])

            self.check_anomaly(record)

        self.total_label.config(
            text=str(self.total_packets)
        )

        self.tcp_label.config(
            text=str(self.protocol_counts["TCP"])
        )

        self.udp_label.config(
            text=str(self.protocol_counts["UDP"])
        )

        self.icmp_label.config(
            text=str(self.protocol_counts["ICMP"])
        )

        if self.running:

            elapsed = max(
                time.monotonic() - self.start_time,
                1
            )

            rate = self.total_packets / elapsed

            self.rate_label.config(
                text=f"{rate:.1f}"
            )

        self.draw_chart()

        self.root.after(
            500,
            self.update_dashboard
        )

    # ---------------------------------
    # CSV EXPORT
    # ---------------------------------

    def export_csv(self):

        if not self.packets:

            messagebox.showwarning(
                "No Data",
                "No captured packets available."
            )

            return

        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")],
            initialfile="security_monitoring_report.csv"
        )

        if not filename:
            return

        try:

            fields = [
                "Time",
                "Source IP",
                "Destination IP",
                "Protocol",
                "Source Port",
                "Destination Port",
                "Size"
            ]

            with open(
                filename,
                "w",
                newline=""
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=fields
                )

                writer.writeheader()

                writer.writerows(self.packets)

            messagebox.showinfo(
                "Export Successful",
                "Security report saved successfully!"
            )

        except Exception as error:

            messagebox.showerror(
                "Export Error",
                str(error)
            )

    # ---------------------------------
    # CLOSE APPLICATION
    # ---------------------------------

    def close_app(self):

        if self.running:

            try:
                self.sniffer.stop()
            except Exception:
                pass

            self.running = False

        self.root.destroy()


# ---------------------------------
# MAIN
# ---------------------------------

if __name__ == "__main__":

    root = tk.Tk()

    app = SecurityDashboard(root)

    root.mainloop()
