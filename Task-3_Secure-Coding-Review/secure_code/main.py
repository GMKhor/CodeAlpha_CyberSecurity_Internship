
import logging
import csv
import queue
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP, ICMP, Raw


class SecurityDashboard:
    HISTORY_LIMIT = 5000
    TABLE_LIMIT = 250
    QUEUE_LIMIT = 10000
    MAX_TRACKED_SOURCES = 2000
    PPS_WINDOW_SECONDS = 5
    SOURCE_WINDOW_SECONDS = 10
    ALERT_COOLDOWN_SECONDS = 30

    def __init__(self, root):
        self.root = root
        self.root.title("Network Security Monitoring Dashboard v2.0")
        self.root.geometry("1280x850")
        self.root.minsize(980, 680)
        self.root.configure(bg="#101820")

        self.packet_queue = queue.Queue(maxsize=self.QUEUE_LIMIT)
        self.packets = deque(maxlen=self.HISTORY_LIMIT)
        self.pps_timestamps = deque()
        self.source_times = defaultdict(deque)
        self.alert_cooldowns = {}
        self.protocol_counts = Counter()
        self.source_counts = Counter()
        self.source_order = deque()

        self.total_packets = 0
        self.total_bytes = 0
        self.dropped_queue_records = 0
        self.sniffer = None
        self.running = False
        self.start_time = None
        self.threshold_var = tk.StringVar(value="50")

        self._build_interface()
        self.root.protocol("WM_DELETE_WINDOW", self.close_app)
        self.root.after(200, self.update_dashboard)

    def _build_interface(self):
        tk.Label(
            self.root, text="NETWORK SECURITY MONITORING",
            font=("Arial", 22, "bold"), fg="#00e69a", bg="#101820"
        ).pack(pady=(14, 4))

        tk.Label(
            self.root,
            text="Passive packet metadata • IPv4 / IPv6 • Rolling traffic rate",
            font=("Arial", 10), fg="#b9c7d2", bg="#101820"
        ).pack(pady=(0, 12))

        stats = tk.Frame(self.root, bg="#101820")
        stats.pack(fill="x", padx=14)
        self.total_label = self._stat_card(stats, "TOTAL PACKETS", 0)
        self.tcp_label = self._stat_card(stats, "TCP", 1)
        self.udp_label = self._stat_card(stats, "UDP", 2)
        self.icmp_label = self._stat_card(stats, "ICMP", 3)
        self.rate_label = self._stat_card(stats, "PACKETS / SEC", 4)
        self.bytes_label = self._stat_card(stats, "TOTAL BYTES", 5)

        controls = tk.Frame(self.root, bg="#101820")
        controls.pack(pady=12)
        self.start_button = tk.Button(
            controls, text="START MONITORING", command=self.start_capture,
            bg="#008f62", fg="white", activebackground="#00aa76",
            width=18, font=("Arial", 10, "bold")
        )
        self.start_button.pack(side="left", padx=5)
        self.stop_button = tk.Button(
            controls, text="STOP MONITORING", command=self.stop_capture,
            bg="#b83232", fg="white", width=18, font=("Arial", 10, "bold"),
            state="disabled"
        )
        self.stop_button.pack(side="left", padx=5)
        tk.Button(
            controls, text="EXPORT CSV", command=self.export_csv,
            bg="#245eb5", fg="white", width=16,
            font=("Arial", 10, "bold")
        ).pack(side="left", padx=5)

        self.status_label = tk.Label(
            self.root, text="STATUS: STOPPED", fg="#ffbf55",
            bg="#101820", font=("Arial", 11, "bold")
        )
        self.status_label.pack(pady=(0, 7))

        settings = tk.Frame(self.root, bg="#101820")
        settings.pack(pady=4)
        tk.Label(
            settings, text="Alert threshold (packets / 10 sec / source IP):",
            bg="#101820", fg="white"
        ).pack(side="left", padx=5)
        tk.Entry(settings, textvariable=self.threshold_var, width=8).pack(
            side="left", padx=5
        )
        tk.Label(
            settings, text="Alerts are heuristic indicators, not proof of an attack.",
            bg="#101820", fg="#b9c7d2"
        ).pack(side="left", padx=8)

        chart_frame = tk.Frame(self.root, bg="#101820")
        chart_frame.pack(fill="x", padx=14, pady=10)
        self.chart = tk.Canvas(
            chart_frame, height=170, bg="#263746", highlightthickness=0
        )
        self.chart.pack(fill="x")

        table_frame = tk.LabelFrame(
            self.root, text="RECENT PACKETS", bg="#101820",
            fg="white", labelanchor="nw"
        )
        table_frame.pack(fill="both", expand=True, padx=14, pady=5)

        columns = (
            "Time", "Source IP", "Destination IP", "Protocol",
            "Source Port", "Destination Port", "Size", "Payload Bytes"
        )
        self.table = ttk.Treeview(
            table_frame, columns=columns, show="headings", height=9
        )
        widths = (90, 150, 150, 90, 90, 110, 80, 110)
        for col, width in zip(columns, widths):
            self.table.heading(col, text=col)
            self.table.column(col, width=width, anchor="center")
        scrollbar = ttk.Scrollbar(
            table_frame, orient="vertical", command=self.table.yview
        )
        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        bottom = tk.Frame(self.root, bg="#101820")
        bottom.pack(fill="both", padx=14, pady=(5, 12))
        alert_frame = tk.LabelFrame(
            bottom, text="TRAFFIC ALERTS", bg="#101820",
            fg="#ff7777", labelanchor="nw"
        )
        alert_frame.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self.alert_box = tk.Listbox(
            alert_frame, height=5, bg="#263746", fg="#ff9999",
            font=("Consolas", 9)
        )
        self.alert_box.pack(fill="both", expand=True, padx=5, pady=5)

        info_frame = tk.LabelFrame(
            bottom, text="MONITOR INFO", bg="#101820",
            fg="white", labelanchor="nw"
        )
        info_frame.pack(side="left", fill="both", expand=True, padx=(6, 0))
        self.info_label = tk.Label(
            info_frame, text="Queue drops: 0\nStored history: 0 / 5000\nUnique source IPs: 0",
            justify="left", anchor="nw", bg="#101820", fg="#c8d5df",
            font=("Arial", 10)
        )
        self.info_label.pack(fill="both", expand=True, padx=8, pady=8)

    def _stat_card(self, parent, title, column):
        frame = tk.Frame(parent, bg="#263746", padx=8, pady=10)
        frame.grid(row=0, column=column, padx=4, sticky="ew")
        parent.grid_columnconfigure(column, weight=1)
        tk.Label(
            frame, text=title, fg="white", bg="#263746",
            font=("Arial", 8, "bold")
        ).pack()
        value = tk.Label(
            frame, text="0", fg="#00e69a", bg="#263746",
            font=("Arial", 17, "bold")
        )
        value.pack()
        return value

    def _packet_record(self, packet):
        if IP in packet:
            network = packet[IP]
            src, dst = network.src, network.dst
            protocol = "OTHER"
        elif IPv6 in packet:
            network = packet[IPv6]
            src, dst = network.src, network.dst
            protocol = "OTHER"
        else:
            return None

        sport = dport = "-"
        if TCP in packet:
            protocol = "TCP"
            sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
        elif UDP in packet:
            protocol = "UDP"
            sport, dport = int(packet[UDP].sport), int(packet[UDP].dport)
        elif ICMP in packet or any(layer.__name__.startswith("ICMPv6")
    for layer in packet.layers()):
            protocol = "ICMP"

        payload_bytes = len(bytes(packet[Raw].load)) if Raw in packet else 0
        return {
            "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Source IP": src,
            "Destination IP": dst,
            "Protocol": protocol,
            "Source Port": sport,
            "Destination Port": dport,
            "Size": len(packet),
            "Payload Bytes": payload_bytes,
        }

    def capture_packet(self, packet):
        # Scapy callback runs outside Tk's UI thread; only queue plain data.
        try:
            record = self._packet_record(packet)
            if record is not None:
                self.packet_queue.put_nowait(record)
        except queue.Full:
            self.dropped_queue_records += 1
        except Exception:
            logging.exception("Packet processing failed")
            # Ignore malformed/unexpected packets rather than stopping capture.
            

    def start_capture(self):
        if self.running:
            return
        try:
            threshold = int(self.threshold_var.get())
            if threshold < 1:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid threshold", "Enter a positive whole number.")
            return

        try:
            # Capture only packet headers/metadata for IPv4 and IPv6.
            self.sniffer = AsyncSniffer(
                filter="ip or ip6", prn=self.capture_packet, store=False
            )
            self.sniffer.start()
            self.running = True
            self.start_time = time.monotonic()
            self.status_label.config(text="STATUS: MONITORING", fg="#00e69a")
            self.start_button.config(state="disabled")
            self.stop_button.config(state="normal")
        except Exception as error:
            self.sniffer = None
            messagebox.showerror(
                "Capture error",
                f"{error}\n\nCheck Scapy/Npcap or libpcap installation and permissions."
            )

    def stop_capture(self):
        if not self.running:
            return
        try:
            if self.sniffer is not None:
                self.sniffer.stop()
        except Exception:
            logging.exception("Failed to stop packet capture")
        finally:
            self.running = False
            self.sniffer = None
            self.status_label.config(text="STATUS: STOPPED", fg="#ffbf55")
            self.start_button.config(state="normal")
            self.stop_button.config(state="disabled")

    def check_anomaly(self, record, now):
        source = record["Source IP"]
        timestamps = self.source_times[source]
        timestamps.append(now)
        while timestamps and now - timestamps[0] > self.SOURCE_WINDOW_SECONDS:
            timestamps.popleft()

        try:
            threshold = int(self.threshold_var.get())
        except ValueError:
            return

        count = len(timestamps)
        last_alert = self.alert_cooldowns.get(source, 0)
        if count > threshold and now - last_alert > self.ALERT_COOLDOWN_SECONDS:
            alert = (
                f"{datetime.now().strftime('%H:%M:%S')} | HIGH TRAFFIC | "
                f"{source} | {count} packets / 10 sec"
            )
            self.alert_box.insert("end", alert)
            if self.alert_box.size() > 100:
                self.alert_box.delete(0)
            self.alert_box.see("end")
            self.alert_cooldowns[source] = now

    def _draw_chart(self):
        self.chart.delete("all")
        width = max(self.chart.winfo_width(), 500)
        names = ("TCP", "UDP", "ICMP", "OTHER")
        colors = ("#00cc88", "#3388ff", "#bb77ff", "#ffaa33")
        values = [self.protocol_counts[name] for name in names]
        maximum = max(max(values), 1)
        bar_width = min(85, (width - 100) / 5)
        gap = (width - len(names) * bar_width) / (len(names) + 1)

        self.chart.create_text(
            12, 14, text="PROTOCOL DISTRIBUTION (CAPTURE SESSION)",
            fill="#00e69a", anchor="w", font=("Arial", 10, "bold")
        )
        for index, (name, color) in enumerate(zip(names, colors)):
            value = self.protocol_counts[name]
            x = gap + index * (bar_width + gap)
            bar_height = value / maximum * 95
            y = 132 - bar_height
            self.chart.create_rectangle(
                x, y, x + bar_width, 132, fill=color, outline=""
            )
            self.chart.create_text(
                x + bar_width / 2, y - 10, text=str(value),
                fill="white", font=("Arial", 9, "bold")
            )
            self.chart.create_text(
                x + bar_width / 2, 150, text=name,
                fill="white", font=("Arial", 9)
            )

    def update_dashboard(self):
        processed = 0
        while processed < 1500:
            try:
                record = self.packet_queue.get_nowait()
            except queue.Empty:
                break

            now = time.monotonic()
            self.packets.append(record)
            self.pps_timestamps.append(now)
            self.total_packets += 1
            self.total_bytes += record["Size"]
            self.protocol_counts[record["Protocol"]] += 1
            source = record["Source IP"]
            if source not in self.source_counts:
                if len(self.source_counts) >= self.MAX_TRACKED_SOURCES:
                    oldest_source = self.source_order.popleft()
                    self.source_counts.pop(oldest_source, None)
                    self.alert_cooldowns.pop(oldest_source, None)
                    self.source_times.pop(oldest_source, None)
                    self.source_order.append(source)
                    self.source_counts[record["Source IP"]] += 1
                    if source not in self.source_counts:
                        if len(self.source_counts) >= self.MAX_TRACKED_SOURCES:
                            oldest_source = self.source_order.popleft()

                            self.source_counts.pop(oldest_source, None)
                            self.alert_cooldowns.pop(oldest_source, None)
                            self.source_times.pop(oldest_source, None)

                        self.source_order.append(source)
                    self.source_counts[source] += 1
                    
                    self.check_anomaly(record, now)

            self.table.insert(
                "", "end",
                values=tuple(record[key] for key in (
                    "Time", "Source IP", "Destination IP", "Protocol",
                    "Source Port", "Destination Port", "Size", "Payload Bytes"
                ))
            )
            children = self.table.get_children()
            if len(children) > self.TABLE_LIMIT:
                self.table.delete(children[0])
            processed += 1

        now = time.monotonic()
        while self.pps_timestamps and now - self.pps_timestamps[0] > self.PPS_WINDOW_SECONDS:
            self.pps_timestamps.popleft()

        # Expire old per-source timestamps to bound memory usage.
        for source in list(self.source_times):
            times = self.source_times[source]
            while times and now - times[0] > self.SOURCE_WINDOW_SECONDS:
                times.popleft()
            if not times:
                del self.source_times[source]

        rate = len(self.pps_timestamps) / self.PPS_WINDOW_SECONDS
        self.total_label.config(text=str(self.total_packets))
        self.tcp_label.config(text=str(self.protocol_counts["TCP"]))
        self.udp_label.config(text=str(self.protocol_counts["UDP"]))
        self.icmp_label.config(text=str(self.protocol_counts["ICMP"]))
        self.rate_label.config(text=f"{rate:.1f}")
        self.bytes_label.config(text=f"{self.total_bytes:,}")
        self.info_label.config(
            text=(
                f"Queue drops: {self.dropped_queue_records}\n"
                f"Stored history: {len(self.packets)} / {self.HISTORY_LIMIT}\n"
                f"Unique source IPs: {len(self.source_counts)}"
            )
        )
        self._draw_chart()
        self.root.after(200, self.update_dashboard)

    def export_csv(self):
        if not self.packets:
            messagebox.showwarning("No data", "No captured packet records to export.")
            return
        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile="network_security_report.csv"
        )
        if not filename:
            return
        fields = [
            "Time", "Source IP", "Destination IP", "Protocol",
            "Source Port", "Destination Port", "Size", "Payload Bytes"
        ]
        try:
            with open(filename, "w", newline="", encoding="utf-8") as output:
                writer = csv.DictWriter(output, fieldnames=fields)
                writer.writeheader()
                writer.writerows(self.packets)
            messagebox.showinfo(
                "Export complete",
                f"CSV report saved.\nRecords exported: {len(self.packets)}"
            )
        except OSError as error:
            messagebox.showerror("Export error", str(error))

    def close_app(self):
        self.stop_capture()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = SecurityDashboard(root)
    root.mainloop()
