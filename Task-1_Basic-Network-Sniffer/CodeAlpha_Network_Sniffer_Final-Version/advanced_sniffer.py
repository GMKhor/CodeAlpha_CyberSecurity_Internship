
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, Raw
from datetime import datetime
import threading
import queue
import csv


class NetworkSniffer:

    def __init__(self, root):

        self.root = root
        self.root.title("Advanced Network Sniffer")
        self.root.geometry("1100x700")
        self.root.configure(bg="#101820")

        self.packet_queue = queue.Queue()
        self.packets = []
        self.sniffer = None
        self.running = False

        self.total = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.other_count = 0

        self.create_dashboard()

        self.root.after(200, self.process_packets)
        self.root.protocol("WM_DELETE_WINDOW", self.close_app)

    # ---------------- DASHBOARD ----------------

    def create_dashboard(self):

        title = tk.Label(
            self.root,
            text="ADVANCED NETWORK SNIFFER",
            font=("Arial", 22, "bold"),
            bg="#101820",
            fg="#00ff99"
        )
        title.pack(pady=15)

        stats_frame = tk.Frame(
            self.root,
            bg="#101820"
        )
        stats_frame.pack(fill="x", padx=15)

        self.total_label = self.make_stat(
            stats_frame, "TOTAL PACKETS", "0", 0
        )

        self.tcp_label = self.make_stat(
            stats_frame, "TCP", "0", 1
        )

        self.udp_label = self.make_stat(
            stats_frame, "UDP", "0", 2
        )

        self.icmp_label = self.make_stat(
            stats_frame, "ICMP", "0", 3
        )

        # Buttons

        button_frame = tk.Frame(
            self.root,
            bg="#101820"
        )
        button_frame.pack(pady=15)

        tk.Button(
            button_frame,
            text="START CAPTURE",
            command=self.start_capture,
            bg="#00aa66",
            fg="white",
            font=("Arial", 11, "bold"),
            width=16
        ).pack(side="left", padx=8)

        tk.Button(
            button_frame,
            text="STOP CAPTURE",
            command=self.stop_capture,
            bg="#cc3333",
            fg="white",
            font=("Arial", 11, "bold"),
            width=16
        ).pack(side="left", padx=8)

        tk.Button(
            button_frame,
            text="EXPORT CSV",
            command=self.export_csv,
            bg="#2266cc",
            fg="white",
            font=("Arial", 11, "bold"),
            width=16
        ).pack(side="left", padx=8)

        # Status

        self.status = tk.Label(
            self.root,
            text="Status: STOPPED",
            bg="#101820",
            fg="orange",
            font=("Arial", 11, "bold")
        )
        self.status.pack(pady=5)

        # Packet Table

        table_frame = tk.Frame(self.root)
        table_frame.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=10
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
            show="headings"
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

        self.table.tag_configure(
            "TCP", foreground="blue"
        )

        self.table.tag_configure(
            "UDP", foreground="green"
        )

        self.table.tag_configure(
            "ICMP", foreground="purple"
        )

    # ---------------- STATISTICS ----------------

    def make_stat(self, parent, title, value, column):

        frame = tk.Frame(
            parent,
            bg="#263746",
            padx=20,
            pady=15
        )

        frame.grid(
            row=0,
            column=column,
            padx=8,
            sticky="ew"
        )

        parent.grid_columnconfigure(
            column,
            weight=1
        )

        tk.Label(
            frame,
            text=title,
            bg="#263746",
            fg="white",
            font=("Arial", 10, "bold")
        ).pack()

        label = tk.Label(
            frame,
            text=value,
            bg="#263746",
            fg="#00ff99",
            font=("Arial", 20, "bold")
        )

        label.pack()

        return label

    # ---------------- PACKET ANALYSIS ----------------

    def analyze_packet(self, packet):

        if IP not in packet:
            return

        ip = packet[IP]

        source = ip.src
        destination = ip.dst

        source_port = "-"
        destination_port = "-"
        protocol = "OTHER"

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

        payload_size = (
            len(packet[Raw].load)
            if Raw in packet else 0
        )

        record = {
            "Time": datetime.now().strftime("%H:%M:%S"),
            "Source IP": source,
            "Destination IP": destination,
            "Protocol": protocol,
            "Source Port": source_port,
            "Destination Port": destination_port,
            "Size": len(packet),
            "Payload Size": payload_size
        }

        self.packet_queue.put(record)

    # ---------------- START CAPTURE ----------------

    def start_capture(self):

        if self.running:
            return

        try:

            self.sniffer = AsyncSniffer(
                filter="ip",
                prn=self.analyze_packet,
                store=False
            )

            self.sniffer.start()

            self.running = True

            self.status.config(
                text="Status: RUNNING",
                fg="#00ff99"
            )

        except Exception as error:

            self.running = False

            messagebox.showerror(
                "Capture Error",
                str(error)
            )

    # ---------------- STOP CAPTURE ----------------

    def stop_capture(self):

        if not self.running:
            return

        try:

            self.sniffer.stop()

        except Exception as error:

            messagebox.showerror(
                "Stop Error",
                str(error)
            )

        self.running = False

        self.status.config(
            text="Status: STOPPED",
            fg="orange"
        )

    # ---------------- UPDATE DASHBOARD ----------------

    def process_packets(self):

        try:

            while True:

                record = self.packet_queue.get_nowait()

                self.packets.append(record)

                self.total += 1

                protocol = record["Protocol"]

                if protocol == "TCP":
                    self.tcp_count += 1

                elif protocol == "UDP":
                    self.udp_count += 1

                elif protocol == "ICMP":
                    self.icmp_count += 1

                else:
                    self.other_count += 1

                self.table.insert(
                    "",
                    "end",
                    values=(
                        record["Time"],
                        record["Source IP"],
                        record["Destination IP"],
                        record["Protocol"],
                        record["Source Port"],
                        record["Destination Port"],
                        record["Size"]
                    ),
                    tags=(protocol,)
                )

                # Keep the GUI responsive
                children = self.table.get_children()

                if len(children) > 300:
                    self.table.delete(children[0])

                self.update_statistics()

        except queue.Empty:
            pass

        self.root.after(
            200,
            self.process_packets
        )

    def update_statistics(self):

        self.total_label.config(
            text=str(self.total)
        )

        self.tcp_label.config(
            text=str(self.tcp_count)
        )

        self.udp_label.config(
            text=str(self.udp_count)
        )

        self.icmp_label.config(
            text=str(self.icmp_count)
        )

    # ---------------- EXPORT CSV ----------------

    def export_csv(self):

        if not self.packets:

            messagebox.showwarning(
                "No Data",
                "No packets available to export."
            )

            return

        filename = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")]
        )

        if not filename:
            return

        try:

            with open(
                filename,
                "w",
                newline=""
            ) as file:

                fields = [
                    "Time",
                    "Source IP",
                    "Destination IP",
                    "Protocol",
                    "Source Port",
                    "Destination Port",
                    "Size",
                    "Payload Size"
                ]

                writer = csv.DictWriter(
                    file,
                    fieldnames=fields
                )

                writer.writeheader()
                writer.writerows(self.packets)

            messagebox.showinfo(
                "Success",
                "CSV report exported successfully!"
            )

        except Exception as error:

            messagebox.showerror(
                "Export Error",
                str(error)
            )

    # ---------------- CLOSE APPLICATION ----------------

    def close_app(self):

        if self.running:

            try:
                self.sniffer.stop()
            except Exception:
                pass

        self.root.destroy()


# ---------------- MAIN PROGRAM ----------------

if __name__ == "__main__":

    root = tk.Tk()

    app = NetworkSniffer(root)

    root.mainloop()
