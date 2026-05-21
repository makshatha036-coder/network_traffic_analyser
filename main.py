from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
import tkinter as tk
from tkinter import ttk
from threading import Thread
import psutil
import time
import csv
import datetime

# -----------------------------
# VARIABLES
# -----------------------------

packet_count = 0
stop_sniffing = False

protocol_count = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "OTHER": 0
}

devices = set()

# -----------------------------
# CSV FILE
# -----------------------------

csv_file = open("traffic_logs.csv", "a", newline="")

csv_writer = csv.writer(csv_file)

csv_writer.writerow([
    "Time",
    "Packet No",
    "Source IP",
    "Destination IP",
    "Protocol"
])

# -----------------------------
# PROCESS PACKETS
# -----------------------------

def process_packet(packet):

    global packet_count

    if packet.haslayer(IP):

        packet_count += 1

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        devices.add(src_ip)

        protocol = "OTHER"

        if packet.haslayer(TCP):
            protocol = "TCP"
            protocol_count["TCP"] += 1

        elif packet.haslayer(UDP):
            protocol = "UDP"
            protocol_count["UDP"] += 1

        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            protocol_count["ICMP"] += 1

            print("Warning: ICMP Traffic Detected")

        else:
            protocol_count["OTHER"] += 1

        timestamp = datetime.datetime.now().strftime("%H:%M:%S")

        tree.insert(
            "",
            tk.END,
            values=(
                timestamp,
                packet_count,
                src_ip,
                dst_ip,
                protocol
            )
        )

        tree.yview_moveto(1)

        csv_writer.writerow([
            timestamp,
            packet_count,
            src_ip,
            dst_ip,
            protocol
        ])

# -----------------------------
# START SNIFFING
# -----------------------------

def start_sniffing():

    global stop_sniffing

    stop_sniffing = False

    sniff(
        prn=process_packet,
        store=False,
        stop_filter=lambda x: stop_sniffing
    )

# -----------------------------
# STOP SNIFFING
# -----------------------------

def stop_capture():

    global stop_sniffing

    stop_sniffing = True

# -----------------------------
# BANDWIDTH UPDATE
# -----------------------------

def update_bandwidth():

    old_value = (
        psutil.net_io_counters().bytes_recv +
        psutil.net_io_counters().bytes_sent
    )

    while True:

        time.sleep(1)

        new_value = (
            psutil.net_io_counters().bytes_recv +
            psutil.net_io_counters().bytes_sent
        )

        bandwidth = (new_value - old_value) / 1024

        bandwidth_label.config(
            text=f"Bandwidth Usage: {bandwidth:.2f} KB/s"
        )

        packet_label.config(
            text=f"Total Packets: {packet_count}"
        )

        protocol_label.config(
            text=(
                f"TCP: {protocol_count['TCP']}   "
                f"UDP: {protocol_count['UDP']}   "
                f"ICMP: {protocol_count['ICMP']}"
            )
        )

        device_label.config(
            text=f"Connected Devices: {len(devices)}"
        )

        old_value = new_value

# -----------------------------
# GUI
# -----------------------------

root = tk.Tk()

root.title("Real-Time Network Traffic Analyzer")

root.geometry("1100x600")

root.configure(bg="#1e1e1e")

# -----------------------------
# HEADING
# -----------------------------

heading = tk.Label(
    root,
    text="Real-Time Network Traffic Analyzer",
    font=("Arial", 20, "bold"),
    fg="cyan",
    bg="#1e1e1e"
)

heading.pack(pady=10)

# -----------------------------
# TABLE
# -----------------------------

columns = (
    "Time",
    "Packet No",
    "Source IP",
    "Destination IP",
    "Protocol"
)

tree = ttk.Treeview(
    root,
    columns=columns,
    show="headings"
)

for col in columns:

    tree.heading(col, text=col)

    tree.column(col, width=200)

tree.pack(
    fill=tk.BOTH,
    expand=True,
    padx=10,
    pady=10
)

# -----------------------------
# LABELS
# -----------------------------

packet_label = tk.Label(
    root,
    text="Total Packets: 0",
    font=("Arial", 12),
    fg="white",
    bg="#1e1e1e"
)

packet_label.pack()

protocol_label = tk.Label(
    root,
    text="TCP: 0 UDP: 0 ICMP: 0",
    font=("Arial", 12),
    fg="white",
    bg="#1e1e1e"
)

protocol_label.pack()

device_label = tk.Label(
    root,
    text="Connected Devices: 0",
    font=("Arial", 12),
    fg="white",
    bg="#1e1e1e"
)

device_label.pack()

bandwidth_label = tk.Label(
    root,
    text="Bandwidth Usage: 0 KB/s",
    font=("Arial", 12),
    fg="white",
    bg="#1e1e1e"
)

bandwidth_label.pack(pady=10)

# -----------------------------
# BUTTONS
# -----------------------------

start_button = tk.Button(
    root,
    text="Start Capture",
    font=("Arial", 12, "bold"),
    bg="green",
    fg="white",
    command=lambda: Thread(
        target=start_sniffing,
        daemon=True
    ).start()
)

start_button.pack(pady=5)

stop_button = tk.Button(
    root,
    text="Stop Capture",
    font=("Arial", 12, "bold"),
    bg="red",
    fg="white",
    command=stop_capture
)

stop_button.pack(pady=5)

# -----------------------------
# BANDWIDTH THREAD
# -----------------------------

bandwidth_thread = Thread(
    target=update_bandwidth
)

bandwidth_thread.daemon = True

bandwidth_thread.start()

# -----------------------------
# RUN GUI
# -----------------------------

root.mainloop()