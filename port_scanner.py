
import socket
import argparse
import threading
import ipaddress
import os
import time

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import Fore, Style, init

# Initialize colors
init(autoreset=True)

# Terminal banner
def show_banner():
    print(Fore.CYAN + """
========================================================
          ADVANCED NETWORK PORT SCANNER
========================================================
          Python | Kali Linux | Cybersecurity
========================================================
""")

# Command-line arguments
parser = argparse.ArgumentParser(
    description="Advanced TCP Network Port Scanner"
)

parser.add_argument("target", help="Target IPv4 address")

parser.add_argument(
    "-p", "--ports",
    default="1-1000",
    help="Port range (example: 1-1000)"
)

parser.add_argument(
    "-t", "--threads",
    type=int,
    default=50,
    help="Number of scanning threads (default: 50)"
)

args = parser.parse_args()

# Validate target
try:
    ipaddress.IPv4Address(args.target)
except ipaddress.AddressValueError:
    parser.error("Invalid IPv4 address")

# Validate ports
try:
    start_port, end_port = map(int, args.ports.split("-"))

    if not (1 <= start_port <= end_port <= 65535):
        raise ValueError

except ValueError:
    parser.error("Invalid port range. Use format 1-1000")

# Validate thread count
if not 1 <= args.threads <= 200:
    parser.error("Threads must be between 1 and 200")

target = args.target
total_ports = end_port - start_port + 1

# Shared data
open_ports = []
lock = threading.Lock()
completed = 0

# Service banner detection
def grab_banner(sock, port):

    try:
        sock.settimeout(1)

        if port in (80, 8000, 8080):
            request = (
                f"HEAD / HTTP/1.0\r\n"
                f"Host: {target}\r\n\r\n"
            )
            sock.sendall(request.encode())

        data = sock.recv(1024)

        if data:
            return data.decode(
                "utf-8", errors="replace"
            ).strip().replace("\r", " ").replace("\n", " ")[:150]

    except (socket.timeout, OSError):
        pass

    return "Banner not available"

# Scan one port
def scan_port(port):

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(0.5)

            result = sock.connect_ex((target, port))

            if result == 0:

                try:
                    service = socket.getservbyport(port, "tcp")
                except OSError:
                    service = "Unknown"

                banner = grab_banner(sock, port)

                return {
                    "port": port,
                    "service": service,
                    "banner": banner
                }

    except OSError:
        pass

    return None

# Display banner
show_banner()

print(Fore.YELLOW + f"Target IP       : {target}")
print(Fore.YELLOW + f"Port Range      : {start_port}-{end_port}")
print(Fore.YELLOW + f"Threads         : {args.threads}")
print(Fore.YELLOW + f"Total Ports     : {total_ports}")

print("\n" + Fore.CYAN + "Starting scan...")
print("-" * 60)

scan_start = datetime.now()
start_time = time.time()

# Multithreaded scanning with progress
with ThreadPoolExecutor(max_workers=args.threads) as executor:

    futures = [
        executor.submit(scan_port, port)
        for port in range(start_port, end_port + 1)
    ]

    for future in as_completed(futures):

        result = future.result()
        completed += 1

        if result:
            open_ports.append(result)

            print(
                Fore.GREEN +
                f"\n[OPEN] {result['port']} | "
                f"{result['service']}"
            )

            print(
                Fore.WHITE +
                f"Banner: {result['banner']}"
            )

        progress = (completed / total_ports) * 100

        print(
            Fore.CYAN +
            f"\rProgress: {completed}/{total_ports} "
            f"({progress:.1f}%)",
            end="",
            flush=True
        )

# Finish scan
scan_end = datetime.now()
duration = time.time() - start_time

open_ports.sort(key=lambda item: item["port"])

# Save report
os.makedirs("reports", exist_ok=True)

filename = (
    "reports/scan_report_" +
    scan_start.strftime("%Y%m%d_%H%M%S") +
    ".txt"
)

with open(filename, "w", encoding="utf-8") as file:

    file.write("ADVANCED NETWORK PORT SCAN REPORT\n")
    file.write("=" * 50 + "\n")
    file.write(f"Target IP: {target}\n")
    file.write(f"Port Range: {start_port}-{end_port}\n")
    file.write(f"Scan Started: {scan_start}\n")
    file.write(f"Scan Completed: {scan_end}\n")
    file.write(f"Scan Duration: {duration:.2f} seconds\n")

    file.write("\nOPEN PORT DETAILS\n")
    file.write("-" * 50 + "\n")

    if open_ports:
        for item in open_ports:
            file.write(f"Port: {item['port']}\n")
            file.write(f"Service: {item['service']}\n")
            file.write(f"Banner: {item['banner']}\n")
            file.write("-" * 50 + "\n")
    else:
        file.write("No open ports found.\n")

    file.write(f"\nTotal Ports Scanned: {total_ports}\n")
    file.write(f"Open Ports Found: {len(open_ports)}\n")

# Final summary
print("\n\n" + Fore.CYAN + "=" * 60)
print(Fore.GREEN + "                SCAN COMPLETED")
print(Fore.CYAN + "=" * 60)

print(Fore.WHITE + f"Total Ports Scanned : {total_ports}")
print(Fore.GREEN + f"Open Ports Found    : {len(open_ports)}")
print(Fore.YELLOW + f"Scan Duration      : {duration:.2f} seconds")
print(Fore.GREEN + f"Report Saved       : {filename}")

print(Fore.CYAN + "=" * 60)
