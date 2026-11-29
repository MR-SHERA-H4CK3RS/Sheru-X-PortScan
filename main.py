
import ipaddress
import socket

from network_info import get_network_info
from host_discovery import discover_hosts
from port_scanner import scan_ports
from nmap_engine import (
    is_nmap_installed,
    get_nmap_version,
    run_nmap_scan
)
from report import save_json_report, save_text_report


BANNER = r"""
 ____  _   _ _____ ____  _   _
/ ___|| | | | ____|  _ \| | | |
\___ \| |_| |  _| | |_) | | | |
 ___) |  _  | |___|  _ <| |_| |
|____/|_| |_|_____|_| \_\\___/

       SHERU X PORTSCAN v1.0
       Hybrid Network Scanner
"""


def validate_private_ip(target):
    try:
        ip = ipaddress.ip_address(target)
        return ip.version == 4 and (
            ip.is_private or ip.is_loopback
        )
    except ValueError:
        return False


def show_network_info():
    print("\n=== NETWORK INFORMATION ===")

    info = get_network_info()

    for key, value in info.items():
        print(f"{key.replace('_', ' ').title()}: {value}")


def show_nmap_status():
    print("\n=== NMAP STATUS ===")

    if is_nmap_installed():
        print("[+] " + get_nmap_version())
    else:
        print("[!] Nmap is not installed.")


def discover_local_hosts():
    print("\n=== HOST DISCOVERY ===")

    subnet = input(
        "Enter your authorized private subnet: "
    ).strip()

    try:
        network = ipaddress.ip_network(subnet, strict=False)

        if not network.is_private:
            print("[!] Only private networks are allowed.")
            return

        if network.version != 4 or network.num_addresses > 256:
            print("[!] Only IPv4 subnets of /24 or smaller are supported.")
            return

        confirm = input(
            f"Confirm discovery of {network}? (yes/no): "
        ).strip().lower()

        if confirm != "yes":
            print("[!] Scan cancelled.")
            return

        hosts = discover_hosts(str(network))

        print("\nDiscovered hosts:")

        for host in hosts:
            print(f"[+] {host}")

        print(f"\nTotal discovered: {len(hosts)}")

    except ValueError as error:
        print(f"[!] {error}")


def get_target():
    target = input("\nEnter authorized private IPv4 target: ").strip()

    try:
        resolved_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("[!] Unable to resolve target.")
        return None

    if not validate_private_ip(resolved_ip):
        print("[!] Only private or loopback IPv4 targets are allowed.")
        return None

    return resolved_ip


def save_results(target, scan_type, results):
    print("\n=== SAVE REPORT ===")
    print("1. JSON")
    print("2. TXT")
    print("3. Both")
    print("4. Skip")

    choice = input("\nSelect option: ").strip()

    try:
        if choice in ("1", "3"):
            path = save_json_report(
                target, scan_type, results
            )
            print(f"[+] JSON saved: {path}")

        if choice in ("2", "3"):
            path = save_text_report(
                target, scan_type, results
            )
            print(f"[+] TXT saved: {path}")

    except OSError as error:
        print(f"[!] Report error: {error}")


def python_port_scan():
    print("\n=== PYTHON TCP SCANNER ===")

    target = get_target()

    if not target:
        return

    try:
        start = int(input("Starting port [1]: ") or 1)
        end = int(input("Ending port [1024]: ") or 1024)

        if not 1 <= start <= end <= 1024:
            print("[!] Initial version supports ports 1-1024.")
            return

        confirm = input(
            f"Scan {target} ports {start}-{end}? (yes/no): "
        ).strip().lower()

        if confirm != "yes":
            print("[!] Scan cancelled.")
            return

        results = scan_ports(target, start, end)

        for item in results:
            print(
                f"[+] {item['port']} | "
                f"{item['state']} | {item['service']}"
            )

        print(f"\nOpen ports: {len(results)}")

        save_results(target, "Python TCP", results)

    except ValueError as error:
        print(f"[!] {error}")


def nmap_scan():
    print("\n=== NMAP SCANNER ===")

    if not is_nmap_installed():
        print("[!] Install Nmap before using this feature.")
        return

    print(get_nmap_version())

    target = get_target()

    if not target:
        return

    try:
        start = int(input("Starting port [1]: ") or 1)
        end = int(input("Ending port [1024]: ") or 1024)

        if not 1 <= start <= end <= 1024:
            print("[!] Initial version supports ports 1-1024.")
            return

        confirm = input(
            f"Run Nmap against {target}, ports {start}-{end}? (yes/no): "
        ).strip().lower()

        if confirm != "yes":
            print("[!] Scan cancelled.")
            return

        results = run_nmap_scan(target, start, end)

        for item in results:
            print(
                f"[+] {item['port']} | "
                f"{item['service']} | "
                f"{item['version']}"
            )

        print(f"\nOpen ports: {len(results)}")

        save_results(target, "Nmap", results)

    except (ValueError, RuntimeError) as error:
        print(f"[!] {error}")


def main():
    while True:
        print(BANNER)

        print("1. Network Information")
        print("2. Host Discovery")
        print("3. Python TCP Port Scanner")
        print("4. Nmap Scanner")
        print("5. Nmap Status")
        print("0. Exit")

        choice = input("\nSheru > ").strip()

        if choice == "1":
            show_network_info()

        elif choice == "2":
            discover_local_hosts()

        elif choice == "3":
            python_port_scan()

        elif choice == "4":
            nmap_scan()

        elif choice == "5":
            show_nmap_status()

        elif choice == "0":
            print("\nThanks for using Sheru X PortScan!")
            break

        else:
            print("\n[!] Invalid option.")

        input("\nPress Enter to return to menu...")


if __name__ == "__main__":
    main()
      
