
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


COMMON_SERVICES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT"
}


def scan_port(target, port, timeout=2.0):
    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(timeout)

            result = sock.connect_ex((target, port))

            if result == 0:
                return {
                    "port": port,
                    "state": "open",
                    "service": COMMON_SERVICES.get(
                        port, "UNKNOWN"
                    )
                }

    except OSError as error:
        return {
            "port": port,
            "state": "error",
            "service": str(error)
        }

    return None


def scan_ports(
    target,
    start_port=1,
    end_port=1024,
    max_workers=20
):
    if not 1 <= start_port <= end_port <= 65535:
        raise ValueError("Invalid port range")

    if not 1 <= max_workers <= 100:
        raise ValueError("Invalid worker count")

    try:
        socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError("Target hostname could not be resolved")

    results = []

    with ThreadPoolExecutor(
        max_workers=max_workers
    ) as executor:

        futures = {
            executor.submit(scan_port, target, port): port
            for port in range(start_port, end_port + 1)
        }

        for future in as_completed(futures):
            result = future.result()

            if result and result["state"] == "open":
                results.append(result)

    return sorted(results, key=lambda item: item["port"])


if __name__ == "__main__":
    print("=== SHERU X PORTSCAN ===")

    target = input("Enter your authorized target IP: ").strip()

    try:
        start = int(input("Starting port [1]: ") or 1)
        end = int(input("Ending port [1024]: ") or 1024)

        print("\nScanning...")

        results = scan_ports(target, start, end)

        print("\nOPEN PORTS")
        print("-" * 40)

        if results:
            for item in results:
                print(
                    f"{item['port']:<8} "
                    f"{item['state']:<8} "
                    f"{item['service']}"
                )
        else:
            print("No open ports detected.")

        print(f"\nTotal open ports: {len(results)}")

    except ValueError as error:
        print(f"[!] {error}")
                        
