
import shutil
import subprocess
import xml.etree.ElementTree as ET


def is_nmap_installed():
    return shutil.which("nmap") is not None


def get_nmap_version():
    if not is_nmap_installed():
        return "Nmap is not installed"

    try:
        result = subprocess.run(
            ["nmap", "--version"],
            capture_output=True,
            text=True,
            timeout=10
        )

        return result.stdout.splitlines()[0]

    except (OSError, subprocess.TimeoutExpired, IndexError):
        return "Unable to detect Nmap version"


def run_nmap_scan(target, start_port=1, end_port=1024):
    if not is_nmap_installed():
        raise RuntimeError("Nmap is not installed")

    if not 1 <= start_port <= end_port <= 65535:
        raise ValueError("Invalid port range")

    command = [
        "nmap",
        "-sT",
        "-sV",
        "-p", f"{start_port}-{end_port}",
        "-oX", "-",
        target
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180
        )

        if result.returncode not in (0, 1):
            raise RuntimeError(
                result.stderr.strip() or "Nmap scan failed"
            )

        root = ET.fromstring(result.stdout)

        scan_results = []

        for host in root.findall("host"):
            address = host.find("address")

            host_ip = (
                address.get("addr")
                if address is not None
                else target
            )

            ports = host.find("ports")

            if ports is None:
                continue

            for port in ports.findall("port"):
                state = port.find("state")

                if state is None or state.get("state") != "open":
                    continue

                service = port.find("service")

                scan_results.append({
                    "host": host_ip,
                    "port": int(port.get("portid")),
                    "protocol": port.get("protocol"),
                    "state": "open",
                    "service": (
                        service.get("name")
                        if service is not None
                        else "unknown"
                    ),
                    "version": (
                        service.get("version", "unknown")
                        if service is not None
                        else "unknown"
                    )
                })

        return scan_results

    except subprocess.TimeoutExpired:
        raise RuntimeError("Nmap scan timed out")

    except ET.ParseError:
        raise RuntimeError("Unable to parse Nmap XML output")


if __name__ == "__main__":
    print("=== SHERU NMAP ENGINE ===")

    if not is_nmap_installed():
        print("[!] Nmap is not installed.")
    else:
        print(get_nmap_version())

        target = input(
            "Enter your authorized target IP: "
        ).strip()

        try:
            results = run_nmap_scan(target, 1, 1024)

            for item in results:
                print(item)

            print(f"\nOpen ports: {len(results)}")

        except (ValueError, RuntimeError) as error:
            print(f"[!] {error}")
