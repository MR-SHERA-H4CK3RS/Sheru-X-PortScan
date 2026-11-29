
import socket
import subprocess
import platform
import json


def get_hostname():
    try:
        return socket.gethostname()
    except OSError:
        return "Unknown"


def get_local_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("192.0.2.1", 80))
            return sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        return "Unavailable"


def get_default_gateway():
    system = platform.system().lower()

    try:
        if system == "windows":
            result = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                timeout=5
            )
            for line in result.stdout.splitlines():
                if "Default Gateway" in line and ":" in line:
                    gateway = line.split(":", 1)[1].strip()
                    if gateway:
                        return gateway

        elif system == "linux" or system == "darwin":
            result = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=5
            )
            for line in result.stdout.splitlines():
                parts = line.split()
                if "via" in parts:
                    return parts[parts.index("via") + 1]

    except (OSError, subprocess.TimeoutExpired):
        pass

    return "Unavailable"


def get_network_info():
    ip = get_local_ip()

    return {
        "hostname": get_hostname(),
        "local_ip": ip,
        "ip_type": (
            "Private"
            if ip.startswith(("10.", "192.168.", "172."))
            else "Other"
        ),
        "default_gateway": get_default_gateway(),
        "operating_system": platform.system(),
        "architecture": platform.machine()
    }


if __name__ == "__main__":
    info = get_network_info()

    print("\n===== SHERU X PORTSCAN =====")
    print(json.dumps(info, indent=4))
          
