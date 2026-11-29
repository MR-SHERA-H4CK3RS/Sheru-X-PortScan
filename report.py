
import json
import os
from datetime import datetime, timezone


REPORT_DIR = "reports"


def create_report_directory():
    os.makedirs(REPORT_DIR, exist_ok=True)


def generate_filename(target, extension):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    safe_target = "".join(
        char if char.isalnum() or char in ".-_" else "_"
        for char in target
    )

    return os.path.join(
        REPORT_DIR,
        f"{safe_target}_{timestamp}.{extension}"
    )


def save_json_report(target, scan_type, results):
    create_report_directory()

    report = {
        "tool": "Sheru X PortScan",
        "target": target,
        "scan_type": scan_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_open_ports": len(results),
        "results": results
    }

    filename = generate_filename(target, "json")

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return filename


def save_text_report(target, scan_type, results):
    create_report_directory()

    filename = generate_filename(target, "txt")

    with open(filename, "w", encoding="utf-8") as file:
        file.write("=" * 45 + "\n")
        file.write("       SHERU X PORTSCAN REPORT\n")
        file.write("=" * 45 + "\n\n")

        file.write(f"Target: {target}\n")
        file.write(f"Scan Type: {scan_type}\n")
        file.write(
            f"Timestamp: {datetime.now(timezone.utc).isoformat()}\n"
        )
        file.write(f"Open Ports: {len(results)}\n\n")

        file.write("-" * 45 + "\n")

        for item in results:
            file.write(json.dumps(item) + "\n")

        file.write("-" * 45 + "\n")

    return filename


if __name__ == "__main__":
    sample_results = [
        {
            "port": 80,
            "state": "open",
            "service": "HTTP"
        },
        {
            "port": 443,
            "state": "open",
            "service": "HTTPS"
        }
    ]

    json_file = save_json_report(
        "127.0.0.1",
        "Python TCP",
        sample_results
    )

    text_file = save_text_report(
        "127.0.0.1",
        "Python TCP",
        sample_results
    )

    print("[+] Reports generated:")
    print(json_file)
    print(text_file)
          
