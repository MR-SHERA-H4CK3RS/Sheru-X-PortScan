
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


def check_host(ip, timeout=1):
    """
    Check whether a host responds to a TCP connection
    on common ports.
    """

    common_ports = [80, 443, 22, 445, 8080]

    for port in common_ports:
        try:
            with socket.create_connection(
                (str(ip), port),
                timeout=timeout
            ):
                return str(ip)
        except (OSError, TimeoutError):
            continue

    return None


def discover_hosts(subnet, max_workers=50):
    """
    Discover hosts responding on selected TCP ports
    within an authorized IPv4 subnet.
    """

    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        raise ValueError("Invalid IPv4 subnet")

    if network.version != 4:
        raise ValueError("Only IPv4 networks are supported")

    if network.num_addresses > 256:
        raise ValueError(
            "Subnet too large. Maximum supported size is /24."
        )

    discovered = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(check_host, ip)
            for ip in network.hosts()
        ]

        for future in as_completed(futures):
            result = future.result()

            if result:
                discovered.append(result)

    return sorted(
        discovered,
        key=lambda ip: int(ipaddress.ip_address(ip))
    )


if __name__ == "__main__":
    print("=== SHERU HOST DISCOVERY ===")

    subnet = input(
        "Enter your authorized local subnet (e.g. 192.168.1.0/24): "
    ).strip()

    try:
        hosts = discover_hosts(subnet)

        print("\nDiscovered hosts:")

        if hosts:
            for host in hosts:
                print(f"[+] {host}")
        else:
            print("No responding hosts found.")

        print(f"\nTotal discovered: {len(hosts)}")

    except ValueError as error:
        print(f"[!] {error}")
      
