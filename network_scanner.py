import socket
import nmap
from datetime import datetime

# ANSI color codes for cleaner terminal output
GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RESET = "\033[0m"


def port_scan(target: str, start_port: int, end_port: int) -> list[int]:
    """Scans a target IP for open TCP ports within the given range."""
    print(f"\n{CYAN}[*] Scanning {target} for open ports ({start_port}-{end_port})...{RESET}")
    open_ports = []

    for port in range(start_port, end_port + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            result = sock.connect_ex((target, port))
            if result == 0:
                open_ports.append(port)

    return open_ports


def banner_grab(target: str, port: int) -> str | None:
    """Attempts to retrieve the service banner from an open port."""
    print(f"{CYAN}[*] Grabbing banner for {target}:{port}...{RESET}")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect((target, port))
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            return banner if banner else None
    except Exception:
        return None


def vulnerability_scan(target: str):
    """Runs an Nmap scan for OS detection, service versions, and basic vulnerabilities."""
    print(f"\n{CYAN}[*] Starting Nmap OS & vulnerability scan on {target}...{RESET}")
    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=target, arguments="-O -sV --script=vuln")
        if target in nm.all_hosts():
            return nm[target]
        return None
    except Exception as e:
        print(f"{RED}[!] Error during vulnerability scan: {e}{RESET}")
        return None


def network_scan(target: str, start_port: int, end_port: int) -> None:
    """Main controller function that coordinates port, banner, and vulnerability scans."""
    print(f"{YELLOW}{'=' * 50}")
    print(f"Starting Network Scan for: {target}")
    print(f"{'=' * 50}{RESET}")

    start_time = datetime.now()

    # 1. Port Scan
    open_ports = port_scan(target, start_port, end_port)
    if open_ports:
        print(f"{GREEN}[+] Open ports found: {open_ports}{RESET}")
    else:
        print(f"{RED}[-] No open ports found in range {start_port}-{end_port}.{RESET}")

    # 2. Banner Grabbing
    for port in open_ports:
        banner = banner_grab(target, port)
        if banner:
            print(f"{GREEN}[+] Banner for {target}:{port} -> {banner}{RESET}")
        else:
            print(f"{RED}[-] No banner found for {target}:{port}{RESET}")

    # 3. Vulnerability & OS Scan
    vuln_info = vulnerability_scan(target)
    if vuln_info:
        if "hostnames" in vuln_info and vuln_info["hostnames"]:
            print(f"{GREEN}[+] Hostnames: {vuln_info['hostnames']}{RESET}")

        if "osmatch" in vuln_info and vuln_info["osmatch"]:
            top_os = vuln_info["osmatch"][0]
            print(f"{GREEN}[+] Operating System: {top_os['name']} (Accuracy: {top_os['accuracy']}%){RESET}")

        if "hostscript" in vuln_info:
            print(f"{YELLOW}[+] Script / Vulnerability Output:{RESET}")
            for script in vuln_info["hostscript"]:
                print(f"    - {script['id']}: {script['output']}")
    else:
        print(f"{RED}[-] No vulnerability or OS data could be retrieved.{RESET}")

    end_time = datetime.now()
    print(f"\n{YELLOW}[*] Scan completed in: {end_time - start_time}{RESET}")


if __name__ == "__main__":
    try:
        target_ip = input("Enter target IP address: ").strip()
        start_p = int(input("Enter starting port (e.g., 1): ").strip())
        end_p = int(input("Enter ending port (e.g., 100): ").strip())

        network_scan(target_ip, start_p, end_p)
    except ValueError:
        print(f"{RED}[!] Please enter valid integer values for ports.{RESET}")
    except KeyboardInterrupt:
        print(f"\n{RED}[!] Scan interrupted by user.{RESET}")
