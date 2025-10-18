import nmap
import datetime
import sys
import subprocess

# --- Configuration ---
VULNERABLE_SERVICES = {
    '21/tcp': 'FTP (Potentially anonymous login)',
    '23/tcp': 'Telnet (Unencrypted, cleartext credentials)',
    '53/tcp': 'DNS (Potential for zone transfer, cache poisoning)',
    '69/udp': 'TFTP (Unencrypted file transfer)',
    '135/tcp': 'Windows RPC (Historical vulnerabilities)',
    '139/tcp': 'NetBIOS (Old protocol, information leakage)',
    '445/tcp': 'SMB (WannaCry, NotPetya vulnerabilities)',
    '3389/tcp': 'RDP (Exposed remote desktop)',
    '5432/tcp': 'PostgreSQL (Default port, exposed database)',
    '3306/tcp': 'MySQL (Default port, exposed database)',
    '1433/tcp': 'MSSQL (Default port, exposed database)',
    '6379/tcp': 'Redis (No authentication by default)',
}

def check_nmap_installation():
    """Checks if Nmap is installed and available in the system's PATH."""
    print("[*] Checking for Nmap installation...")
    try:
        subprocess.run(["nmap", "--version"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        print("[+] Nmap found.")
        return True
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("[!] CRITICAL ERROR: Nmap command not found.")
        print("[!] Please ensure Nmap is installed and its location is added to your system's PATH.")
        print("[!] Visit https://nmap.org/download.html to download and install Nmap.")
        return False

def scan_network(network_range):
    """
    Scans a network range for open ports and services.
    :param network_range: The network range to scan (e.g., '192.168.1.0/24').
    :return: A dictionary with scan results.
    """
    nm = nmap.PortScanner()

    print(f"[*] Starting scan on {network_range} at {datetime.datetime.now()}")
    
    try:
        # Scanning the top 100 most common TCP ports. This is a good balance.
        # -T4: Aggressive timing template (faster)
        # -v: Verbose output
        nm.scan(network_range, arguments='-T4 -v --top-ports 100')
    except nmap.PortScannerError as e:
        print(f"\n[!] Nmap Scan Error: {e}")
        print("[!] This usually means Nmap is not found or failed to execute.")
        print("[!] Double-check your Nmap installation and PATH.")
        return None
    except Exception as e:
        print(f"\n[!] An unexpected error occurred during the scan: {e}")
        return None

    results = {}
    for host in nm.all_hosts():
        if nm[host].state() == 'up':
            results[host] = {'protocols': {}, 'vulnerabilities': []}
            for proto in nm[host].all_protocols():
                ports = nm[host][proto].keys()
                for port in ports:
                    service_info = nm[host][proto][port]
                    port_id = f"{port}/{proto}"
                    
                    results[host]['protocols'][proto] = results[host]['protocols'].get(proto, [])
                    results[host]['protocols'][proto].append({
                        'port': port,
                        'state': service_info['state'],
                        'name': service_info['name'],
                        'product': service_info['product'],
                        'version': service_info['version']
                    })
                    
                    if port_id in VULNERABLE_SERVICES:
                        vuln_details = {
                            'port': port_id,
                            'service': service_info['name'],
                            'reason': VULNERABLE_SERVICES[port_id]
                        }
                        results[host]['vulnerabilities'].append(vuln_details)

    print(f"[*] Scan completed at {datetime.datetime.now()}")
    return results

def print_report(results):
    if not results:
        print("[!] No results to display.")
        return

    print("\n" + "="*20 + " SCAN REPORT " + "="*20)
    for host, data in results.items():
        print(f"\nHost: {host}")
        print(f"State: Up")
        
        for proto, ports in data['protocols'].items():
            print(f"\nProtocol: {proto}")
            for p in ports:
                print(f"  Port: {p['port']}\tState: {p['state']}\tService: {p['name']}\tProduct: {p['product']} {p['version']}")

        if data['vulnerabilities']:
            print("\n[!] POTENTIAL VULNERABILITIES FOUND:")
            for vuln in data['vulnerabilities']:
                print(f"  - Port {vuln['port']} ({vuln['service']}): {vuln['reason']}")
        else:
            print("\n[+] No obvious vulnerabilities from the predefined list found on this host.")
    print("\n" + "="*51)

if __name__ == "__main__":
    if not check_nmap_installation():
        input("Press Enter to exit...")
        sys.exit(1)

    target_network = input("Enter the network range to scan (e.g., 192.168.1.0/24): ")
    if not target_network:
        print("[!] No network range provided. Exiting.")
        input("Press Enter to exit...")
        sys.exit(1)
        
    scan_results = scan_network(target_network)
    print_report(scan_results)
    input("\nPress Enter to exit...")
