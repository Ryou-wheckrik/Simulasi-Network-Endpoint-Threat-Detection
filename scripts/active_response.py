import json
import time
import subprocess
from datetime import datetime

EVE_LOG_PATH = "/var/log/suricata/eve.json"
# Whitelist agar tidak memblokir ip privat sendiri
WHITELIST_IPS = ["127.0.0.1", "::1", "localhost"]
blocked_ips = set()

def block_ip(ip_address, alert_msg):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n[!] {timestamp} - DETEKSI ANCAMAN KRITIS!")
    print(f"    Alert   : {alert_msg}")
    print(f"    Sumber  : {ip_address}")

    if ip_address in WHITELIST_IPS:
        print(f"[*] SIMULASI MITIGASI: IP {ip_address} ada di Whitelist (aman).")
        print(f"    Perintah yang akan dieksekusi di produksi: sudo ufw insert 1 deny from {ip_address} to any")
        return

    if ip_address not in blocked_ips:
        try:
            # Eksekusi pemblokiran menggunakan UFW (Uncomplicated Firewall)
            subprocess.run(["sudo", "ufw", "insert", "1", "deny", "from", ip_address, "to", "any"], check=True)
            blocked_ips.add(ip_address)
            print(f"[+] MITIGASI BERHASIL: IP {ip_address} telah diblokir permanen via UFW!")
        except Exception as e:
            print(f"[-] GAGAL MEMBLOKIR IP {ip_address}: {e}")

def monitor_suricata():
    print("==========================================================")
    print(f" MINI-SOAR: Suricata Active Response Engine Berjalan...")
    print(f" Memantau log: {EVE_LOG_PATH}")
    print("==========================================================\n")

    with open(EVE_LOG_PATH, "r") as file:
        # Pindah ke baris paling akhir file log
        file.seek(0, 2)
        
        while True:
            line = file.readline()
            if not line:
                time.sleep(0.5)
                continue
            
            try:
                log_entry = json.loads(line)
                # Filter hanya event bertipe 'alert'
                if log_entry.get("event_type") == "alert":
                    alert_info = log_entry.get("alert", {})
                    signature = alert_info.get("signature", "")
                    src_ip = log_entry.get("src_ip", "")

                    # Hanya eksekusi blokir jika memicu ALERT!
                    if "ALERT!" in signature:
                        block_ip(src_ip, signature)
                        
            except json.JSONDecodeError:
                continue

if __name__ == "__main__":
    try:
        monitor_suricata()
    except KeyboardInterrupt:
        print("\n[!] Active Response Engine dihentikan oleh user.")
