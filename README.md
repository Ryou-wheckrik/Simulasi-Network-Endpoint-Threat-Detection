# Network-Endpoint-Threat-Detection
# 🛡️ Network Intrusion Detection & Automated Response Lab (Mini-SOC)

![Ubuntu](https://ubuntu.com/download)
![Suricata](https://www.google.com/imgres?q=suricata%20icon&imgurl=https%3A%2F%2Fwww.netdata.cloud%2Fimg%2Fsuricata.png&imgrefurl=https%3A%2F%2Fwww.netdata.cloud%2Fintegrations%2Fdata-collection%2Fapplications%2Fsuricata%2F&docid=BkLN3FygF2GBXM&tbnid=dRG_jBDHH63E9M&vet=12ahUKEwjzspjh-9CYAxU9yzgGHd_hBN8QnPAOegUIiAEQAA..i&w=1055&h=867&hcb=2&ved=2ahUKEwjzspjh-9CYAxU9yzgGHd_hBN8QnPAOegUIiAEQAA)
![Python](https://www.python.org/downloads/) 
![Python](https://nmap.org/download)
![MITRE ATT&CK](https://attack.mitre.org/)

## Ringkasan Projek
Projek ini merupakan simulasi *Security Operations Center* (SOC) dan *Purple Teaming* skala ringan yang dirancang khusus agar berjalan optimal pada perangkat keras terbatas (**Intel Core i3 Gen 3, 8GB RAM**) di atas sistem operasi **Ubuntu Linux**. 

Tujuan utama projek ini adalah mempraktikkan siklus pertahanan siber secara *end-to-end*: mensimulasikan teknik serangan jaringan, menganalisis jejak paket HTTP, menulis *custom detection rules*, memvisualisasikan peringatan, hingga mengotomatisasi pemblokiran IP penyerang (*Active Response*).

---

## Arsitektur & Komponen Lab
* **Network IDS Engine:** Suricata (memantau antarmuka *loopback* `lo` dengan *Emerging Threats Open* & *Custom Rules*).
* **SIEM / Alert Visualizer:** EveBox (menggunakan *datastore* SQLite ringan tanpa beban JVM/Elasticsearch).
* **SOAR / Active Response:** Skrip Python kustom (`scripts/active_response.py`) yang memantau log `eve.json` secara *real-time* dan terintegrasi dengan *firewall* Linux (`ufw`).
* **Attack Simulation Tools:** Nmap & cURL.

```text
[ Attacker: cURL / Nmap ] 
          │ (Simulasi Serangan HTTP & Port Scan)
          ▼
[ Target: Local Web Server (Port 8000) ]
          │ (Packet Capture pada Interface lo)
          ▼
[ Suricata IDS Engine ] ──► Menghasilkan Log JSON (/var/log/suricata/eve.json)
          │
          ├──► [ EveBox Dashboard ] ──► Visualisasi Alert & Analisis Analis SOC
          │
          └──► [ Python SOAR Script ] ──► Filter Alert Kritis ──► [ UFW Firewall Auto-Block ]
```

---

## Studi Kasus & Hasil Pengujian

### 1. Detection Engineering: Eksploitasi Web & Anomali User-Agent
* **Pemetaan MITRE ATT&CK:** `T1190` (Exploit Public-Facing Application) & `T1595` (Active Scanning).
* **Skenario Serangan:** Mensimulasikan pemindai otomatis berbahaya (`EvilScanner/1.0`) yang mencoba mengakses file konfigurasi sensitif (`/.env`) pada server web lokal:
  ```bash
  curl -A "EvilScanner/1.0" http://127.0.0
  ```
* **Custom Rules (`rules/local.rules`):** Menulis aturan deteksi dua arah (`<>`) berbasis *sticky buffer* HTTP untuk menangkap pola serangan secara akurat:
  ```suricata
  alert http any any <> any any (msg:"ALERT!: Akses File Sensitif .env"; http.uri; content:".env"; classtype:web-application-attack; sid:1000001; rev:1;)
  alert http any any <> any any (msg:"ALERT!: User-Agent EvilScanner"; http.user_agent; content:"EvilScanner"; classtype:trojan-activity; sid:1000002; rev:1;)
  ```
* **Bukti Deteksi (EveBox Dashboard):**
  *(Ganti nama file gambar di bawah sesuai nama file screenshot EveBox Anda)*
  ![Bukti Deteksi EveBox](screenshots/01-evebox-alerts.png)

---

### 2. Automated Incident Response (Mini-SOAR dengan Python)
* **Latar Belakang:** Untuk meminimalkan *Mean Time to Respond* (MTTR), diperlukan mekanisme isolasi otomatis terhadap IP penyerang tanpa menunggu intervensi manual.
* **Cara Kerja (`scripts/active_response.py`):**
  1. Membaca aliran log `/var/log/suricata/eve.json` secara *real-time* dengan jeda CPU rendah.
  2. Memfilter *event* dengan tipe `alert` yang mengandung kata kunci prioritas (`ALERT!`).
  3. Melakukan validasi terhadap daftar `WHITELIST_IPS` (mencegah *self-lockout* pada IP lokal `127.0.0.1`).
  4. Mengeksekusi perintah pemblokiran otomatis pada *firewall* (`sudo ufw insert 1 deny from <IP> to any`).
* **Bukti Eksekusi Otomatisasi:**
  *(Ganti nama file gambar di bawah sesuai nama file screenshot terminal Python Anda)*
  ![Bukti Active Response](screenshots/02-soar-response.png)

---

## Cara Menjalankan Lab Ini
1. **Jalankan Suricata & EveBox:**
   ```bash
   sudo systemctl restart suricata
   sudo evebox server --input /var/log/suricata/eve.json --datastore sqlite
   ```
2. **Jalankan Mesin Active Response:**
   ```bash
   sudo python3 scripts/active_response.py
   ```
3. **Jalankan Simulasi Serangan:**
   ```bash
   python3 -m http.server 8000
   curl -A "EvilScanner/1.0" http://127.0.0
   ```

---

## Pembelajaran Utama (Key Takeaways)
* **Resource Optimization:** Memahami cara membangun arsitektur pemantauan keamanan yang efisien di bawah 1GB RAM tanpa bergantung pada *enterprise stack* yang berat.
* **Traffic Directionality:** Memahami perilaku lalu lintas pada antarmuka *loopback* (`lo`) dan penggunaan *HTTP sticky buffers* pada Suricata untuk mengurangi *false negative*.
* **Defensive Automation:** Mengimplementasikan logika *safeguard* (*whitelisting* dan *deduplication*) dalam skrip respons otomatis agar tidak mengganggu ketersediaan layanan.
