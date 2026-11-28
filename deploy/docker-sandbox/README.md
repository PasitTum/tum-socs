# TUM-OpenSIEM Docker Sandbox Installer (Mandatory End-to-End SSL/TLS)

ชุดติดตั้งแบบ Sandbox สำหรับ **TUM-OpenSIEM** ที่ใช้มาตรฐานความปลอดภัยและ PKI เดียวกับ `wazuh-docker/single-node` โดย **บังคับเข้ารหัส SSL/TLS (TLS 1.2/1.3) ครบทุกโหนด** และ **แยกฐานข้อมูลฝั่ง Application Control-Plane ออกจากระบบจัดเก็บ Log อย่างเด็ดขาด**

---

## 1. ข้อกำหนดของเครื่องโฮสต์ (Host Requirements)

| รายการ | ขั้นต่ำ (Single-Node Sandbox) | แนะนำ (Production) |
| :--- | :--- | :--- |
| **CPU** | 2 Cores | 4+ Cores |
| **RAM** | 4 GB | 8+ GB |
| **Disk Space** | 5 GB ว่าง (SSD แนะนำ) | 50–100+ GB (WORM 90+ วัน) |
| **Docker Engine** | `>= 20.10.0` + Docker Compose v2 | เวอร์ชันล่าสุด |
| **Linux Kernel (`--profile log-store`)** | `vm.max_map_count >= 262144` | `sudo sysctl -w vm.max_map_count=262144` |
| **SSL/TLS PKI** | **บังคับ (Fail-Closed)** — ออกผ่าน `generate-certs.yml` | นำเข้า CA/Cert ขององค์กรแทนได้ |

---

## 2. สถาปัตยกรรมและการเข้ารหัส SSL/TLS ทุกเส้นทาง

| Service | บทบาท | Transport Security (Enforced) |
| :--- | :--- | :--- |
| **`cert-generator`** (`generate-certs.yml`) | ออก Root CA (RSA-4096) และใบรับรอง X.509 v3 SAN ให้ทุกโหนดด้วย OpenSSL พร้อม `openssl verify` | เก็บใน `config/tum_ssl_certs/` (ถูก `.gitignore`) |
| **`tum-siem-server`** (`.NET 8 + React`) | เว็บคอนโซล, REST API, Rules Engine, Decoders, SCA/CVE, BYOM AI และ WORM SHA-256 Ledger | **Kestrel HTTPS TLS 1.2/1.3** (`TUM_REQUIRE_TLS=true`, fail-closed หากไม่มีใบรับรอง) |
| **`tum-app-db`** (`postgres:16-alpine`) | Control-Plane DB (`app_users`, `auth_revoked_tokens`, `system_settings`, `ai_provider_configs`, `alert_channels`, `endpoint_agents`, `security_incidents`) | **PostgreSQL `ssl=on` (TLSv1.2+)** + Npgsql **`SSL Mode=VerifyFull`** ตรวจกับ `root-ca.pem` |
| **`tum-app-cache`** (`redis:7-alpine`) | Cache & Rate-Limit Broker | **TLS-Only (`--tls-port 6379 --port 0`)** ปิดพอร์ต plaintext ถาวร |
| **`tum-local-ai`** (`--profile local-ai`) | Local LLM (Ollama — On-Premises / PDPA-safe) | Internal Docker bridge network |
| **`tum-log-clickhouse`** (`--profile log-store`) | Dedicated Log Analytics Store แยกจาก Control-Plane DB | Internal Docker bridge network |
| **`tum-cyber-range`** (`--profile cyber-range`) | สนามจำลองการโจมตี | ใช้ `NODE_EXTRA_CA_CERTS=/certs/root-ca.pem` เชื่อมต่อ `https://tum-siem-server:5200` |

---

## 3. วิธีติดตั้งและรัน (Single-Node Sandbox)

### แบบอัตโนมัติ (ตรวจ Preflight + สร้าง `.env` + ออก SSL/TLS Certs + รัน Compose)

**Windows (PowerShell):**
```powershell
cd deploy\docker-sandbox\single-node
.\setup-sandbox.ps1 -Up
```

**Linux / macOS:**
```bash
cd deploy/docker-sandbox/single-node
chmod +x setup-sandbox.sh
./setup-sandbox.sh --up
```

### แบบแยกขั้นตอน (เหมือน `wazuh-docker`)
```bash
# 1. สร้าง .env และตรวจสอบความพร้อมโฮสต์
./setup-sandbox.sh --skip-cert-gen

# 2. ออกใบรับรอง X.509 SSL/TLS (Root CA + Server + PostgreSQL + Redis + Agent)
docker compose -f generate-certs.yml run --rm cert-generator

# 3. เปิดใช้งาน stack
docker compose up -d --build
```

**หมุนเวียนใบรับรอง (Rotate Certificates):**
```powershell
.\setup-sandbox.ps1 -ForceCerts -Up
```

---

## 4. การเข้าใช้งานและการยืนยันใบรับรอง SSL/TLS

- **HTTPS Web Console:** `https://localhost:5200` (ใช้บัญชี `admin` และรหัสผ่านใน `.env`)
- **Root CA Certificate:** `deploy/docker-sandbox/single-node/config/tum_ssl_certs/root-ca.pem`
  - ทดสอบผ่าน CLI แบบยืนยัน CA จริง:
    ```bash
    curl --cacert config/tum_ssl_certs/root-ca.pem https://localhost:5200/health
    ```
  - สามารถติดตั้ง `root-ca.pem` ลง Trusted Root CA ของเบราว์เซอร์/OS เพื่อให้ขึ้นแม่กุญแจเขียวโดยไม่มีคำเตือน self-signed
- **PostgreSQL 16 TLS:** `127.0.0.1:5432` (`sslmode=verify-full`, `sslrootcert=config/tum_ssl_certs/root-ca.pem`)
- **Syslog Ingestion:** `UDP/TCP 5514`

---

## 5. หยุดหรือล้าง Sandbox
```bash
# หยุดคอนเทนเนอร์ (เก็บ Volume และใบรับรองไว้)
docker compose --profile local-ai --profile log-store --profile cyber-range down

# ล้างทั้งหมดรวม Volume
docker compose --profile local-ai --profile log-store --profile cyber-range down -v
```
