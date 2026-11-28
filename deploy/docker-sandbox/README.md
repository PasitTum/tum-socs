# TUM-OpenSIEM Docker Sandbox Installer

ชุดติดตั้งแบบ Sandbox สำหรับ **TUM-OpenSIEM** (จัดโครงสร้างในรูปแบบเดียวกับ `wazuh-docker/single-node`) โดย **แยกฐานข้อมูลฝั่ง Application Control-Plane ออกจากระบบจัดเก็บ Log อย่างเด็ดขาด**

## สถาปัตยกรรมที่แยกชั้นชัดเจน

| Service | บทบาท | เปิดใช้งาน |
| :--- | :--- | :--- |
| **`tum-app-db`** (`postgres:16-alpine`) | **ฐานข้อมูลของตัวแอพ (Control-Plane DB)** สำหรับโครงสร้าง Users/RBAC, System Settings, AI Provider Configs, Alert Channels, Detection Rules Metadata, Agents และ Incident Cases (**ไม่ใช้เก็บ Log ปริมาณมาก**) | Default |
| **`tum-app-cache`** (`redis:7-alpine`) | Cache, Rate-Limiting และ Ephemeral Session Broker | Default |
| **`tum-siem-server`** (`.NET 8 + React Console`) | เว็บคอนโซล, REST API, Detection Rules Engine, BYOM AI Threat Analyzer และ WORM SHA-256 Ledger (`/app/tum_logs`) | Default |
| **`tum-local-ai`** (`ollama/ollama`) | รัน Local LLM ในเครื่อง (On-Premises / PDPA-safe) สำหรับวิเคราะห์การโจมตี | `--profile local-ai` |
| **`tum-log-clickhouse`** (`clickhouse-server:24.3`) | **Dedicated Log Analytics Store** (แยกขาดจาก PostgreSQL ของแอพ) | `--profile log-store` |
| **`tum-cyber-range`** (`node:22-alpine`) | สนามจำลองระบบ (Gateway → Banking → Vault → Adversary Bot) สำหรับยิงโจมตีทดสอบเข้า SIEM | `--profile cyber-range` |

> **หมายเหตุความโปร่งใส (EI-VS Rule 1):**
> ปัจจุบัน `tum-app-db` (PostgreSQL 16) ถูกสร้างพร้อม Schema ควบคุม (`config/postgres/01-init-app-schema.sql`) และส่ง `ConnectionStrings__AppDatabase` / `ConnectionStrings__Redis` เข้า `tum-siem-server` ครบถ้วนแล้ว โดยบางบริการในเวอร์ชันปัจจุบัน (เช่น `AuthService` และ `AiThreatAnalyzerService`) ยังอ่าน/เขียนผ่านไฟล์ JSON ภายในโวลุ่มคอนเทนเนอร์อยู่ระหว่างทยอยย้ายเข้า PostgreSQL repository

---

## วิธีติดตั้งและรัน (Single-Node Sandbox)

### 1. สร้างไฟล์ `.env` ด้วยรหัสผ่านสุ่มปลอดภัย (ไม่ hardcode)

**Windows (PowerShell):**
```powershell
cd deploy\docker-sandbox\single-node
.\setup-sandbox.ps1
```

**Linux / macOS:**
```bash
cd deploy/docker-sandbox/single-node
chmod +x setup-sandbox.sh
./setup-sandbox.sh
```

### 2. สั่งรัน Docker Compose

**ชุดพื้นฐาน (App DB + Redis + TUM-OpenSIEM):**
```bash
docker compose up -d --build
```

**ชุดพร้อม Local AI (Ollama) เพื่อวิเคราะห์การโจมตีแบบออฟไลน์:**
```bash
docker compose --profile local-ai up -d --build
# ดาวน์โหลดโมเดลเข้า Ollama ครั้งแรก
docker exec -it tum-sandbox-local-ai ollama pull llama3.1:8b
```

**ชุดเต็ม Sandbox (App DB + Redis + SIEM + Local AI + ClickHouse Log Store + Cyber Range):**
```bash
docker compose --profile local-ai --profile log-store --profile cyber-range up -d --build
```

### 3. เข้าใช้งาน
- **Web Console:** `http://localhost:5200` (ใช้บัญชี `admin` และรหัสผ่านที่ `setup-sandbox` พิมพ์ออกมา / บันทึกไว้ใน `.env`)
- **Application DB (PostgreSQL):** `127.0.0.1:5432` (Database: `tum_siem_app`)
- **Syslog Ingestion:** `UDP/TCP 5514`
- **Local AI (เมื่อเปิด profile `local-ai`):** `http://tum-local-ai:11434` (จากภายใน compose) หรือ `http://127.0.0.1:11434`

### 4. หยุดหรือล้าง Sandbox
```bash
# หยุดคอนเทนเนอร์ (เก็บข้อมูลใน Volume ไว้)
docker compose --profile local-ai --profile log-store --profile cyber-range down

# ล้างทั้งหมดรวม Volume เพื่อเริ่มใหม่สะอาด 100%
docker compose --profile local-ai --profile log-store --profile cyber-range down -v
```
