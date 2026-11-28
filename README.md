> [!WARNING]
> ### 🚨 CTA-RI AUDIT NOTICE: PERFORMANCE & COMPLIANCE CLAIM CALIBRATION
> **Issued By:** Office of the Chief Technical Auditor & Resident Technical Auditor for Log Mesh (RTA-03)  
> **Classification:** **ENGINEERING PROTOTYPE & INGESTION BENCHMARK SPECIFICATION**  
> **Governance Standard:** Conforming to [TUM Group EI-VS v2.0.0 (TUM-STD-ENG-001)](GEMINI.md)  
> **Audit Finding (Ref: EI-VS Rule 1, Rule 3 & Rule 5):**
> 1. **Benchmark Context Disclosure:** Any published "8.8M EPS" figure represents an in-memory Channel RingBuffer micro-benchmark over an ~11-millisecond burst without disk write-flush semantics. It does not reflect continuous multi-node ingestion throughput with persistent ClickHouse or WORM ledger storage.
> 2. **Compliance Status:** The WORM ledger is designed to support the cryptographic chaining pattern for Thai Computer Crime Act Sec 26. Official third-party statutory certification or ISO 27001 lab audit has **NOT** been performed.
> 3. **Readiness Rating:** Production readiness is **Tier 1 Engineering Prototype / In-Progress** pending verifiable multi-hour soak tests with disk write-flush semantics, 95% confidence intervals, and SHA-256 telemetry digests.

# TUM-SOC Platform — Sovereign Security Operations Suite (Phase 1: SIEM Core Foundation)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![.NET 8.0](https://img.shields.io/badge/.NET-8.0-512BD4.svg)](https://dotnet.microsoft.com/)
[![Micro-Benchmark](https://img.shields.io/badge/In--Memory_Burst-RingBuffer_Microbenchmark_(No_Disk_Flush)-F59E0B.svg)](#2-performance--benchmark-methodology)
[![Design Target](https://img.shields.io/badge/Design_Target-Thai_CCA_Sec_26_WORM-38BDF8.svg)](#1-key-architectural-capabilities)

---

## 1. Key Architectural Capabilities

```mermaid
flowchart TD
    subgraph Sources["1. Ingestion Sources"]
        S1["eBPF Packet/File Monitors (SIMULATED / IN-PROGRESS - User-space Prototype)"]
        S2["HTTP & REST Microservices (/api/logs/ingest)"]
        S3["Syslog RFC 5424 / 3164 (Container Port 5514)"]
    end

    subgraph CoreEngine["2. TUM-OpenSIEM Engine (.NET 8)"]
        RB["RingBuffer Ingestor (Channel-based)"]
        PII["PII Sanitizer (Thai Citizen ID & Luhn PAN)"]
        SIG["Sigma Rule Engine (20 Baseline Sigma Rules)"]
        RSK["Dynamic Risk Pipeline (0 - 100 continuous score)"]
    end

    subgraph StorageSinks["3. Storage & Telemetry Sinks"]
        WORM["SHA-256 Merkle Ledger (CCA Sec 26 Design Target)"]
        CH["ClickHouse HTTP Sink (MergeTree)"]
        DUCK["DuckDB Sink Adapter (DuckDB.NET.Data.Full 1.5.6.1)"]
    end

    subgraph Dispatch["4. Dispatch & Console"]
        ALT["Alert Dispatcher (Discord, Slack, Webhooks)"]
        HUD["Web Console (Tum.Siem.Web React HUD)"]
    end

    Sources --> RB
    RB --> PII --> SIG --> RSK
    RSK --> WORM
    RSK --> CH
    RSK --> DUCK
    RSK --> ALT
    RSK --> HUD
```

1. **Zero Ingestion Tax:** Core Engine โอเพนซอร์ส (Apache License 2.0) สำหรับการประมวลผลข้อมูล
2. **.NET 8 Core Runtime:** พัฒนาบน .NET 8 LTS สำหรับ Ingestion Pipeline, Sigma Evaluation และ WORM Ledger
3. **In-Memory Channel RingBuffer:** โครงสร้างประมวลผล Channel-based RingBuffer ในหน่วยความจำ
4. **Sigma Detection Engine:** โหลดและประเมินกฎ Sigma จากไฟล์ YAML ในโฟลเดอร์ `rules/` (**20 Baseline Sigma Rules**)
5. **Dynamic Risk Scoring (0–100):** คำนวณคะแนนความเสี่ยงต่อเนื่องตามบริบท (Sigma matches, PII Exposure, Asset weights)
6. **Cryptographic WORM Ledger Architecture:** บันทึกหลักฐานพยานทางกฎหมายด้วย SHA-256 Hash Chaining และ Merkle Root ตามแนวทาง พ.ร.บ.คอมพิวเตอร์ฯ ม.26 (อยู่ระหว่างการทดสอบเสถียรภาพระยะยาว ยังไม่มีใบรับรองจากหน่วยงานภายนอก)
7. **Storage Adapters:** รองรับ Local JSONL WORM Ledger, ClickHouse HTTP Sink และ **DuckDB Embedded Driver** (`DuckDB.NET.Data.Full` 1.5.6.1 ผ่าน `DuckDbSinkAdapter` — opt-in และยังอยู่ระหว่างการทดสอบ soak ระยะยาว)
8. **Alert Dispatchers:** ฟอร์แมตแจ้งเตือนไปยัง Discord, Slack และ Generic Webhooks
9. **Web Console (`Tum.Siem.Web`):** หน้าจอ React HUD แสดงผลข้อมูลจาก Backend API (ส่วนไฟล์ HTML เดี่ยวใน `hallmark-console/` และ `visualizers/` เป็น `[STATIC_PROTOTYPE / OFFLINE_PREVIEW]` fallback)

---

## 2. Performance & Benchmark Methodology

ตามข้อกำหนดของ **EI-VS Section 1, Rule 5 (Reproducible Benchmarks)** ผลการทดสอบประสิทธิภาพต้องระบุบริบทการทดสอบและข้อจำกัดอย่างโปร่งใส:

### 2.1 In-Memory RingBuffer Micro-Benchmark (`TumSiemThroughputBenchmarkTests` / `TumRingBufferBurstCycleTests`)
การทดสอบ `TumRingBufferIngestor` ในหน่วยความจำ (RAM-only channel burst; **ไม่มี disk write-flush และไม่มี ClickHouse persistence**):
- รันทดสอบได้ที่ `tests/Tum.Log.Tests/TumSiemThroughputBenchmarkTests.cs` และ `tests/Tum.Log.Tests/TumStressTest24hSoakBenchmark.cs`
- ตัวเลขความเร็วในหน่วยความจำสูงกว่าอัตรานำเข้าจริงลงดิสก์อย่างมีนัยสำคัญ และใช้สำหรับทดสอบ RingBuffer channel overhead เท่านั้น

### 2.2 End-to-End Persistent Ingestion Soak Test (In-Progress / Uncertified)
การทดสอบอัตราการนำเข้าข้อมูลจริงผ่าน HTTP/Syslog ลงสู่ดิสก์ (ClickHouse MergeTree + WORM SHA-256 Ledger) ยังอยู่ระหว่างการจัดทำแพ็กเกจทดสอบที่สมบูรณ์ตามเกณฑ์ EI-VS Rule 5:
1. การบันทึกสเปก Storage (NVMe IOPS, Write-Flush semantics)
2. สถิติความแปรปรวน (Latency p50, p90, p99) จากการส่งจริงต่อ Event (ไม่ใช้ค่า fallback)
3. การตรวจวัด Memory ของฝั่ง Server จริง (ยังไม่รองรับผ่าน `/api/status` ในปัจจุบัน จึงยังไม่รับรอง Zero Memory Leak)

---

## 3. Product Architecture & Implementation Status (Calibrated per EI-VS Rule 1)

| Component / Tier | Current Engineering Status | Verified Scope & Known Gaps |
| :--- | :--- | :--- |
| **Tier 1: SIEM Core Foundation** | **Engineering Prototype / In-Progress** | RingBuffer ingestor, PII sanitizer, SHA-256 WORM JSONL ledger, ClickHouse HTTP sink, **20 Baseline Sigma Rules** (`rules/*.yml`). Sustained multi-hour disk-flushed soak & external statutory audit not yet completed. |
| **Tier 1: eBPF Network & File Monitors** | **[SIMULATED / IN-PROGRESS]** | User-space prototypes and synthetic event hooks (`EbpfPacketSniffer` / `EbpfFileHookMonitor`). Live Linux/Windows kernel eBPF probes are not active. |
| **Tier 1: DuckDB Embedded OLAP** | **Implemented / Uncertified Soak** | เชื่อม `DuckDB.NET.Data.Full` (`1.5.6.1`) ใน `Tum.Log` และ `DuckDbSinkAdapter` แล้ว; ยังไม่เปิดเป็น default sink ของ Server และยังไม่ผ่านการทดสอบ soak ระยะยาว |
| **Tier 2: Infra Orchestration & Deployment Generator** | **Prototype / Partially Implemented** | Generates Docker Compose / Helm templates; `LoadTestHarness` is labeled `[SYNTHETIC_HARNESS]` (RAM-only). **AWS EC2 provisioning is fail-closed (`[OFFLINE_UNCONFIGURED_CREDENTIALS]`, not implemented for live EC2 API)**. |
| **Tier 3: Incident Response & Cyber Range** | **[PLANNED / SIMULATED]** | Stubbed / planned containment playbooks and attack simulation hooks. |
| **Tier 4: Autonomous Fleet SOC** | **[ROADMAP]** | Planned multi-tenant war room & BYOK AI copilot. |

### คำสั่งเริ่มต้นใช้งาน (Quick Start)

กำหนดค่า `CLICKHOUSE_PASSWORD` ใน environment หรือไฟล์ `.env` ก่อนรัน:
```bash
export CLICKHOUSE_PASSWORD="your-strong-clickhouse-password"
docker compose up -d
```
เข้าใช้งาน Web Console ได้ที่: `http://localhost:5200` (Syslog UDP/TCP map จาก host port `514` ไปยัง container port `5514` แบบ non-root)
