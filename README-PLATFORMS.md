# TUM-OpenSIEM Multi-Platform Operational Guide

**TUM-OpenSIEM** คือ Sovereign Security Information & Event Management (SIEM) ที่ถูกออกแบบตามหลักสถาปัตยกรรม **"ใช้งานง่ายกับทุก Platform (Universal Multi-Platform Defense)"**

---

## 🖥️ 1. Windows Application (Native Desktop Client)
* **ไฟล์โปรแกรม:** `dist/desktop/win-unpacked/TUM-OpenSIEM.exe`
* **ลักษณะการทำงาน:** เป็น Native Windows Application ที่รันผ่าน Electron Shell
* **คุณสมบัติ:**
  * รองรับ Native Windows Notification (แจ้งเตือนเด้งขึ้นหน้าจอเมื่อพบการโจมตีระดับ Critical เช่น SQLi หรือ Ransomware)
  * System Tray ด้านล่างขวาของ Windows
  * ไม่ต้องเปิดผ่านบราวเซอร์ สามารถดับเบิ้ลคลิกเข้าสู่ Cyber Command Console ได้ทันที
* **คำสั่งเปิดโหมด Dev:** `npm --prefix Tum.Siem.Web run desktop:dev`

---

## 🪟 2. Windows Self-Contained Deployment (`win-x64`) — `PARTIAL`
* **แนวทางการ Deploy จริงที่แนะนำในปัจจุบัน:** ใช้ Docker Appliance (`docker compose up -d`) บนพอร์ต `:5200` (ต้องกำหนด `CLICKHOUSE_PASSWORD` ใน environment หรือ `.env` ก่อน ตาม [Quick Start ใน README](README.md#option-1-docker-compose-appliance)) หรือรันผ่าน .NET 8 SDK (`dotnet run --project Tum.Siem.Server`)
* **Self-Contained Binary Output (ไม่ใช้ `PublishAot`):** สามารถสั่ง publish สำหรับ Windows x64 ได้ผ่าน CLI (หมายเหตุ: หากไม่ใส่ `-p:PublishSingleFile=true` จะสร้างเป็นโฟลเดอร์ที่มี `.exe` พร้อมไฟล์ `.dll` และ DuckDB/Npgsql ยังไม่รองรับ Native AOT บน Server):
  ```powershell
  dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
  ```

---

## 🐧 3. Linux Deployment (Ubuntu / Debian / RHEL) — `IMPLEMENTED` (Container / .NET 8)
* **ไฟล์ Container Production:** ใช้ `Dockerfile` (Debian `bookworm-slim` multi-stage build, non-root user `tumsiem`) รันบนพอร์ต `5200` และ Syslog `5514`
* **การรันแบบ Binary / Service (.NET 8 Self-contained):**
  ```bash
  ./Tum.Siem.Server --urls "http://0.0.0.0:5200"
  ```
* โปรดตรวจสอบคำอธิบาย Benchmark ใน [README.md](README.md) และไฟล์ทดสอบจริงใน [`tests/Tum.Log.Tests/TumSiemThroughputBenchmarkTests.cs`](tests/Tum.Log.Tests/TumSiemThroughputBenchmarkTests.cs) กับ [`tests/Tum.Log.Tests/TumStressTest24hSoakBenchmark.cs`](tests/Tum.Log.Tests/TumStressTest24hSoakBenchmark.cs) *(หมายเหตุ: ตัวเลข 8.8M EPS มาจาก RAM-only burst เท่านั้น ส่วนผลทดสอบ Disk-Flushed ระยะยาวยังอยู่ในสถานะ uncertified / ยังไม่เปิดเผยผล)*

---

## 🍎 4. macOS Application (Apple Silicon & Intel)
* **ไฟล์โปรแกรม:** `dist/osx-arm64/Tum.Siem.Server`
* **ลักษณะการทำงาน:** Native Mach-O Executable คอมไพล์ตรงสำหรับชิป Apple Silicon (M1/M2/M3/M4)
* **การติดตั้งและรัน:**
  ```bash
  chmod +x Tum.Siem.Server
  ./Tum.Siem.Server
  ```

---

## 📱 5. Tablet & Mobile Application (iPadOS, iOS, Android, Galaxy Tab, Surface)
* **การทำงาน:** **Enterprise Progressive Web App (PWA)**
* **คุณสมบัติการใช้งานบนอุปกรณ์พกพา:**
  1. **Add to Home Screen:** เข้าผ่าน Safari หรือ Chrome บนมือถือหรือแท็บเล็ต แล้วกด *"Add to Home Screen (เพิ่มไปยังหน้าจอหลัก)"* จะกลายเป็นแอปพลิเคชันแยกเดี่ยว (Standalone) เต็มหน้าจอโดยไม่มีแถบ URL ของบราวเซอร์
  2. **Tactical Thumb Navigation Bar:** มีแถบเมนูด้านล่างหน้าจอสำหรับการใช้งานด้วยนิ้วโป้งมือเดียวบนมือถือ (`⚡ เรดาร์`, `🔍 ค้นหา`, `🎯 ทดสอบโจมตี`, `🕸️ กราฟ`, `⚖️ ตรวจสอบ ม.26`)
  3. **Responsive Mobile Drawer:** เมนู Sidebar ย่อเก็บเข้าลิ้นชักด้านข้าง และเปิดผ่านปุ่ม Hamburger Menu ได้อย่างสะดวก
  4. **Touch Ergonomics:** ปุ่มและองค์ประกอบทั้งหมดมีขนาดสัมผัสไม่ต่ำกว่า 44x44px ตามมาตรฐาน Apple HIG และ Google Material Design
  5. **Offline Resilience:** มี Service Worker (`sw.js`) ทำการแคชหน้าจอ ช่วยให้เปิดแอปได้เร็วทันใจแม้สัญญาณเน็ตไม่เสถียร

---

## 📦 สรุปคำสั่ง Build ทุก Platform ในคำสั่งเดียว:
```powershell
.\build-all-platforms.ps1
```
