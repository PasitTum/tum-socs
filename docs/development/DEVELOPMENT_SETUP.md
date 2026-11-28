# Development Setup Guide (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · Verified against `global.json`, `Tum.Socs.sln`, `docker-compose.yml`, and `Tum.Siem.Server/appsettings.json`.

---

## 1. Prerequisites

| Tool | Required Version | Verification Command |
| :--- | :--- | :--- |
| **.NET SDK** | `.NET 8.0` (`global.json` pins `8.0.x`, `rollForward: latestFeature`) | `dotnet --version` |
| **Node.js & npm** | Node `22.x` LTS (for `Tum.Siem.Web`) | `node --version` |
| **Git** | `2.40+` | `git --version` |
| **Docker & Compose** *(optional)* | Docker `24+` with Compose v2 (required for ClickHouse / container stack) | `docker compose version` |

---

## 2. Clone & Backend Build

```bash
git clone https://github.com/TUMOhm/tum-socs.git
cd tum-socs
dotnet restore Tum.Socs.sln
dotnet build Tum.Socs.sln -c Release
dotnet test Tum.Socs.sln --configuration Release --no-build
```

### Running `Tum.Siem.Server` Locally

```bash
dotnet run --project Tum.Siem.Server --launch-profile http
```

Or run ClickHouse alongside the containerized server via Docker Compose:

```bash
export CLICKHOUSE_PASSWORD="change-me-strong-password"
docker compose up -d
```

- **Server HTTP Endpoint:** `http://localhost:5200` (Docker Compose / default appliance binding; Swagger UI available in Development)
- **Syslog Listener (Container):** Host `514` (UDP/TCP) mapped to container non-root `5514` (`Siem__Syslog__UdpPort` / `Siem__Syslog__TcpPort`)

---

## 3. Frontend Setup (`Tum.Siem.Web`)

```bash
cd Tum.Siem.Web
npm ci
npm run dev      # Vite dev server at http://localhost:5173
```

Before pushing frontend edits, run the full Web verification suite:

```bash
npm run lint
npx tsc -b --noEmit
npm run build
```

> **Note:** Production static assets are served from `Tum.Siem.Server/wwwroot/` inside Docker builds (`Dockerfile` Stage 1 copies compiled bundle into Stage 2).

---

## 4. Key Configuration & Environment Variables

| Variable / Section | Default / Behavior | Notes |
| :--- | :--- | :--- |
| `Siem:StorageDirectory` | `./tum_logs` | Directory for WORM `tumlog_*.jsonl`, atomic JSON registries, and `.replication/` checkpoints. |
| `Siem:RecentEntryCacheSize` | `10000` | Bounds in-memory recent log window in RAM (`TamperProofLogChain`). |
| `ConnectionStrings:AppDatabase` | *(unset -> atomic JSON)* | Enables PostgreSQL control-plane durability (`PostgresControlPlaneStore`). |
| `Siem:Storage:ClickHouse:Endpoint` | *(unset -> JSONL/in-memory)* | Enables async ClickHouse replication & `ILogQueryStore` query pushdown. External non-private `http://` with credentials is rejected (`AllowInsecureTransport=true` is permitted only on private/in-cluster networks). |
| `Siem:Syslog:UdpPort` / `TcpPort` | *(unset -> disabled)* | Enables `SyslogListenerService` on specified ports (`0` binds ephemeral port in tests). |
| `TUM_AUTH_SECRET` / `Auth:SigningKey` | Ephemeral CSPRNG key if unset | Explicit 256-bit+ signing key recommended across restarts / multi-instance deployments. |
| `TUM_REQUIRE_TLS` | `false` | When `true`, `Program.cs` fails closed on startup unless `ASPNETCORE_URLS` contains `https://` and TLS certificate paths exist. |
