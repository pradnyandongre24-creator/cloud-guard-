# CloudGuard — Cloud Computing Threat Detection, Resolution & Cure Platform

> **Full-Stack AWS Cloud Security, Self-Healing Governance & Cloud Computing Lab**

CloudGuard is an interactive **Cloud Computing & Cloud Threat Detection** platform combining real-time host/AWS telemetry (`psutil` + AWS EC2 `ap-south-1` uplink), evidence-grounded Root Cause Analysis (**Detect → Solve → Cure**), a strict **Human Approval Gate** with 1-click rollback, and **5 interactive Cloud Computing defense modules**.

---

## Core Architecture

```
Physical Endpoints (4 Nodes)                    AWS Cloud Core (ap-south-1)
┌────────────────────────────┐                  ┌───────────────────────────────────┐
│ Laptop #1 (Live psutil)    │──POST /ingest───▶│ EC2: i-098c54730ff60bf4a          │
│ Laptops #2–4 (Workstations)│  JSON Telemetry  │ IP : 13.126.201.190 :8001         │
└────────────────────────────┘                  │ SG : adaptivecloud-sg             │
                                                └─────────────────┬─────────────────┘
                                                                  │
┌─────────────────────────────────────────────────────────────────▼─────────────────┐
│ Python Telemetry & Cloud Computing Hub (agent/simulate_all_laptops.py :8001)      │
│  ├── core/cloud_topics_engine.py  (5 CC Modules + SHA-256 Audit Chain)            │
│  ├── core/aws_connector.py        (Live AWS TCP/RTT Probe + Optional Boto3)       │
│  ├── core/rca_engine.py           (Evidence-Grounded Root Cause Analysis)         │
│  ├── core/incident_store.py       (SQLite Store + Human Cure Gate + Rollback)     │
│  └── core/healing_playbooks.py    (AWS WAF / IAM / S3 / Netsh Scoped Playbooks)   │
└─────────────────────────────────────────────────┬─────────────────────────────────┘
                                                  │ REST Polling (Local or AWS EC2)
                                                  ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ React 18 + TypeScript + Tailwind + Recharts Full-Width Command UI (:5173 / :5177) │
│  ├── /              Cloud Threat Command (Split-View Charts + Chaos Injector)     │
│  ├── /cloud-topics  CC Detect, Solve & Cure Lab (5 Interactive CC Modules)        │
│  ├── /monitoring    Live AWS & Physical Fleet Telemetry                           │
│  └── /rca           Incidents & Cure Approval Gate (Approve/Reject/Rollback)      │
└───────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5 Cloud Computing Concepts Implemented (`Detect → Solve → Cure`)

1. **CC Concept 01 — Zero-Trust Cloud IAM & VPC Micro-Segmentation (CSPM):**
   - Detects IAM privilege escalation (`T1098`), EC2 IMDSv1 SSRF (`T1552.005`), exposed RDP/SSH ports, and public S3 egress.
   - Interactive controls recalculate Cloud Posture Score, Residual Blast Radius %, and the 6-Pillar Defense Radar in real time.
2. **CC Concept 02 — Cloud Elasticity, Auto-Scaling & EDoS Threat Cure:**
   - Models **Economic Denial of Sustainability (EDoS)** caused by DDoS floods and cryptojacking (`T1496`).
   - Interactive **HPA CPU Threshold Slider (`40%–90%`)**, burst attack selector, and **Edge WAF Cure** toggle demonstrate replica stabilization and monthly AWS cost savings.
3. **CC Concept 03 — Multi-Region Cloud Telemetry Mesh & SOAR Recovery:**
   - Models active/warm DR failover across `ap-south-1` (Mumbai), `us-east-1` (N. Virginia), and `eu-west-1` (Ireland) with RTT/RTO visualizations and live failover drills.
4. **CC Concept 04 (Novelty) — Carbon-Aware Green Cloud Scheduler & SHA-256 Audit Chain:**
   - Routes heavy security analytics to low-carbon AWS regions (`eu-west-1` at `184 gCO₂eq/kWh` vs `ap-south-1` at `612 gCO₂eq/kWh`), calculating monthly CO₂ savings, and seals every action into a tamper-evident **SHA-256 hash chain** (`prev_hash` → `hash`).
5. **CC Concept 05 (Advanced Innovation) — Moving Target Defense (MTD):**
   - Proactively rotates ephemeral AWS ALB target IP/port slots (`10.0.4.x:port`) on a live TTL timer and automatically evades reconnaissance port sweeps (`simulate_mtd_probe`) while maintaining `99.9%` session continuity.

---

## Quick Start (Local Development)

### Terminal 1 — Start Python Telemetry & Cloud Computing Hub (`:8001`)
```powershell
cd c:\Users\PRADNYAN\Documents\antigravity\proud-hubble\ML
python agent/simulate_all_laptops.py
```

### Terminal 2 — Start React Frontend (`:5173`)
```powershell
cd c:\Users\PRADNYAN\Documents\antigravity\proud-hubble\ML\frontend
npm install
npm run dev
```
Open **`http://localhost:5173`** (or the port printed by Vite) and sign in with **`admin` / `password123`**.
Use the **`Local Hub :8001` / `AWS EC2 :8001`** pill in the Top Bar to switch directly between your local server and your live AWS EC2 node (`13.126.201.190:8001`).

---

## Deploying Your Updated Hub to AWS EC2 (`13.126.201.190`)

To run the latest 5 CC modules directly on your AWS EC2 instance (`i-098c54730ff60bf4a`, `ap-south-1`):
```powershell
# 1. Push local changes from Windows to GitHub
cd c:\Users\PRADNYAN\Documents\antigravity\proud-hubble\ML
git add .
git commit -m "Add CloudGuard 5 CC modules, MTD, Green Audit Chain, and AWS playbooks"
git push origin main
```
Then SSH into your EC2 instance (`13.126.201.190`), pull, and restart:
```bash
git pull origin main
pkill -f simulate_all_laptops.py || true
nohup python3 agent/simulate_all_laptops.py > hub.log 2>&1 &
```

---

## Running Automated Unit Tests

```powershell
cd c:\Users\PRADNYAN\Documents\antigravity\proud-hubble\ML
python -m unittest tests/test_rca_engine.py
python -m unittest tests/test_permission_gate.py
python -m unittest tests/test_cloud_topics.py
```
