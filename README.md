# STRATOS eBPF MESH

[![CI & GitHub Pages](https://github.com/tvt987/stratos-ebpf-mesh/actions/workflows/ci-and-deploy.yml/badge.svg)](https://github.com/tvt987/stratos-ebpf-mesh/actions/workflows/ci-and-deploy.yml)
[![Live Console](https://img.shields.io/badge/Live_Console-GitHub_Pages-84CC16?style=flat&logo=github)](https://tvt987.github.io/stratos-ebpf-mesh/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1.0-06B6D4?style=flat)](./openapi/openapi.yaml)
[![Python 3.12](https://img.shields.io/badge/Backend-Python_3.12_FastAPI-A855F7?style=flat)](./services/ebpf-kernel-python)

**eBPF Zero-Sidecar Kernel Observability, XDP Pre-`sk_buff` DDoS Packet Drop & Cilium Service Mesh Lab.**

Live interactive console: **[https://tvt987.github.io/stratos-ebpf-mesh/](https://tvt987.github.io/stratos-ebpf-mesh/)**

---

## Architecture & Engineering Scope

`stratos-ebpf-mesh` pairs a compiled/tested **Python 3.12 FastAPI kernel physics backend** with an exact **1:1 TypeScript browser twin** and an interactive **Three.js 3D NIC-to-Pod Kernel Packet Pipeline** so every benchmark, DDoS flood scenario, eBPF verifier trace, and CPU flamegraph runs deterministically in the browser with zero cold-start latency.

### Core Kernel Models

| Subsystem | Linux Kernel Mechanism | Calibrated Baseline |
| --- | --- | --- |
| **Service Mesh Datapath** | `BPF_PROG_TYPE_SK_MSG` + `BPF_MAP_TYPE_SOCKHASH` vs Istio Envoy `iptables REDIRECT` | **0.18 ms P99** eBPF vs **2.41 ms P99** Sidecar (`~13.6x` faster), **2 vs 6** buffer copies, **99.3% RAM saved** at 2,000 pods |
| **XDP DDoS Mitigation** | `SEC("xdp")` `XDP_DROP` at NIC DMA `rx_ring` vs `cls_bpf` vs `iptables` vs Envoy | **14 ns/pkt**, **0 `sk_buff`** allocated, **0.0% Pod CPU** under 25M pps SYN-Flood & `CVE-2023-44487` HTTP/2 Rapid Reset; `iptables` collapses at `~1.5M pps` |
| **Static eBPF Verifier** | `kernel/bpf/verifier.c` register & safety invariant checker | Enforces `MAX_BPF_STACK <= 512B`, `PTR_TO_MAP_VALUE_OR_NULL` guards, `data_end` packet bounds, bounded DAG loops, and `BPF_FUNC_*` allowlist |
| **Ring-Buffer Profiler** | `BPF_MAP_TYPE_RINGBUF` @ 99 Hz stack aggregation | Interactive Flamegraph comparing `k8s_app_handler` CPU retention under flood + 1-click `CiliumNetworkPolicy` YAML & C XDP code export |

---

## Repository Structure

```text
stratos-ebpf-mesh/
├── .github/workflows/ci-and-deploy.yml          # Pytest + Vitest + Vite build + GitHub Pages deploy
├── docs/ADR-001-eBPF-Sockmap-And-XDP-Mitigation.md
├── openapi/openapi.yaml                         # OpenAPI 3.1.0 specification
├── docker-compose.yml
├── services/ebpf-kernel-python/                 # Python 3.12 FastAPI + 25 pytest tests
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/ebpf_engine.py
│   ├── app/main.py
│   └── tests/test_ebpf_engine.py
└── web/stratos-console/                         # React 18 + TypeScript + Three.js + 24 Vitest tests
    ├── vite.config.ts                           # base: "/stratos-ebpf-mesh/", manualChunks: three
    └── src/
        ├── engines/ebpfEngine.ts                # Deterministic TypeScript twin
        ├── engines/ebpfEngine.test.ts
        └── components/
            ├── KernelPipeline3D.tsx             # Interactive Three.js 3D NIC-to-Pod pipeline
            ├── LatencyWaterfallChart.tsx        # SVG P99 waterfall & memory scaling chart
            ├── FlamegraphChart.tsx              # Interactive 99Hz ring-buffer flamegraph
            ├── VerifierLab.tsx                  # Live C eBPF verifier & register trace lab
            └── PolicyAndExportPanel.tsx         # CiliumNetworkPolicy YAML & C XDP exporter
```

---

## Local Verification & Execution

### 1. Python FastAPI Backend & Test Suite

```bash
cd services/ebpf-kernel-python
pip install -r requirements.txt
PYTHONPATH=. pytest -v
uvicorn app.main:app --reload --port 8080
```

### 2. Frontend Console, Vitest & Production Build

```bash
cd web/stratos-console
npm install
npm test
npm run build
npm run dev
```

### 3. Docker Compose Full Stack

```bash
docker compose up --build
```

---

## Author

**Truong Van Tinh** — Principal Full-Stack & Distributed Systems Architect  
GitHub: [github.com/tvt987](https://github.com/tvt987)
