# STRATOS eBPF MESH (v3.0)

[![CI & GitHub Pages](https://github.com/tvt987/stratos-ebpf-mesh/actions/workflows/ci-and-deploy.yml/badge.svg)](https://github.com/tvt987/stratos-ebpf-mesh/actions/workflows/ci-and-deploy.yml)
[![Live Console](https://img.shields.io/badge/Live_Console-GitHub_Pages-84CC16?style=flat&logo=github)](https://tvt987.github.io/stratos-ebpf-mesh/)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1.0_v3.0-06B6D4?style=flat)](./openapi/openapi.yaml)
[![Python 3.12](https://img.shields.io/badge/Backend-Python_3.12_FastAPI-A855F7?style=flat)](./services/ebpf-kernel-python)

**eBPF Zero-Sidecar Kernel Observability, XDP Pre-`sk_buff` DDoS Shield, Static Bytecode Verifier, Cilium Tetragon Runtime Syscall Enforcement & Google Maglev L4 Consistent Hashing + Kernel WireGuard Lab.**

Live interactive console (EN / VI Bilingual, `React.lazy` Code-Split, Strict OWASP CSP): **[https://tvt987.github.io/stratos-ebpf-mesh/](https://tvt987.github.io/stratos-ebpf-mesh/)**

---

## Architecture & Engineering Scope (v3.0)

`stratos-ebpf-mesh` pairs a tested **Python 3.12 FastAPI kernel physics & security backend** (`56 pytest` tests) with an exact **1:1 bit-for-bit TypeScript browser twin** (`52 Vitest` tests) — **108 verified CI tests** — plus a `React.lazy` code-split **Three.js 3D NIC-to-Pod Kernel Packet Pipeline**, Strict OWASP `Content-Security-Policy`, and **Bilingual EN / VI** switcher.

### Core Kernel Subsystems (5 Workbench Modules)

| Workbench | Linux Kernel Mechanism | Calibrated Baseline |
| --- | --- | --- |
| **01 // Service Mesh & XDP Pipeline** | `BPF_PROG_TYPE_SK_MSG` + `BPF_MAP_TYPE_SOCKHASH` + `SEC("xdp")` `XDP_DROP` | **0.18 ms P99** eBPF vs **2.41 ms** Sidecar (`13.7x`), **99.3% RAM saved** at 2k pods; **14 ns/pkt** `XDP_DROP`, **0.0% Pod CPU** under 25M pps SYN-Flood & `CVE-2023-44487` |
| **02 // Static eBPF Verifier** | `kernel/bpf/verifier.c` register & safety invariant checker | Enforces `MAX_BPF_STACK <= 512B`, `PTR_TO_MAP_VALUE_OR_NULL` guards, `data_end` packet bounds, bounded DAG loops, and `BPF_FUNC_*` allowlist |
| **03 // Ring-Buffer Profiler & Export** | `BPF_MAP_TYPE_RINGBUF` @ 99 Hz stack aggregation | Interactive Flamegraph comparing `k8s_app_handler` CPU retention under flood + 1-click `CiliumNetworkPolicy` YAML & C XDP code export |
| **04 // Tetragon Syscall Guard** | `kprobe/__x64_sys_execve`, `lsm/file_open`, `kprobe/tcp_connect`, `kprobe/__x64_sys_ptrace` + `bpf_send_signal(SIGKILL)` | Kills container breakout `execve(/bin/sh)`, `/etc/shadow` read, reverse shell outside CIDR & `ptrace` injection in **0.35–0.51 us** pre-userspace return vs **~28 ms** async userspace TOCTOU breach + 1-click `TracingPolicyNamespaced` YAML & Audit JSON export |
| **05 // Maglev L4 & Kernel WireGuard** | Google Maglev NSDI 2016 permutation table (`BPF_MAP_TYPE_HASH_OF_MAPS`) + in-kernel `cilium_wg0` (`ChaCha20-Poly1305`) | Draining 1/12 pods disrupts only **11.61%** flows (**0.08%** table skew) vs **91.47%** naive `hash % N` (`7.88x` fewer TCP RSTs); Kernel WireGuard hits **10.8–17.4 Gbps/core** (**3.48x–3.55x** Envoy mTLS) at **0.21–0.19 ms** P99 |

### Architecture Decision Records

- [ADR-001: Zero-Sidecar eBPF Sockmap Datapath & Pre-`sk_buff` XDP DDoS Mitigation](./docs/ADR-001-eBPF-Sockmap-And-XDP-Mitigation.md)
- [ADR-002: Synchronous In-Kernel Tetragon Syscall Enforcement vs Asynchronous Userspace Runtime Agents](./docs/ADR-002-Tetragon-Kernel-Syscall-Enforcement.md)
- [ADR-003: Cilium Kernel WireGuard Encryption & eBPF Maglev L4 Consistent Hashing](./docs/ADR-003-Cilium-WireGuard-And-Maglev-L4.md)

---

## Repository Structure

```text
stratos-ebpf-mesh/
├── .github/workflows/ci-and-deploy.yml                 # Pytest (56) + Vitest (52) + Vite build + Pages deploy
├── docs/
│   ├── ADR-001-eBPF-Sockmap-And-XDP-Mitigation.md
│   ├── ADR-002-Tetragon-Kernel-Syscall-Enforcement.md
│   └── ADR-003-Cilium-WireGuard-And-Maglev-L4.md
├── openapi/openapi.yaml                                # OpenAPI 3.1.0 specification (v3.0.0)
├── docker-compose.yml
├── services/ebpf-kernel-python/                        # Python 3.12 FastAPI + 56 pytest tests
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/ebpf_engine.py                              # Sockmap, XDP, Verifier, Flamegraph, Tetragon & Maglev engine
│   ├── app/main.py                                     # REST API (/mesh, /maglev-encryption, /xdp, /verifier, /profile, /tetragon)
│   └── tests/test_ebpf_engine.py
└── web/stratos-console/                                # React 18 + TypeScript + Three.js + 52 Vitest tests
    ├── index.html                                      # Strict OWASP Content-Security-Policy (zero unsafe-eval)
    ├── vite.config.ts                                  # base: "/stratos-ebpf-mesh/", manualChunks: three, react
    └── src/
        ├── i18n.ts                                     # Bilingual EN / VI dictionary
        ├── engines/
        │   ├── datapathEngine.ts                       # Lightweight eager Sockmap + XDP core
        │   ├── maglevEngine.ts                         # Bit-for-bit Maglev L4 & WireGuard twin
        │   ├── ebpfEngine.ts                           # Verifier, Flamegraph, Tetragon & full barrel
        │   └── ebpfEngine.test.ts                      # 52 Vitest unit, parity, CSP & zero-SAST tests
        └── components/                                 # React.lazy + Suspense code-split modules
            ├── KernelPipeline3D.tsx                    # Interactive Three.js 3D NIC-to-Pod pipeline
            ├── LatencyWaterfallChart.tsx               # SVG P99 waterfall & memory scaling chart
            ├── FlamegraphChart.tsx                     # Interactive 99Hz ring-buffer flamegraph
            ├── VerifierLab.tsx                         # Live C eBPF verifier & register trace lab
            ├── PolicyAndExportPanel.tsx                # CiliumNetworkPolicy YAML & C XDP exporter
            ├── TetragonGuardLab.tsx                    # Tetragon TracingPolicy syscall lab & SVG kill-chain
            └── MaglevWireGuardLab.tsx                  # Maglev L4 consistent hashing & Kernel WireGuard lab
```

---

## Local Verification & Execution

### 1. Python FastAPI Backend & Test Suite (56 tests)

```bash
cd services/ebpf-kernel-python
pip install -r requirements.txt
PYTHONPATH=. pytest -v
uvicorn app.main:app --reload --port 8080
```

### 2. Frontend Console, Vitest (52 tests) & Production Build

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
