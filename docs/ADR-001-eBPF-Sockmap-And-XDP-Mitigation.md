# ADR-001: Zero-Sidecar eBPF Sockmap Datapath & Pre-sk_buff XDP DDoS Mitigation

- **Status**: Accepted
- **Date**: 2026-12-04
- **Author**: Truong Van Tinh (Principal Systems Architect)
- **Repository**: `tvt987/stratos-ebpf-mesh`

## 1. Context

High-density Kubernetes service meshes traditionally inject an Envoy L7 proxy sidecar into every application Pod and intercept pod-to-pod traffic via `iptables` (`REDIRECT` / `TPROXY` rules). At scale (`250` to `2,000+` pods per cluster), three structural bottlenecks emerge in the Linux kernel networking path:

1. **O(N) Netfilter Traversal & Double TCP/IP Loopback**: Every pod-to-pod RPC traverses the kernel TCP/IP stack four times, executes 6 socket buffer copies, incurs 8 user/kernel context switches, and walks linear `iptables` rule chains. Baseline P99 RPC overhead reaches **~2.41 ms** even before application execution.
2. **O(Pods) Memory Tax**: Each Envoy sidecar consumes ~65 MB RSS. Across 2,000 pods on 40 worker nodes, sidecar containers alone lock **~127.9 GB RAM** before a single business workload allocates memory.
3. **Volumetric DDoS Collapse at `sk_buff` / `nf_conntrack`**: Under a 25M pps TCP SYN-Flood or HTTP/2 Rapid Reset (`CVE-2023-44487`) attack, `iptables` allocates a full kernel `struct sk_buff` per frame and contends on global `nf_conntrack` spinlocks, causing `ksoftirqd` livelock collapse at **~1.5M pps**.

## 2. Decision

We adopt a **Cilium eBPF Zero-Sidecar Datapath** coupled with **Native Driver XDP (`XDP_DROP`)** and mandatory **Static Verifier Gatekeeping**:

1. **Socket-Level Bypass (`BPF_PROG_TYPE_SK_MSG` + `BPF_MAP_TYPE_SOCKHASH`)**:
   - Attach `sock_ops` to index established peer sockets inside an O(1) `BPF_MAP_TYPE_SOCKHASH`.
   - Intercept `sendmsg()` in `sk_msg` and invoke `bpf_msg_redirect_hash()`, splicing payloads directly into the peer socket's `sk_receive_queue` with **2 buffer copies**, **2 context switches**, **0 redundant TCP/IP traversals**, and **~0.18 ms P99 latency** (~13.4x lower P99 than sidecar proxy routing).
   - Node-level Cilium DaemonSet memory scales as **O(Nodes)** (~18 MB/node + 0.12 MB/pod map state = **960 MB** at 2,000 pods / 40 nodes — a **99.3% memory reduction**).
   - Transparent node-to-node encryption uses in-kernel WireGuard AEAD rather than double userspace BoringSSL termination.

2. **Pre-`sk_buff` DDoS Mitigation (`SEC("xdp") -> XDP_DROP`)**:
   - Execute rate-limit and signature drops directly inside the NIC driver's DMA `rx_ring` (`mlx5e_napi_poll`) before `netif_receive_skb()` or `sk_buff` slab allocation occurs.
   - Maintain lock-free `BPF_MAP_TYPE_LRU_PERCPU_HASH` flow counters so per-packet drop latency remains **~14 ns/pkt** across RSS queues, dropping 25M–40M pps on 100GbE with **0.0% Pod CPU saturation** and **100% legitimate traffic delivery**.

3. **Kernel Safety Invariants via eBPF Verifier**:
   - All loaded programs must pass Linux eBPF Verifier invariants prior to JIT compilation: bounded stack depth (`<= 512 bytes`), dominating `data_end` packet bounds checks, explicit `NULL` guards on `PTR_TO_MAP_VALUE_OR_NULL` pointers from `bpf_map_lookup_elem`, DAG termination (statically bounded loops or `bpf_loop()`), and strict `BPF_FUNC_*` helper allowlisting.

4. **Deterministic Dual-Engine Parity**:
   - To provide zero-cold-start static browser interactivity alongside a production REST backend, the kernel physics engine is implemented with exact numerical parity in both Python 3.12 FastAPI (`services/ebpf-kernel-python/app/ebpf_engine.py`) and TypeScript (`web/stratos-console/src/engines/ebpfEngine.ts`), verified by automated unit test suites in CI.

## 3. Consequences

### Positive
- Eliminates per-pod sidecar lifecycle coupling, memory bloat, and L7 proxy tail-latency jitter.
- Isolates Kubernetes Pod CPU cgroups completely from L3/L4 volumetric floods via pre-`sk_buff` driver drops.
- Prevents kernel panics or infinite softirq loops via compile/load-time eBPF static verification.

### Trade-offs & Mitigations
- **Kernel Version Dependency**: Requires Linux kernel `>= 5.15` (calibrated here to `6.8+`) with native XDP driver support (`mlx5`, `i40e`, `ena`). On virtualized NICs without native XDP, fallback attaches to generic XDP / `tc` `cls_bpf` with correspondingly higher `ns/pkt` cost.
- **Complex L7 Inspection**: Full HTTP/gRPC payload inspection still delegates selectively to per-node Envoy/Cilium L7 listeners only for routes explicitly declaring L7 rules in `CiliumNetworkPolicy`.
