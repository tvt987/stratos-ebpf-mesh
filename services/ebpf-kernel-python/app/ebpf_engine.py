"""Deterministic Linux Kernel eBPF, XDP, Sockmap & Verifier Simulation Engine.

Models real Linux kernel networking physics:
1. Cilium eBPF Sockmap (BPF_PROG_TYPE_SK_MSG / BPF_MAP_TYPE_SOCKHASH) vs Istio Envoy Sidecar (iptables REDIRECT)
2. XDP (XDP_DROP at NIC driver rx_ring) vs TC eBPF vs iptables netfilter vs Userspace Envoy DDoS mitigation
3. Linux kernel eBPF Static Verifier invariants (MAX_BPF_STACK=512B, PTR_TO_MAP_VALUE_OR_NULL, packet data_end bounds,
   DAG bounded-loop termination, BPF helper allowlist, instruction complexity budget)
4. BPF_MAP_TYPE_RINGBUF 99Hz CPU Profiler & Flamegraph span generator
"""

from __future__ import annotations

import math
import re
from typing import Literal
from pydantic import BaseModel, Field, model_validator

# ---------------------------------------------------------------------------
# Constants calibrated to Linux 6.8+ kernel benchmarks (100GbE ConnectX-6 / Xeon)
# ---------------------------------------------------------------------------

MAX_BPF_STACK_BYTES = 512
MAX_BPF_INSNS_LIMIT = 1_000_000
LEGACY_BPF_INSNS_LIMIT = 4_096

ALLOWED_BPF_HELPERS: frozenset[str] = frozenset(
    {
        "bpf_map_lookup_elem",
        "bpf_map_update_elem",
        "bpf_map_delete_elem",
        "bpf_xdp_adjust_head",
        "bpf_xdp_adjust_tail",
        "bpf_xdp_adjust_meta",
        "bpf_redirect",
        "bpf_redirect_map",
        "bpf_msg_redirect_hash",
        "bpf_msg_redirect_map",
        "bpf_sock_hash_update",
        "bpf_sock_ops_cb_flags_set",
        "bpf_ktime_get_ns",
        "bpf_ringbuf_reserve",
        "bpf_ringbuf_submit",
        "bpf_ringbuf_discard",
        "bpf_loop",
        "bpf_get_smp_processor_id",
        "bpf_get_current_pid_tgid",
        "bpf_printk",
        "bpf_tail_call",
        "bpf_csum_diff",
        "bpf_htons",
        "bpf_ntohs",
        "bpf_htonl",
        "bpf_ntohl",
    }
)

FORBIDDEN_UNSAFE_CALLS: frozenset[str] = frozenset(
    {
        "malloc",
        "calloc",
        "realloc",
        "free",
        "system",
        "execve",
        "memcpy_unbounded",
        "bpf_probe_write_user",
        "kmalloc",
        "vmalloc",
    }
)

C_TYPE_SIZES: dict[str, int] = {
    "char": 1,
    "__u8": 1,
    "u8": 1,
    "uint8_t": 1,
    "__s8": 1,
    "short": 2,
    "__u16": 2,
    "u16": 2,
    "uint16_t": 2,
    "__be16": 2,
    "int": 4,
    "__u32": 4,
    "u32": 4,
    "uint32_t": 4,
    "__be32": 4,
    "long": 8,
    "__u64": 8,
    "u64": 8,
    "uint64_t": 8,
    "void*": 8,
}

AttackVector = Literal["syn_flood", "http2_rapid_reset", "udp_amplification"]
MeshMode = Literal["ebpf_sockmap", "istio_sidecar"]
MitigationLayer = Literal["xdp_native", "tc_ebpf", "iptables_raw", "userspace_envoy"]


def _r(val: float, digits: int = 2) -> float:
    return round(val + 1e-12, digits)


# ---------------------------------------------------------------------------
# 1. Service Mesh Datapath Comparison (Cilium eBPF Sockmap vs Istio Sidecar)
# ---------------------------------------------------------------------------


class MeshCompareRequest(BaseModel):
    pod_count: int = Field(default=250, ge=10, le=2000)
    node_count: int = Field(default=12, ge=1, le=200)
    rps_per_pod: float = Field(default=1200.0, ge=10.0, le=50000.0)
    payload_bytes: int = Field(default=2048, ge=64, le=65536)
    mtls_enabled: bool = Field(default=True)

    @model_validator(mode="after")
    def clamp_nodes(self) -> "MeshCompareRequest":
        if self.node_count > self.pod_count:
            self.node_count = self.pod_count
        return self


class HopStageLatency(BaseModel):
    stage_id: str
    label: str
    domain: Literal["userspace_app", "kernel_ebpf", "kernel_netfilter", "userspace_sidecar"]
    latency_us: float


class DatapathProfile(BaseModel):
    architecture: MeshMode
    label: str
    p50_latency_ms: float
    p99_latency_ms: float
    p50_latency_us: float
    p99_latency_us: float
    socket_buffer_copies: int
    context_switches_per_hop: int
    tcp_ip_stack_traversals: int
    cluster_memory_mb: float
    cluster_cpu_cores: float
    stages: list[HopStageLatency]


class ScalingPoint(BaseModel):
    pod_count: int
    node_count: int
    sidecar_memory_mb: float
    ebpf_memory_mb: float
    sidecar_p99_ms: float
    ebpf_p99_ms: float


class MeshCompareResponse(BaseModel):
    request: MeshCompareRequest
    ebpf_sockmap: DatapathProfile
    istio_sidecar: DatapathProfile
    p99_speedup_factor: float
    p99_latency_saved_ms: float
    memory_saved_mb: float
    memory_reduction_pct: float
    cpu_cores_saved: float
    cpu_reduction_pct: float
    scaling_curve: list[ScalingPoint]


def _compute_sidecar_profile(
    pod_count: int,
    node_count: int,
    rps_per_pod: float,
    payload_bytes: int,
    mtls_enabled: bool,
) -> DatapathProfile:
    kb = payload_bytes / 1024.0
    mtls_tx = 160.0 if mtls_enabled else 0.0
    mtls_rx = 160.0 if mtls_enabled else 0.0

    stages = [
        HopStageLatency(
            stage_id="app_write",
            label="App sendmsg() Syscall",
            domain="userspace_app",
            latency_us=_r(18.0 + kb * 1.4, 2),
        ),
        HopStageLatency(
            stage_id="iptables_tx",
            label="iptables NAT + nf_conntrack (TX)",
            domain="kernel_netfilter",
            latency_us=_r(95.0 + min(pod_count * 0.14, 380.0), 2),
        ),
        HopStageLatency(
            stage_id="tcp_loopback_tx",
            label="Kernel TCP/IP Loopback (TX)",
            domain="kernel_netfilter",
            latency_us=_r(135.0 + kb * 3.8, 2),
        ),
        HopStageLatency(
            stage_id="envoy_tx",
            label="Envoy Sidecar TX (HTTP/2 + BoringSSL)" if mtls_enabled else "Envoy Sidecar TX (HTTP/2)",
            domain="userspace_sidecar",
            latency_us=_r(510.0 + mtls_tx + kb * 6.2, 2),
        ),
        HopStageLatency(
            stage_id="veth_bridge",
            label="Netfilter veth + Pod Routing",
            domain="kernel_netfilter",
            latency_us=_r(112.0 + kb * 2.5, 2),
        ),
        HopStageLatency(
            stage_id="envoy_rx",
            label="Envoy Sidecar RX (mTLS Terminate)" if mtls_enabled else "Envoy Sidecar RX (HTTP/2)",
            domain="userspace_sidecar",
            latency_us=_r(495.0 + mtls_rx + kb * 6.0, 2),
        ),
        HopStageLatency(
            stage_id="tcp_loopback_rx",
            label="Kernel TCP/IP Loopback (RX)",
            domain="kernel_netfilter",
            latency_us=_r(130.0 + kb * 3.6, 2),
        ),
        HopStageLatency(
            stage_id="app_read",
            label="Peer App recvmsg() Syscall",
            domain="userspace_app",
            latency_us=_r(16.0 + kb * 1.2, 2),
        ),
    ]

    p50_us = sum(s.latency_us for s in stages)
    tail_factor = 1.22 + min(0.45, (rps_per_pod / 10000.0) * 0.18 + (pod_count / 2000.0) * 0.14)
    p99_us = p50_us * tail_factor

    total_rps = pod_count * rps_per_pod
    cluster_mem_mb = pod_count * 65.0 + node_count * 24.0
    cluster_cpu = (total_rps / 1000.0) * (0.48 + (0.14 if mtls_enabled else 0.0)) + pod_count * 0.015

    return DatapathProfile(
        architecture="istio_sidecar",
        label="Istio Envoy Sidecar (iptables REDIRECT)",
        p50_latency_us=_r(p50_us, 2),
        p99_latency_us=_r(p99_us, 2),
        p50_latency_ms=_r(p50_us / 1000.0, 3),
        p99_latency_ms=_r(p99_us / 1000.0, 3),
        socket_buffer_copies=6,
        context_switches_per_hop=8,
        tcp_ip_stack_traversals=4,
        cluster_memory_mb=_r(cluster_mem_mb, 2),
        cluster_cpu_cores=_r(cluster_cpu, 2),
        stages=stages,
    )


def _compute_ebpf_profile(
    pod_count: int,
    node_count: int,
    rps_per_pod: float,
    payload_bytes: int,
    mtls_enabled: bool,
) -> DatapathProfile:
    kb = payload_bytes / 1024.0
    crypto_us = (34.0 + kb * 0.9) if mtls_enabled else 0.0

    stages = [
        HopStageLatency(
            stage_id="app_write",
            label="App sendmsg() Syscall",
            domain="userspace_app",
            latency_us=_r(18.0 + kb * 1.1, 2),
        ),
        HopStageLatency(
            stage_id="sockhash_lookup",
            label="BPF_MAP_TYPE_SOCKHASH O(1) Lookup",
            domain="kernel_ebpf",
            latency_us=14.0,
        ),
        HopStageLatency(
            stage_id="sk_msg_redirect",
            label="BPF_PROG_TYPE_SK_MSG Zero-Copy Redirect",
            domain="kernel_ebpf",
            latency_us=_r(42.0 + kb * 1.6, 2),
        ),
        HopStageLatency(
            stage_id="cilium_crypto",
            label="Cilium Kernel WireGuard / SPIFFE Identity" if mtls_enabled else "Cilium Identity Policy Check",
            domain="kernel_ebpf",
            latency_us=_r(crypto_us if mtls_enabled else 6.0, 2),
        ),
        HopStageLatency(
            stage_id="sk_rcv_wake",
            label="Peer Socket sk_receive_queue Wake",
            domain="kernel_ebpf",
            latency_us=16.0,
        ),
        HopStageLatency(
            stage_id="app_read",
            label="Peer App recvmsg() Syscall",
            domain="userspace_app",
            latency_us=_r(15.0 + kb * 1.0, 2),
        ),
    ]

    p50_us = sum(s.latency_us for s in stages)
    tail_factor = 1.19 + min(0.12, (rps_per_pod / 50000.0) * 0.08)
    p99_us = p50_us * tail_factor

    total_rps = pod_count * rps_per_pod
    cluster_mem_mb = node_count * 18.0 + pod_count * 0.12
    cluster_cpu = (total_rps / 1000.0) * (0.045 + (0.018 if mtls_enabled else 0.0)) + node_count * 0.04

    return DatapathProfile(
        architecture="ebpf_sockmap",
        label="Cilium eBPF Sockmap (Zero-Sidecar)",
        p50_latency_us=_r(p50_us, 2),
        p99_latency_us=_r(p99_us, 2),
        p50_latency_ms=_r(p50_us / 1000.0, 3),
        p99_latency_ms=_r(p99_us / 1000.0, 3),
        socket_buffer_copies=2,
        context_switches_per_hop=2,
        tcp_ip_stack_traversals=0,
        cluster_memory_mb=_r(cluster_mem_mb, 2),
        cluster_cpu_cores=_r(cluster_cpu, 2),
        stages=stages,
    )


def compare_service_mesh(req: MeshCompareRequest) -> MeshCompareResponse:
    ebpf = _compute_ebpf_profile(
        req.pod_count, req.node_count, req.rps_per_pod, req.payload_bytes, req.mtls_enabled
    )
    sidecar = _compute_sidecar_profile(
        req.pod_count, req.node_count, req.rps_per_pod, req.payload_bytes, req.mtls_enabled
    )

    speedup = sidecar.p99_latency_us / max(ebpf.p99_latency_us, 0.001)
    latency_saved_ms = sidecar.p99_latency_ms - ebpf.p99_latency_ms
    mem_saved = sidecar.cluster_memory_mb - ebpf.cluster_memory_mb
    mem_red_pct = (mem_saved / max(sidecar.cluster_memory_mb, 0.001)) * 100.0
    cpu_saved = sidecar.cluster_cpu_cores - ebpf.cluster_cpu_cores
    cpu_red_pct = (cpu_saved / max(sidecar.cluster_cpu_cores, 0.001)) * 100.0

    pod_steps = [10, 50, 100, 250, 500, 1000, 1500, 2000]
    scaling_curve: list[ScalingPoint] = []
    pods_per_node = max(req.pod_count / max(req.node_count, 1), 1.0)
    for pods in pod_steps:
        est_nodes = max(1, min(pods, int(math.ceil(pods / pods_per_node))))
        s_prof = _compute_sidecar_profile(pods, est_nodes, req.rps_per_pod, req.payload_bytes, req.mtls_enabled)
        e_prof = _compute_ebpf_profile(pods, est_nodes, req.rps_per_pod, req.payload_bytes, req.mtls_enabled)
        scaling_curve.append(
            ScalingPoint(
                pod_count=pods,
                node_count=est_nodes,
                sidecar_memory_mb=s_prof.cluster_memory_mb,
                ebpf_memory_mb=e_prof.cluster_memory_mb,
                sidecar_p99_ms=s_prof.p99_latency_ms,
                ebpf_p99_ms=e_prof.p99_latency_ms,
            )
        )

    return MeshCompareResponse(
        request=req,
        ebpf_sockmap=ebpf,
        istio_sidecar=sidecar,
        p99_speedup_factor=_r(speedup, 2),
        p99_latency_saved_ms=_r(latency_saved_ms, 3),
        memory_saved_mb=_r(mem_saved, 2),
        memory_reduction_pct=_r(mem_red_pct, 2),
        cpu_cores_saved=_r(cpu_saved, 2),
        cpu_reduction_pct=_r(cpu_red_pct, 2),
        scaling_curve=scaling_curve,
    )


# ---------------------------------------------------------------------------
# 2. XDP DDoS Packet Drop vs TC eBPF vs iptables vs Userspace Proxy
# ---------------------------------------------------------------------------


class XdpDdosRequest(BaseModel):
    attack_pps_millions: float = Field(default=25.0, ge=1.0, le=40.0)
    legitimate_pps_millions: float = Field(default=0.85, ge=0.05, le=10.0)
    attack_vector: AttackVector = Field(default="syn_flood")
    nic_speed_gbps: Literal[10, 25, 40, 100] = Field(default=100)
    cpu_cores: int = Field(default=16, ge=4, le=128)


class LayerMitigationResult(BaseModel):
    layer: MitigationLayer
    label: str
    hook_point: str
    sk_buff_allocated: bool
    ns_per_packet: float
    collapse_threshold_mpps: float
    dropped_attack_mpps: float
    leaked_attack_mpps: float
    legitimate_forwarded_mpps: float
    legitimate_delivery_pct: float
    nic_rx_cpu_pct: float
    pod_cpu_saturation_pct: float
    status: Literal["NOMINAL", "DEGRADED", "COLLAPSED"]
    kernel_verdict: str


class XdpDdosResponse(BaseModel):
    request: XdpDdosRequest
    packet_size_bytes: int
    wire_rate_max_mpps: float
    total_ingress_mpps: float
    ingress_bandwidth_gbps: float
    cve_reference: str
    layers: list[LayerMitigationResult]
    xdp_vs_iptables_capacity_ratio: float


_VECTOR_SPECS: dict[AttackVector, dict[str, object]] = {
    "syn_flood": {
        "packet_bytes": 64,
        "cve": "TCP SYN Flood (RFC 4987 — Stateless Half-Open Exhaustion)",
        "xdp_ns": 14.0,
        "xdp_core_mpps": 18.5,
        "tc_ns": 145.0,
        "tc_core_mpps": 3.2,
        "ipt_ns": 680.0,
        "ipt_base_mpps": 0.46,
        "usr_ns": 4200.0,
        "usr_base_mpps": 0.085,
    },
    "http2_rapid_reset": {
        "packet_bytes": 128,
        "cve": "CVE-2023-44487 (HTTP/2 RST_STREAM Rapid Reset Zero-Day)",
        "xdp_ns": 19.5,
        "xdp_core_mpps": 14.0,
        "tc_ns": 185.0,
        "tc_core_mpps": 2.4,
        "ipt_ns": 820.0,
        "ipt_base_mpps": 0.36,
        "usr_ns": 6800.0,
        "usr_base_mpps": 0.042,
    },
    "udp_amplification": {
        "packet_bytes": 512,
        "cve": "UDP Reflection / Amplification Volumetric Flood",
        "xdp_ns": 15.0,
        "xdp_core_mpps": 17.5,
        "tc_ns": 155.0,
        "tc_core_mpps": 3.0,
        "ipt_ns": 710.0,
        "ipt_base_mpps": 0.44,
        "usr_ns": 4500.0,
        "usr_base_mpps": 0.075,
    },
}


def simulate_xdp_ddos(req: XdpDdosRequest) -> XdpDdosResponse:
    spec = _VECTOR_SPECS[req.attack_vector]
    pkt_bytes = int(spec["packet_bytes"])  # type: ignore[arg-type]
    cve_ref = str(spec["cve"])

    # Ethernet framing overhead: 8B preamble/SFD + 12B IFG = 20 bytes on wire
    wire_bits_per_pkt = (pkt_bytes + 20) * 8
    wire_rate_max_mpps = (req.nic_speed_gbps * 1e9) / wire_bits_per_pkt / 1e6
    total_ingress_mpps = req.attack_pps_millions + req.legitimate_pps_millions
    ingress_bw_gbps = (total_ingress_mpps * 1e6 * wire_bits_per_pkt) / 1e9

    # RSS scales nearly linearly for lock-free per-CPU XDP & TC eBPF maps
    rss_scaling = req.cpu_cores * 0.88
    # Netfilter conntrack global spinlock scales sub-linearly (~cores^0.42 => ~1.47 Mpps at 16 cores)
    conntrack_scaling = req.cpu_cores ** 0.42
    # Userspace epoll/accept socket contention scales at ~cores^0.55
    userspace_scaling = req.cpu_cores ** 0.55

    layer_defs: list[tuple[MitigationLayer, str, str, bool, float, float, float]] = [
        (
            "xdp_native",
            "XDP Native Driver (XDP_DROP)",
            "NIC DMA rx_ring (Pre-sk_buff)",
            False,
            float(spec["xdp_ns"]),  # type: ignore[arg-type]
            min(wire_rate_max_mpps, float(spec["xdp_core_mpps"]) * rss_scaling),  # type: ignore[arg-type]
            0.0,  # Zero Pod CPU leakage when XDP drops at NIC driver
        ),
        (
            "tc_ebpf",
            "TC Ingress eBPF (cls_bpf)",
            "Kernel netif_receive_skb (Post-sk_buff)",
            True,
            float(spec["tc_ns"]),  # type: ignore[arg-type]
            min(wire_rate_max_mpps, float(spec["tc_core_mpps"]) * rss_scaling),  # type: ignore[arg-type]
            0.22,
        ),
        (
            "iptables_raw",
            "iptables / Netfilter (PREROUTING)",
            "NF_INET_PRE_ROUTING + nf_conntrack",
            True,
            float(spec["ipt_ns"]),  # type: ignore[arg-type]
            float(spec["ipt_base_mpps"]) * conntrack_scaling,  # type: ignore[arg-type]
            0.78,
        ),
        (
            "userspace_envoy",
            "Userspace L7 Proxy (Envoy Sidecar)",
            "Userspace Socket / HTTP2 Worker Pool",
            True,
            float(spec["usr_ns"]),  # type: ignore[arg-type]
            float(spec["usr_base_mpps"]) * userspace_scaling,  # type: ignore[arg-type]
            1.0,
        ),
    ]

    results: list[LayerMitigationResult] = []
    xdp_cap = 1.0
    ipt_cap = 1.0

    for layer, label, hook, skb_alloc, ns_pkt, cap_mpps, pod_leak_factor in layer_defs:
        if layer == "xdp_native":
            xdp_cap = cap_mpps
        elif layer == "iptables_raw":
            ipt_cap = cap_mpps

        load_ratio = total_ingress_mpps / max(cap_mpps, 0.001)

        if load_ratio <= 0.85:
            status: Literal["NOMINAL", "DEGRADED", "COLLAPSED"] = "NOMINAL"
            dropped_attack = req.attack_pps_millions
            leaked_attack = 0.0
            legit_fwd = req.legitimate_pps_millions
            rx_cpu_pct = min(98.0, load_ratio * 82.0)
            pod_cpu_pct = (
                0.0
                if layer == "xdp_native"
                else min(100.0, (req.attack_pps_millions / max(cap_mpps, 0.001)) * 35.0 * pod_leak_factor)
            )
            verdict = (
                "XDP_DROP in NIC driver ring before sk_buff allocation; Pod cgroups untouched (0% saturation)."
                if layer == "xdp_native"
                else "Traffic mitigated within capacity; kernel sk_buff slab churn remains bounded."
            )
        elif load_ratio <= 1.15:
            status = "DEGRADED"
            drop_eff = max(0.65, 1.0 - (load_ratio - 0.85) * 0.9)
            dropped_attack = req.attack_pps_millions * drop_eff
            leaked_attack = req.attack_pps_millions - dropped_attack
            legit_delivery = max(0.45, 1.0 - (load_ratio - 0.85) * 1.4)
            legit_fwd = req.legitimate_pps_millions * legit_delivery
            rx_cpu_pct = min(99.5, 82.0 + (load_ratio - 0.85) * 58.0)
            pod_cpu_pct = (
                0.0
                if layer == "xdp_native"
                else min(100.0, 28.0 + (load_ratio - 0.85) * 180.0 * pod_leak_factor)
            )
            verdict = "ksoftirqd approaching saturation; RX ring tail-drops impacting legitimate flows."
        else:
            status = "COLLAPSED"
            # Overload livelock: interrupt storm collapses useful throughput
            overload_penalty = min(0.96, 1.0 - (1.0 / (load_ratio ** 1.15)))
            handled_attack = min(req.attack_pps_millions, cap_mpps * 0.55)
            dropped_attack = handled_attack
            leaked_attack = max(0.0, req.attack_pps_millions - dropped_attack)
            legit_delivery = max(0.015, (1.0 - overload_penalty) * 0.45)
            legit_fwd = req.legitimate_pps_millions * legit_delivery
            rx_cpu_pct = 100.0
            pod_cpu_pct = (
                min(18.0, (load_ratio - 1.0) * 10.0)
                if layer == "xdp_native"
                else min(100.0, 88.0 + min(12.0, load_ratio * 1.2) * pod_leak_factor)
            )
            if layer == "iptables_raw":
                verdict = "COLLAPSED: nf_conntrack table exhausted & sk_buff OOM; ksoftirqd livelock at 100% CPU."
            elif layer == "userspace_envoy":
                verdict = "COLLAPSED: Envoy worker epoll & HTTP/2 stream reset storm exhausted pod CPU & FDs."
            else:
                verdict = "COLLAPSED: NIC wire-rate / softirq budget exceeded; rx_missed_errors spiking."

        legit_pct = (legit_fwd / max(req.legitimate_pps_millions, 1e-6)) * 100.0

        results.append(
            LayerMitigationResult(
                layer=layer,
                label=label,
                hook_point=hook,
                sk_buff_allocated=skb_alloc,
                ns_per_packet=_r(ns_pkt, 2),
                collapse_threshold_mpps=_r(cap_mpps, 2),
                dropped_attack_mpps=_r(dropped_attack, 2),
                leaked_attack_mpps=_r(leaked_attack, 2),
                legitimate_forwarded_mpps=_r(legit_fwd, 3),
                legitimate_delivery_pct=_r(legit_pct, 2),
                nic_rx_cpu_pct=_r(rx_cpu_pct, 1),
                pod_cpu_saturation_pct=_r(pod_cpu_pct, 1),
                status=status,
                kernel_verdict=verdict,
            )
        )

    return XdpDdosResponse(
        request=req,
        packet_size_bytes=pkt_bytes,
        wire_rate_max_mpps=_r(wire_rate_max_mpps, 2),
        total_ingress_mpps=_r(total_ingress_mpps, 2),
        ingress_bandwidth_gbps=_r(ingress_bw_gbps, 2),
        cve_reference=cve_ref,
        layers=results,
        xdp_vs_iptables_capacity_ratio=_r(xdp_cap / max(ipt_cap, 0.001), 2),
    )


# ---------------------------------------------------------------------------
# 3. Static eBPF Bytecode Verifier Simulator
# ---------------------------------------------------------------------------


class VerifierCheckRequest(BaseModel):
    program_name: str = Field(default="xdp_syn_shield.bpf.c", min_length=1, max_length=120)
    source_code: str = Field(min_length=10, max_length=24000)


class VerifierViolation(BaseModel):
    code: str
    severity: Literal["ERROR", "WARNING"]
    line: int
    register_state: str
    message: str


class VerifierTraceStep(BaseModel):
    insn_idx: int
    bytecode: str
    register_annotation: str
    status: Literal["OK", "FAIL"]


class VerifierCheckResponse(BaseModel):
    program_name: str
    verdict: Literal["PASS", "REJECT"]
    program_section: str
    stack_bytes_used: int
    max_stack_bytes: int
    estimated_insns: int
    max_insns_limit: int
    helpers_used: list[str]
    violations: list[VerifierViolation]
    register_trace: list[VerifierTraceStep]
    summary: str


EBPF_PROGRAM_PRESETS: dict[str, dict[str, str]] = {
    "xdp_syn_drop_safe": {
        "name": "xdp_syn_shield.bpf.c",
        "title": "SAFE // XDP SYN-Flood Dropper (Pre-sk_buff)",
        "code": """#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_syn_drop_filter(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 key_ip = 0;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    key_ip = iph->saddr;
    __u64 *drop_cnt = bpf_map_lookup_elem(&syn_blocklist, &key_ip);
    if (!drop_cnt)
        return XDP_PASS;

    __sync_fetch_and_add(drop_cnt, 1);
    return XDP_DROP;
}
char _license[] SEC("license") = "Dual BSD/GPL";""",
    },
    "sk_msg_sockmap_safe": {
        "name": "cilium_sockmap_fastpath.bpf.c",
        "title": "SAFE // Cilium Sockmap Zero-Copy Redirect",
        "code": """#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("sk_msg")
int cilium_sk_msg_redirect(struct sk_msg_md *msg) {
    __u32 peer_key = msg->remote_ip4;
    __u64 *policy = bpf_map_lookup_elem(&cilium_policy_map, &peer_key);
    if (policy == NULL)
        return SK_PASS;

    if (*policy == 0)
        return SK_DROP;

    return bpf_msg_redirect_hash(msg, &sock_ops_map, &peer_key, BPF_F_INGRESS);
}
char _license[] SEC("license") = "Dual BSD/GPL";""",
    },
    "null_deref_bug": {
        "name": "unsafe_null_deref.bpf.c",
        "title": "REJECT // Missing Map Lookup NULL Check",
        "code": """#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_missing_null_guard(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = 0x0a000001;
    __u64 *counter = bpf_map_lookup_elem(&flow_stats_map, &src_ip);
    /* BUG: Dereferencing PTR_TO_MAP_VALUE_OR_NULL without NULL guard */
    *counter += 1;
    return XDP_DROP;
}""",
    },
    "stack_overflow_640b": {
        "name": "unsafe_stack_640b.bpf.c",
        "title": "REJECT // Stack Frame > 512B Overflow",
        "code": """#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_stack_overflow(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    /* BUG: 640-byte stack buffer violates MAX_BPF_STACK (512 bytes) */
    __u8 packet_scratch[640];
    __u64 ts = bpf_ktime_get_ns();

    if (data + 14 > data_end)
        return XDP_PASS;

    packet_scratch[0] = (__u8)(ts & 0xff);
    return XDP_PASS;
}""",
    },
    "unbounded_loop_bug": {
        "name": "unsafe_unbounded_loop.bpf.c",
        "title": "REJECT // Unbounded Loop (Non-DAG)",
        "code": """#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_unbounded_parser(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u8 *cursor = data;

    if (data + 14 > data_end)
        return XDP_PASS;

    /* BUG: Unbounded while loop creates verifier back-edge without bpf_loop */
    while (cursor < (__u8 *)data_end) {
        if (*cursor == 0x50)
            return XDP_DROP;
        cursor++;
    }
    return XDP_PASS;
}""",
    },
}


def _strip_comments(code: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), code, flags=re.S)
    return re.sub(r"//[^\n]*", "", no_block)


def verify_ebpf_program(req: VerifierCheckRequest) -> VerifierCheckResponse:
    raw = req.source_code
    clean = _strip_comments(raw)
    lines = clean.splitlines()

    violations: list[VerifierViolation] = []
    trace: list[VerifierTraceStep] = []

    # Detect SEC("...")
    sec_match = re.search(r'SEC\(\s*"([^"]+)"\s*\)', clean)
    section = sec_match.group(1) if sec_match else "unknown"
    if not sec_match:
        violations.append(
            VerifierViolation(
                code="BPF_NO_SEC",
                severity="WARNING",
                line=1,
                register_state="R1=ctx(off=0)",
                message='Missing SEC("xdp"|"sk_msg"|"tc") ELF program section attribute.',
            )
        )

    trace.append(
        VerifierTraceStep(
            insn_idx=0,
            bytecode=f'func#{section}: entry (ctx_type={section})',
            register_annotation="R1=ctx(id=0,off=0,imm=0) R10=fp0",
            status="OK",
        )
    )

    # 1. Helper allowlist & forbidden unsafe calls
    helper_calls = sorted(set(re.findall(r"\b(bpf_[a-zA-Z0-9_]+)\s*\(", clean)))
    for h in helper_calls:
        if h not in ALLOWED_BPF_HELPERS:
            line_no = _find_line(lines, h)
            violations.append(
                VerifierViolation(
                    code="BPF_UNKNOWN_HELPER",
                    severity="ERROR",
                    line=line_no,
                    register_state="R0=inv(id=0)",
                    message=f"Helper '{h}' is not in kernel BPF_FUNC allowlist for SEC(\"{section}\").",
                )
            )
            trace.append(
                VerifierTraceStep(
                    insn_idx=len(trace) * 4,
                    bytecode=f"(85) call {h}#-1",
                    register_annotation=f"REJECT: unknown/disallowed helper {h}",
                    status="FAIL",
                )
            )

    for bad in FORBIDDEN_UNSAFE_CALLS:
        if re.search(rf"\b{re.escape(bad)}\s*\(", clean):
            line_no = _find_line(lines, bad)
            violations.append(
                VerifierViolation(
                    code="BPF_UNSAFE_CALL",
                    severity="ERROR",
                    line=line_no,
                    register_state="R1=inv(id=0)",
                    message=f"Call to non-BPF/unsafe function '{bad}()' forbidden in kernel eBPF sandbox.",
                )
            )
            trace.append(
                VerifierTraceStep(
                    insn_idx=len(trace) * 4,
                    bytecode=f"(85) call {bad}",
                    register_annotation=f"REJECT: illegal call to {bad}",
                    status="FAIL",
                )
            )

    # 2. Stack usage calculation (MAX_BPF_STACK = 512 bytes)
    stack_bytes = 24  # baseline saved registers / frame spill
    array_pattern = re.compile(
        r"\b(char|__u8|u8|uint8_t|__s8|short|__u16|u16|uint16_t|__be16|int|__u32|u32|uint32_t|__be32|long|__u64|u64|uint64_t)\s+([a-zA-Z_]\w*)\s*\[\s*(\d+)\s*\]"
    )
    max_array_line = 1
    for idx, line in enumerate(lines, start=1):
        for m in array_pattern.finditer(line):
            ctype, varname, count_s = m.group(1), m.group(2), m.group(3)
            elem_size = C_TYPE_SIZES.get(ctype, 4)
            alloc = elem_size * int(count_s)
            stack_bytes += alloc
            max_array_line = idx
            trace.append(
                VerifierTraceStep(
                    insn_idx=len(trace) * 3,
                    bytecode=f"(bf) r6 = r10; r6 -= {stack_bytes} ; {varname}[{count_s}]",
                    register_annotation=f"R6=fp-{stack_bytes} (stack_depth={stack_bytes}B/{MAX_BPF_STACK_BYTES}B)",
                    status="FAIL" if stack_bytes > MAX_BPF_STACK_BYTES else "OK",
                )
            )

    # Scalar locals estimate
    scalar_matches = re.findall(
        r"\b(__u64|u64|uint64_t|__u32|u32|uint32_t|__u16|u16|__u8|u8|int|long)\s+[a-zA-Z_]\w*\s*[=;]",
        clean,
    )
    stack_bytes += min(64, len(scalar_matches) * 8)

    if stack_bytes > MAX_BPF_STACK_BYTES:
        violations.append(
            VerifierViolation(
                code="BPF_STACK_OVERFLOW",
                severity="ERROR",
                line=max_array_line,
                register_state=f"R10=fp0 fp-{stack_bytes}",
                message=f"Combined stack depth {stack_bytes} bytes exceeds MAX_BPF_STACK ({MAX_BPF_STACK_BYTES} bytes).",
            )
        )

    # 3. Packet bounds check (PTR_TO_PACKET vs data_end)
    touches_packet = ("ctx->data" in clean) and bool(
        re.search(r"(eth->|iph->|tcph->|udph->|\*cursor|data\s*\+)", clean)
    )
    if touches_packet:
        trace.append(
            VerifierTraceStep(
                insn_idx=len(trace) * 3 + 1,
                bytecode="(61) r2 = *(u32 *)(r1 +0) ; r3 = *(u32 *)(r1 +4)",
                register_annotation="R2_w=pkt(id=0,off=0,r=0) R3_w=pkt_end(id=0,off=0)",
                status="OK",
            )
        )
        has_bounds_check = bool(
            re.search(r"data_end", clean)
            and re.search(r"(>|>=|<|<=)\s*data_end|data_end\s*(<|<=|>|>=)", clean)
        )
        if not has_bounds_check:
            line_no = _find_line(lines, "ctx->data")
            violations.append(
                VerifierViolation(
                    code="BPF_PKT_OOB",
                    severity="ERROR",
                    line=line_no,
                    register_state="R2=pkt(id=0,off=0,r=0)",
                    message="Packet pointer dereference without dominating 'data_end' bounds check (invalid access to packet, r=0).",
                )
            )
            trace.append(
                VerifierTraceStep(
                    insn_idx=len(trace) * 3 + 2,
                    bytecode="(71) r4 = *(u8 *)(r2 +0)",
                    register_annotation="REJECT: invalid access to packet, off=0 size=1, R2(r=0) outside packet",
                    status="FAIL",
                )
            )
        else:
            trace.append(
                VerifierTraceStep(
                    insn_idx=len(trace) * 3 + 2,
                    bytecode="(2d) if r4 > r3 goto pc+drop_pass",
                    register_annotation="R2=pkt(id=0,off=0,r=34) ; packet bounds proved safe",
                    status="OK",
                )
            )

    # 4. Map lookup NULL check (PTR_TO_MAP_VALUE_OR_NULL)
    map_assigns = list(
        re.finditer(
            r"([a-zA-Z_]\w*)\s*=\s*bpf_map_lookup_elem\s*\([^;]*\)",
            clean,
        )
    )
    for m in map_assigns:
        var = m.group(1)
        pos_after = m.end()
        tail = clean[pos_after:]
        line_no = clean[: m.start()].count("\n") + 1

        trace.append(
            VerifierTraceStep(
                insn_idx=len(trace) * 3 + 3,
                bytecode=f"(85) call bpf_map_lookup_elem#1 ; {var}",
                register_annotation=f"R0_w=map_value_or_null(id=1,off=0,ks=4,vs=8)",
                status="OK",
            )
        )

        # Check if var is dereferenced anywhere after lookup
        deref_pattern = re.compile(
            rf"(\*\s*{re.escape(var)}\b|\b{re.escape(var)}\s*->|\b{re.escape(var)}\s*\[|__sync_fetch_and_add\s*\(\s*{re.escape(var)}\b)"
        )
        deref_m = deref_pattern.search(tail)
        if deref_m:
            before_deref = tail[: deref_m.start()]
            null_guard_pattern = re.compile(
                rf"if\s*\(\s*!\s*{re.escape(var)}\b|if\s*\(\s*{re.escape(var)}\s*\)|if\s*\(\s*{re.escape(var)}\s*==\s*(NULL|0)\b|if\s*\(\s*{re.escape(var)}\s*!=\s*(NULL|0)\b|if\s*\(\s*(NULL|0)\s*[!=]=\s*{re.escape(var)}\b"
            )
            if not null_guard_pattern.search(before_deref):
                deref_line = line_no + before_deref.count("\n")
                violations.append(
                    VerifierViolation(
                        code="BPF_MAP_NULL_DEREF",
                        severity="ERROR",
                        line=deref_line,
                        register_state="R0=map_value_or_null(id=1,off=0)",
                        message=f"R0 invalid mem access 'map_value_or_null': pointer '{var}' dereferenced without NULL check.",
                    )
                )
                trace.append(
                    VerifierTraceStep(
                        insn_idx=len(trace) * 3 + 4,
                        bytecode=f"(79) r5 = *(u64 *)(r0 +0) ; deref {var}",
                        register_annotation="REJECT: R0 invalid mem access 'map_value_or_null'",
                        status="FAIL",
                    )
                )
            else:
                trace.append(
                    VerifierTraceStep(
                        insn_idx=len(trace) * 3 + 4,
                        bytecode=f"(15) if r0 == 0x0 goto pc+exit ; null guard on {var}",
                        register_annotation="R0=map_value(id=0,off=0,ks=4,vs=8) ; non-null proved",
                        status="OK",
                    )
                )

    # 5. Unbounded loop / DAG termination invariant
    has_unroll = "#pragma unroll" in raw
    has_bpf_loop = "bpf_loop(" in clean

    # Detect while loops
    for m in re.finditer(r"\bwhile\s*\(([^)]*)\)", clean):
        cond = m.group(1).strip()
        line_no = clean[: m.start()].count("\n") + 1
        if not has_unroll:
            violations.append(
                VerifierViolation(
                    code="BPF_UNBOUNDED_LOOP",
                    severity="ERROR",
                    line=line_no,
                    register_state="pc_back_edge -> loop_header",
                    message=f"Unbounded loop 'while ({cond})' creates verifier back-edge; use bpf_loop() or statically bounded #pragma unroll.",
                )
            )
            trace.append(
                VerifierTraceStep(
                    insn_idx=len(trace) * 3 + 5,
                    bytecode=f"(05) goto pc-6 ; back-edge while({cond})",
                    register_annotation="REJECT: back-edge from insn violates bounded loop DAG invariant",
                    status="FAIL",
                )
            )

    # Detect for loops without static numeric upper bound
    for m in re.finditer(r"\bfor\s*\(([^;]*);([^;]*);([^)]*)\)", clean):
        cond = m.group(2).strip()
        line_no = clean[: m.start()].count("\n") + 1
        has_static_bound = bool(re.search(r"(<|<=)\s*\d+", cond))
        if (cond == "" or not has_static_bound) and not has_unroll and not has_bpf_loop:
            violations.append(
                VerifierViolation(
                    code="BPF_UNBOUNDED_LOOP",
                    severity="ERROR",
                    line=line_no,
                    register_state="pc_back_edge -> for_header",
                    message=f"Unbounded 'for (; {cond};)' loop without static compile-time upper bound or bpf_loop().",
                )
            )
            trace.append(
                VerifierTraceStep(
                    insn_idx=len(trace) * 3 + 5,
                    bytecode=f"(05) goto pc-8 ; back-edge for({cond})",
                    register_annotation="REJECT: unbounded loop cannot prove termination",
                    status="FAIL",
                )
            )

    # 6. Instruction complexity estimation
    non_empty_lines = [ln for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    estimated_insns = max(12, len(non_empty_lines) * 4 + len(helper_calls) * 6)

    has_error = any(v.severity == "ERROR" for v in violations)
    verdict: Literal["PASS", "REJECT"] = "REJECT" if has_error else "PASS"

    if verdict == "PASS":
        trace.append(
            VerifierTraceStep(
                insn_idx=estimated_insns,
                bytecode="(95) exit",
                register_annotation=f"VERIFIED: processed {estimated_insns} insns (limit {MAX_BPF_INSNS_LIMIT}), stack {stack_bytes}/{MAX_BPF_STACK_BYTES}B",
                status="OK",
            )
        )
        summary = (
            f"VERIFIER PASS: Safe for kernel JIT load into SEC(\"{section}\"). "
            f"{estimated_insns} BPF insns, {stack_bytes}B/{MAX_BPF_STACK_BYTES}B stack, 0 memory/loop violations."
        )
    else:
        err_codes = ", ".join(v.code for v in violations if v.severity == "ERROR")
        summary = (
            f"VERIFIER REJECT: Program blocked from kernel load ({err_codes}). "
            f"Fix all ERROR diagnostics before bpf(BPF_PROG_LOAD)."
        )

    return VerifierCheckResponse(
        program_name=req.program_name,
        verdict=verdict,
        program_section=section,
        stack_bytes_used=stack_bytes,
        max_stack_bytes=MAX_BPF_STACK_BYTES,
        estimated_insns=estimated_insns,
        max_insns_limit=MAX_BPF_INSNS_LIMIT,
        helpers_used=helper_calls,
        violations=violations,
        register_trace=trace,
        summary=summary,
    )


def _find_line(lines: list[str], needle: str) -> int:
    for idx, ln in enumerate(lines, start=1):
        if needle in ln:
            return idx
    return 1


# ---------------------------------------------------------------------------
# 4. CPU Ring-Buffer Profiler & Flamegraph Data Generator
# ---------------------------------------------------------------------------


class FlamegraphRequest(BaseModel):
    mode: MeshMode = Field(default="ebpf_sockmap")
    attack_pps_millions: float = Field(default=25.0, ge=0.0, le=40.0)
    workload_rps: int = Field(default=50000, ge=1000, le=500000)


class FlamegraphSpan(BaseModel):
    id: str
    parent_id: str | None
    symbol: str
    layer: Literal["hardware_nic", "kernel_xdp", "kernel_net", "bpf_prog", "userspace_proxy", "app_runtime"]
    depth: int
    start_pct: float
    width_pct: float
    samples: int
    description: str


class FlamegraphResponse(BaseModel):
    request: FlamegraphRequest
    total_samples: int
    sampling_hz: int
    app_useful_cpu_pct: float
    kernel_network_cpu_pct: float
    proxy_overhead_cpu_pct: float
    xdp_filter_cpu_pct: float
    spans: list[FlamegraphSpan]


def generate_flamegraph(req: FlamegraphRequest) -> FlamegraphResponse:
    total_samples = 10_000
    attack_norm = req.attack_pps_millions / 40.0  # 0.0 .. 1.0
    rps_norm = req.workload_rps / 500_000.0

    spans: list[FlamegraphSpan] = []

    def add(
        span_id: str,
        parent: str | None,
        symbol: str,
        layer: Literal["hardware_nic", "kernel_xdp", "kernel_net", "bpf_prog", "userspace_proxy", "app_runtime"],
        depth: int,
        start: float,
        width: float,
        desc: str,
    ) -> None:
        w = max(0.0, _r(width, 2))
        s = _r(start, 2)
        spans.append(
            FlamegraphSpan(
                id=span_id,
                parent_id=parent,
                symbol=symbol,
                layer=layer,
                depth=depth,
                start_pct=s,
                width_pct=w,
                samples=int(round(total_samples * (w / 100.0))),
                description=desc,
            )
        )

    add(
        "root",
        None,
        "all_cpu_samples (BPF_MAP_TYPE_RINGBUF @ 99Hz)",
        "hardware_nic",
        0,
        0.0,
        100.0,
        "Aggregate kernel + userspace stack traces sampled via perf_event ring buffer",
    )

    if req.mode == "ebpf_sockmap":
        xdp_pct = _r(4.5 + attack_norm * 12.5, 2)
        sockmap_pct = _r(7.5 + rps_norm * 4.5, 2)
        kernel_misc_pct = _r(5.0 + rps_norm * 2.5, 2)
        app_pct = _r(100.0 - xdp_pct - sockmap_pct - kernel_misc_pct, 2)

        # Branch 1: XDP NIC Driver Hook
        c = 0.0
        add("xdp_napi", "root", "mlx5e_napi_poll", "hardware_nic", 1, c, xdp_pct, "100GbE NIC NAPI RX ring poll")
        add(
            "xdp_prog",
            "xdp_napi",
            "xdp_do_redirect / xdp_syn_drop_filter",
            "kernel_xdp",
            2,
            c,
            xdp_pct * 0.84,
            "JIT-compiled XDP_DROP at driver ring before sk_buff allocation",
        )
        add(
            "xdp_lpm",
            "xdp_prog",
            "bpf_map_lookup_elem (percpu_hash)",
            "bpf_prog",
            3,
            c,
            xdp_pct * 0.56,
            "Lock-free per-CPU BPF hash map lookup for SYN blocklist",
        )
        c += xdp_pct

        # Branch 2: Cilium eBPF Sockmap Fastpath
        add(
            "bpf_sock",
            "root",
            "tcp_bpf_sendmsg",
            "kernel_net",
            1,
            c,
            sockmap_pct,
            "Kernel socket sendmsg intercepted by Cilium Sockmap",
        )
        add(
            "sk_msg",
            "bpf_sock",
            "cilium_sk_msg_redirect",
            "bpf_prog",
            2,
            c,
            sockmap_pct * 0.78,
            "BPF_PROG_TYPE_SK_MSG zero-copy redirect bypassing TCP/IP stack",
        )
        add(
            "wg_kcrypto",
            "sk_msg",
            "wg_packet_encrypt_worker (kernel AEAD)",
            "kernel_xdp",
            3,
            c,
            sockmap_pct * 0.42,
            "In-kernel ChaCha20-Poly1305 mTLS/WireGuard node encryption",
        )
        c += sockmap_pct

        # Branch 3: Minimal Kernel Scheduler / Syscall
        add(
            "kern_sched",
            "root",
            "__x64_sys_epoll_wait / schedule",
            "kernel_net",
            1,
            c,
            kernel_misc_pct,
            "Lightweight epoll wakeups & scheduler tick",
        )
        c += kernel_misc_pct

        # Branch 4: Useful K8s Application Workload
        add(
            "k8s_app",
            "root",
            "k8s_app_handler",
            "app_runtime",
            1,
            c,
            app_pct,
            "Production business logic executing unstarved in Kubernetes Pod",
        )
        add(
            "app_rpc",
            "k8s_app",
            "grpc_service_dispatch",
            "app_runtime",
            2,
            c,
            app_pct * 0.62,
            "gRPC request deserialization & service execution",
        )
        add(
            "app_db",
            "k8s_app",
            "pg_wire_query_exec",
            "app_runtime",
            2,
            c + app_pct * 0.62,
            app_pct * 0.34,
            "Database query pooling & serialization",
        )

        return FlamegraphResponse(
            request=req,
            total_samples=total_samples,
            sampling_hz=99,
            app_useful_cpu_pct=app_pct,
            kernel_network_cpu_pct=_r(sockmap_pct + kernel_misc_pct, 2),
            proxy_overhead_cpu_pct=0.0,
            xdp_filter_cpu_pct=xdp_pct,
            spans=spans,
        )

    # istio_sidecar mode: heavy netfilter/iptables + sk_buff + Envoy userspace proxy
    kern_net_pct = _r(26.0 + attack_norm * 34.0, 2)
    proxy_pct = _r(min(38.0, 24.0 + rps_norm * 10.0 + attack_norm * 8.0), 2)
    app_pct = _r(max(6.0, 100.0 - kern_net_pct - proxy_pct), 2)
    # Normalize exact 100%
    remainder = _r(100.0 - kern_net_pct - proxy_pct - app_pct, 2)
    kern_net_pct = _r(kern_net_pct + remainder, 2)

    c = 0.0
    # Branch 1: Kernel SoftIRQ / iptables / sk_buff / tcp_v4_rcv storm
    add(
        "softirq",
        "root",
        "ksoftirqd / net_rx_action",
        "kernel_net",
        1,
        c,
        kern_net_pct,
        "SoftIRQ packet processing storm with full sk_buff allocation",
    )
    alloc_w = kern_net_pct * 0.32
    ipt_w = kern_net_pct * 0.40
    tcp_w = kern_net_pct - alloc_w - ipt_w
    add(
        "alloc_skb",
        "softirq",
        "__alloc_skb / kmem_cache_alloc",
        "kernel_net",
        2,
        c,
        alloc_w,
        "Per-packet sk_buff kernel slab allocation thrashing L3 cache",
    )
    add(
        "ipt_table",
        "softirq",
        "ipt_do_table / nf_conntrack_in",
        "kernel_net",
        2,
        c + alloc_w,
        ipt_w,
        "O(N) iptables rule walk & nf_conntrack global spinlock contention",
    )
    add(
        "tcp_v4",
        "softirq",
        "tcp_v4_rcv (loopback x2)",
        "kernel_net",
        2,
        c + alloc_w + ipt_w,
        tcp_w,
        "Redundant TCP/IP stack traversals between app and sidecar",
    )
    add(
        "spinlock",
        "ipt_table",
        "native_queued_spin_lock_slowpath",
        "kernel_net",
        3,
        c + alloc_w,
        ipt_w * 0.68,
        "Multi-core lock contention inside nf_conntrack hash buckets",
    )
    c += kern_net_pct

    # Branch 2: Envoy Userspace Sidecar Proxy
    add(
        "envoy_root",
        "root",
        "envoy_worker_event_loop",
        "userspace_proxy",
        1,
        c,
        proxy_pct,
        "Userspace Istio Envoy sidecar proxy consuming pod vCPU",
    )
    h2_w = proxy_pct * 0.56
    tls_w = proxy_pct - h2_w
    add(
        "envoy_h2",
        "envoy_root",
        "envoy_http2_parse (nghttp2)",
        "userspace_proxy",
        2,
        c,
        h2_w,
        "L7 HTTP/2 frame reassembly, header HPACK & rapid reset pressure",
    )
    add(
        "envoy_tls",
        "envoy_root",
        "boringssl_tls_handshake / copy_to_user",
        "userspace_proxy",
        2,
        c + h2_w,
        tls_w,
        "Double userspace mTLS termination & socket buffer copies",
    )
    c += proxy_pct

    # Branch 3: Starved K8s Application Workload
    add(
        "k8s_app",
        "root",
        "k8s_app_handler",
        "app_runtime",
        1,
        c,
        app_pct,
        "Application business logic starved by sidecar & softirq CPU tax",
    )
    add(
        "app_rpc",
        "k8s_app",
        "grpc_service_dispatch",
        "app_runtime",
        2,
        c,
        app_pct * 0.72,
        "Application RPC handler waiting on CPU CFS quota",
    )

    return FlamegraphResponse(
        request=req,
        total_samples=total_samples,
        sampling_hz=99,
        app_useful_cpu_pct=app_pct,
        kernel_network_cpu_pct=kern_net_pct,
        proxy_overhead_cpu_pct=proxy_pct,
        xdp_filter_cpu_pct=0.0,
        spans=spans,
    )
