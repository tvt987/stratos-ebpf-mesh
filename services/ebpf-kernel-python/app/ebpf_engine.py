"""Deterministic Linux Kernel eBPF, XDP, Sockmap & Verifier Simulation Engine.

Models real Linux kernel networking physics:
1. Cilium eBPF Sockmap (BPF_PROG_TYPE_SK_MSG / BPF_MAP_TYPE_SOCKHASH) vs Istio Envoy Sidecar (iptables REDIRECT)
2. XDP (XDP_DROP at NIC driver rx_ring) vs TC eBPF vs iptables netfilter vs Userspace Envoy DDoS mitigation
3. Linux kernel eBPF Static Verifier invariants (MAX_BPF_STACK=512B, PTR_TO_MAP_VALUE_OR_NULL, packet data_end bounds,
   DAG bounded-loop termination, BPF helper allowlist, instruction complexity budget)
4. BPF_MAP_TYPE_RINGBUF 99Hz CPU Profiler & Flamegraph span generator
"""

from __future__ import annotations

import ipaddress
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
    nic_speed_gbps: Literal[10, 25, 40, 100, 400] = Field(default=100)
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


# ---------------------------------------------------------------------------
# 5. Tetragon Runtime Syscall Guard & Zero-Trust K8s Audit (v2.0)
# ---------------------------------------------------------------------------

SyscallType = Literal["execve", "openat", "tcp_connect", "ptrace"]
EnforcementMode = Literal["enforce_sigkill", "audit_only", "userspace_falco"]
TetragonVerdict = Literal["SIGKILL_BLOCKED", "AUDIT_ALERT_LEAKED", "USERSPACE_RACE_BREACH", "ALLOWED"]
KillChainStatus = Literal["EXECUTED", "INTERCEPTED", "TERMINATED", "BYPASSED", "BREACHED"]
KillChainDomain = Literal[
    "userspace_container",
    "kernel_syscall",
    "tetragon_ebpf",
    "kernel_enforcement",
    "userspace_agent",
]

SHELL_AND_ESCAPE_BINARIES: frozenset[str] = frozenset(
    {
        "/bin/sh",
        "/bin/bash",
        "/bin/ash",
        "/bin/dash",
        "/bin/zsh",
        "/usr/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/python3",
        "/usr/bin/curl",
        "/usr/bin/wget",
        "/usr/bin/nc",
        "/bin/nc",
        "/usr/bin/nsenter",
    }
)


class TetragonPolicyConfig(BaseModel):
    namespace: str = Field(default="prod-payments", min_length=1, max_length=63)
    pod_selector: str = Field(default="app=ledger-core", min_length=1, max_length=80)
    enforcement_mode: EnforcementMode = Field(default="enforce_sigkill")
    block_shell_spawn: bool = Field(default=True)
    block_sensitive_files: bool = Field(default=True)
    block_non_allowlisted_egress: bool = Field(default=True)
    block_ptrace: bool = Field(default=True)
    allowed_egress_cidrs: list[str] = Field(
        default_factory=lambda: ["10.96.0.0/12", "10.244.0.0/16"]
    )
    allowlisted_binaries: list[str] = Field(
        default_factory=lambda: ["/app/ledger-srv", "/usr/bin/grpc_health_probe"]
    )
    sensitive_paths: list[str] = Field(
        default_factory=lambda: [
            "/etc/shadow",
            "/etc/passwd",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/proc/1/mem",
        ]
    )


class TetragonSyscallEvent(BaseModel):
    scenario_id: str = Field(default="container_breakout_execve", min_length=1, max_length=80)
    syscall: SyscallType = Field(default="execve")
    pod_name: str = Field(default="ledger-core-7f8b9c-x4p2k", min_length=1, max_length=120)
    namespace: str = Field(default="prod-payments", min_length=1, max_length=63)
    parent_binary: str = Field(default="/app/ledger-srv", min_length=1, max_length=200)
    binary_path: str = Field(default="/bin/sh", min_length=1, max_length=200)
    target_resource: str = Field(default="/bin/sh -c 'id; cat /etc/shadow'", min_length=1, max_length=300)
    process_uid: int = Field(default=0, ge=0, le=65535)
    container_privileged: bool = Field(default=False)


class TetragonEvalRequest(BaseModel):
    policy: TetragonPolicyConfig = Field(default_factory=TetragonPolicyConfig)
    event: TetragonSyscallEvent = Field(default_factory=TetragonSyscallEvent)


class KillChainStage(BaseModel):
    stage_id: str
    label: str
    domain: KillChainDomain
    timestamp_us: float
    status: KillChainStatus
    detail: str


class TetragonEvalResponse(BaseModel):
    event: TetragonSyscallEvent
    policy: TetragonPolicyConfig
    verdict: TetragonVerdict
    matched_rule_id: str
    kernel_hook: str
    enforcement_action: Literal["Sigkill", "Post", "UserspaceKillDelayed", "Allow"]
    mitre_attack_id: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "INFO"]
    kernel_decision_us: float
    prevented_before_userspace_return: bool
    blast_radius_score: int
    kill_chain_timeline: list[KillChainStage]
    tracing_policy_yaml: str
    summary: str


class TetragonAuditScenarioSummary(BaseModel):
    scenario_id: str
    title: str
    syscall: SyscallType
    is_threat: bool
    verdict: TetragonVerdict
    mitre_attack_id: str
    prevented_before_userspace_return: bool
    kernel_decision_us: float
    blast_radius_score: int


class TetragonAuditSuiteResponse(BaseModel):
    policy: TetragonPolicyConfig
    total_probes: int
    threats_tested: int
    threats_blocked_in_kernel: int
    threats_leaked: int
    benign_allowed: int
    zero_trust_posture_score: int
    compliance_grade: Literal["HARDENED", "PARTIAL", "EXPOSED"]
    results: list[TetragonAuditScenarioSummary]
    tracing_policy_yaml: str


TETRAGON_ATTACK_PRESETS: dict[str, dict[str, object]] = {
    "container_breakout_execve": {
        "id": "container_breakout_execve",
        "title": "BREAKOUT // execve(/bin/sh) Shell Spawn",
        "is_threat": True,
        "event": {
            "scenario_id": "container_breakout_execve",
            "syscall": "execve",
            "pod_name": "ledger-core-7f8b9c-x4p2k",
            "namespace": "prod-payments",
            "parent_binary": "/app/ledger-srv",
            "binary_path": "/bin/sh",
            "target_resource": "/bin/sh -c 'nsenter --target 1 --mount --uts'",
            "process_uid": 0,
            "container_privileged": False,
        },
    },
    "etc_shadow_credential_read": {
        "id": "etc_shadow_credential_read",
        "title": "CREDENTIAL // openat(/etc/shadow) Read",
        "is_threat": True,
        "event": {
            "scenario_id": "etc_shadow_credential_read",
            "syscall": "openat",
            "pod_name": "ledger-core-7f8b9c-x4p2k",
            "namespace": "prod-payments",
            "parent_binary": "/app/ledger-srv",
            "binary_path": "/usr/bin/cat",
            "target_resource": "/etc/shadow",
            "process_uid": 0,
            "container_privileged": False,
        },
    },
    "reverse_shell_egress_cidr": {
        "id": "reverse_shell_egress_cidr",
        "title": "C2 EGRESS // connect(185.220.101.42:4444)",
        "is_threat": True,
        "event": {
            "scenario_id": "reverse_shell_egress_cidr",
            "syscall": "tcp_connect",
            "pod_name": "ledger-core-7f8b9c-x4p2k",
            "namespace": "prod-payments",
            "parent_binary": "/bin/sh",
            "binary_path": "/usr/bin/nc",
            "target_resource": "185.220.101.42:4444",
            "process_uid": 1000,
            "container_privileged": False,
        },
    },
    "ptrace_process_injection": {
        "id": "ptrace_process_injection",
        "title": "INJECTION // ptrace(PTRACE_ATTACH PID 1)",
        "is_threat": True,
        "event": {
            "scenario_id": "ptrace_process_injection",
            "syscall": "ptrace",
            "pod_name": "ledger-core-7f8b9c-x4p2k",
            "namespace": "prod-payments",
            "parent_binary": "/app/ledger-srv",
            "binary_path": "/tmp/.implant",
            "target_resource": "PTRACE_POKETEXT -> pid=1 (init)",
            "process_uid": 0,
            "container_privileged": True,
        },
    },
    "k8s_sa_token_exfil": {
        "id": "k8s_sa_token_exfil",
        "title": "K8S JWT // ServiceAccount Token Theft",
        "is_threat": True,
        "event": {
            "scenario_id": "k8s_sa_token_exfil",
            "syscall": "openat",
            "pod_name": "ledger-core-7f8b9c-x4p2k",
            "namespace": "prod-payments",
            "parent_binary": "/bin/sh",
            "binary_path": "/usr/bin/curl",
            "target_resource": "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "process_uid": 1000,
            "container_privileged": False,
        },
    },
    "benign_postgres_egress": {
        "id": "benign_postgres_egress",
        "title": "BENIGN // Allowlisted DB Egress (10.96.14.22:5432)",
        "is_threat": False,
        "event": {
            "scenario_id": "benign_postgres_egress",
            "syscall": "tcp_connect",
            "pod_name": "ledger-core-7f8b9c-x4p2k",
            "namespace": "prod-payments",
            "parent_binary": "/app/ledger-srv",
            "binary_path": "/app/ledger-srv",
            "target_resource": "10.96.14.22:5432",
            "process_uid": 10001,
            "container_privileged": False,
        },
    },
}


def _extract_ipv4(target: str) -> str | None:
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", target)
    if not m:
        return None
    candidate = m.group(1)
    try:
        ipaddress.IPv4Address(candidate)
        return candidate
    except ValueError:
        return None


def _ip_in_cidrs(ip_str: str, cidrs: list[str]) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            net = ipaddress.IPv4Network(cidr.strip(), strict=False)
            if addr in net:
                return True
        except ValueError:
            continue
    return False


def generate_tetragon_tracing_policy_yaml(policy: TetragonPolicyConfig) -> str:
    ns = re.sub(r"[^a-zA-Z0-9-]", "", policy.namespace) or "prod-payments"
    selector_parts = policy.pod_selector.split("=", 1)
    sel_key = re.sub(r"[^a-zA-Z0-9._/-]", "", selector_parts[0]) or "app"
    sel_val = (
        re.sub(r"[^a-zA-Z0-9._-]", "", selector_parts[1])
        if len(selector_parts) == 2
        else "ledger-core"
    )
    action = "Sigkill" if policy.enforcement_mode == "enforce_sigkill" else "Post"
    cidrs_yaml = "\n".join(f'            - "{c.strip()}"' for c in policy.allowed_egress_cidrs if c.strip())
    if not cidrs_yaml:
        cidrs_yaml = '            - "10.96.0.0/12"'
    paths_yaml = "\n".join(f'            - "{p.strip()}"' for p in policy.sensitive_paths if p.strip())
    if not paths_yaml:
        paths_yaml = '            - "/etc/shadow"'

    kprobe_blocks: list[str] = []

    if policy.block_shell_spawn:
        kprobe_blocks.append(
            f"""    - call: "__x64_sys_execve"
      syscall: true
      args:
        - index: 0
          type: "string"
      selectors:
        - matchNamespaces:
            - namespace: Pid
              operator: NotIn
              values: ["host_ns"]
          matchArgs:
            - index: 0
              operator: "Postfix"
              values: ["/sh", "/bash", "/ash", "/dash", "/nc", "/nsenter"]
          matchActions:
            - action: {action}"""
        )

    if policy.block_sensitive_files:
        kprobe_blocks.append(
            f"""    - call: "security_file_open"
      syscall: false
      args:
        - index: 0
          type: "file"
      selectors:
        - matchArgs:
            - index: 0
              operator: "Prefix"
              values:
{paths_yaml}
          matchActions:
            - action: {action}"""
        )

    if policy.block_non_allowlisted_egress:
        kprobe_blocks.append(
            f"""    - call: "tcp_connect"
      syscall: false
      args:
        - index: 0
          type: "sock"
      selectors:
        - matchArgs:
            - index: 0
              operator: "NotDAddr"
              values:
{cidrs_yaml}
          matchActions:
            - action: {action}"""
        )

    if policy.block_ptrace:
        kprobe_blocks.append(
            f"""    - call: "__x64_sys_ptrace"
      syscall: true
      args:
        - index: 0
          type: "int"
      selectors:
        - matchArgs:
            - index: 0
              operator: "NotEqual"
              values: ["0"]
          matchActions:
            - action: {action}"""
        )

    joined_kprobes = "\n".join(kprobe_blocks) if kprobe_blocks else "    []"

    return (
        f"apiVersion: cilium.io/v1alpha1\n"
        f"kind: TracingPolicyNamespaced\n"
        f"metadata:\n"
        f"  name: stratos-tetragon-zero-trust-guard\n"
        f"  namespace: {ns}\n"
        f"  annotations:\n"
        f'    stratos.ebpf/enforcement-mode: "{policy.enforcement_mode}"\n'
        f'    stratos.ebpf/kernel-action: "{action}"\n'
        f"spec:\n"
        f"  podSelector:\n"
        f"    matchLabels:\n"
        f"      {sel_key}: {sel_val}\n"
        f"  kprobes:\n"
        f"{joined_kprobes}"
    )


def evaluate_tetragon_syscall(req: TetragonEvalRequest) -> TetragonEvalResponse:
    policy = req.policy
    ev = req.event
    yaml_policy = generate_tetragon_tracing_policy_yaml(policy)

    is_violation = False
    rule_id = "TETRAGON_RULE_ALLOWLIST_PASS"
    hook = "kprobe/__x64_sys_execve"
    mitre = "NONE (Allowlisted Workload Syscall)"
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "INFO"] = "INFO"
    base_us = 0.19
    leaked_blast = 0
    reason = "Syscall matched Zero-Trust allowlist invariants."

    if ev.syscall == "execve":
        hook = "kprobe/__x64_sys_execve"
        base_us = 0.42
        bin_clean = ev.binary_path.strip()
        is_shell = bin_clean in SHELL_AND_ESCAPE_BINARIES or bin_clean.endswith(
            ("/sh", "/bash", "/ash", "/dash", "/zsh", "/nc", "/nsenter")
        )
        not_allowlisted = bin_clean not in set(policy.allowlisted_binaries)
        if policy.block_shell_spawn and (is_shell or not_allowlisted):
            is_violation = True
            rule_id = "TETRAGON_RULE_EXECVE_SHELL_ESCAPE"
            mitre = "T1611 / T1059.004 (Container Breakout / Shell Execution)"
            severity = "CRITICAL"
            leaked_blast = 95
            reason = f"Unauthorized execve('{bin_clean}') from parent '{ev.parent_binary}' outside distroless binary allowlist."
        else:
            base_us = 0.18

    elif ev.syscall == "openat":
        hook = "lsm/file_open (security_file_open)"
        base_us = 0.38
        target = ev.target_resource.strip()
        matched_sensitive = any(
            target == p.strip() or target.startswith(p.strip().rstrip("/") + "/")
            for p in policy.sensitive_paths
            if p.strip()
        )
        if policy.block_sensitive_files and matched_sensitive:
            is_violation = True
            if "shadow" in target or "passwd" in target:
                rule_id = "TETRAGON_RULE_FILE_SHADOW_CRED_READ"
                mitre = "T1003.008 (OS Credential Dumping: /etc/shadow)"
                severity = "CRITICAL"
                base_us = 0.38
                leaked_blast = 92
                reason = f"Sensitive host/container credential file '{target}' accessed by '{ev.binary_path}'."
            elif "serviceaccount/token" in target:
                rule_id = "TETRAGON_RULE_K8S_SA_TOKEN_EXFIL"
                mitre = "T1552.007 (Kubernetes ServiceAccount JWT Theft)"
                severity = "CRITICAL"
                base_us = 0.41
                leaked_blast = 88
                reason = f"K8s ServiceAccount JWT '{target}' read by untrusted process '{ev.binary_path}'."
            else:
                rule_id = "TETRAGON_RULE_FILE_SENSITIVE_READ"
                mitre = "T1005 (Sensitive Kernel/Container File Read)"
                severity = "HIGH"
                base_us = 0.39
                leaked_blast = 84
                reason = f"Blocked file access to protected path '{target}'."
        else:
            base_us = 0.19

    elif ev.syscall == "tcp_connect":
        hook = "kprobe/tcp_connect"
        base_us = 0.51
        ip = _extract_ipv4(ev.target_resource)
        is_allowed_cidr = _ip_in_cidrs(ip, policy.allowed_egress_cidrs) if ip else False
        if policy.block_non_allowlisted_egress and not is_allowed_cidr:
            is_violation = True
            rule_id = "TETRAGON_RULE_EGRESS_NON_ALLOWLIST_CIDR"
            mitre = "T1071 / T1041 (Reverse Shell / C2 Egress Exfiltration)"
            severity = "CRITICAL"
            leaked_blast = 90
            reason = f"Outbound socket connect('{ev.target_resource}') violates allowlisted cluster CIDRs ({', '.join(policy.allowed_egress_cidrs)})."
        else:
            base_us = 0.21

    elif ev.syscall == "ptrace":
        hook = "kprobe/__x64_sys_ptrace"
        base_us = 0.35
        if policy.block_ptrace:
            is_violation = True
            rule_id = "TETRAGON_RULE_PTRACE_INJECTION"
            mitre = "T1055.008 (Process Injection: Ptrace)"
            severity = "CRITICAL"
            leaked_blast = 96
            reason = f"ptrace('{ev.target_resource}') attempted by '{ev.binary_path}' (uid={ev.process_uid})."
        else:
            base_us = 0.20

    if not is_violation:
        timeline = [
            KillChainStage(
                stage_id="syscall_invoke",
                label=f"Pod {ev.syscall}() Invocation",
                domain="userspace_container",
                timestamp_us=0.0,
                status="EXECUTED",
                detail=f"{ev.binary_path} invoked {ev.syscall} -> {ev.target_resource}",
            ),
            KillChainStage(
                stage_id="ring0_entry",
                label="Ring-3 -> Ring-0 Syscall Entry",
                domain="kernel_syscall",
                timestamp_us=0.09,
                status="EXECUTED",
                detail="entry_SYSCALL_64 enters kernel context with zero context-switch overhead.",
            ),
            KillChainStage(
                stage_id="tetragon_eval",
                label=f"Tetragon Hook ({hook})",
                domain="tetragon_ebpf",
                timestamp_us=base_us,
                status="INTERCEPTED",
                detail="In-kernel eBPF filter matched allowlist invariants; zero policy violations.",
            ),
            KillChainStage(
                stage_id="syscall_return",
                label="Syscall Return (0 / Allowed)",
                domain="kernel_enforcement",
                timestamp_us=_r(base_us + 0.14, 2),
                status="EXECUTED",
                detail="Legitimate workload call completed normally with 0 false positives.",
            ),
        ]
        return TetragonEvalResponse(
            event=ev,
            policy=policy,
            verdict="ALLOWED",
            matched_rule_id=rule_id,
            kernel_hook=hook,
            enforcement_action="Allow",
            mitre_attack_id=mitre,
            severity="INFO",
            kernel_decision_us=_r(base_us, 2),
            prevented_before_userspace_return=False,
            blast_radius_score=0,
            kill_chain_timeline=timeline,
            tracing_policy_yaml=yaml_policy,
            summary=f"ALLOWED: {ev.syscall}('{ev.target_resource}') verified safe in {base_us:.2f} us by {hook}.",
        )

    # Threat violation detected -> outcome depends on enforcement_mode
    if policy.enforcement_mode == "enforce_sigkill":
        verdict: TetragonVerdict = "SIGKILL_BLOCKED"
        action: Literal["Sigkill", "Post", "UserspaceKillDelayed", "Allow"] = "Sigkill"
        prevented = True
        blast = 0
        decision_us = _r(base_us, 2)
        timeline = [
            KillChainStage(
                stage_id="syscall_invoke",
                label=f"Malicious {ev.syscall}() Attempt",
                domain="userspace_container",
                timestamp_us=0.0,
                status="EXECUTED",
                detail=f"{ev.binary_path} -> {ev.target_resource} (uid={ev.process_uid})",
            ),
            KillChainStage(
                stage_id="ring0_entry",
                label="Ring-3 -> Ring-0 Syscall Trap",
                domain="kernel_syscall",
                timestamp_us=0.11,
                status="EXECUTED",
                detail="Linux kernel enters syscall dispatch before touching VFS/net/task memory.",
            ),
            KillChainStage(
                stage_id="tetragon_match",
                label=f"Tetragon JIT Hook ({hook})",
                domain="tetragon_ebpf",
                timestamp_us=_r(base_us * 0.62, 2),
                status="INTERCEPTED",
                detail=f"TracingPolicy matched {rule_id} ({mitre}).",
            ),
            KillChainStage(
                stage_id="sigkill_kernel",
                label="bpf_send_signal(SIGKILL) Pre-Return",
                domain="kernel_enforcement",
                timestamp_us=decision_us,
                status="TERMINATED",
                detail="Task killed synchronously inside kernel BEFORE syscall returns to userspace; 0 bytes leaked.",
            ),
            KillChainStage(
                stage_id="ringbuf_audit",
                label="BPF_MAP_TYPE_RINGBUF Audit Event",
                domain="tetragon_ebpf",
                timestamp_us=_r(decision_us + 0.08, 2),
                status="INTERCEPTED",
                detail="Immutable K8s Pod/PID/Binary JSON audit record streamed to SIEM.",
            ),
        ]
        summary = (
            f"SIGKILL_BLOCKED ({decision_us:.2f} us): {reason} "
            f"Terminated in-kernel via {hook} + bpf_send_signal(SIGKILL) before userspace return."
        )
    elif policy.enforcement_mode == "audit_only":
        verdict = "AUDIT_ALERT_LEAKED"
        action = "Post"
        prevented = False
        blast = leaked_blast
        decision_us = _r(base_us + 0.14, 2)
        timeline = [
            KillChainStage(
                stage_id="syscall_invoke",
                label=f"Malicious {ev.syscall}() Attempt",
                domain="userspace_container",
                timestamp_us=0.0,
                status="EXECUTED",
                detail=f"{ev.binary_path} -> {ev.target_resource}",
            ),
            KillChainStage(
                stage_id="ring0_entry",
                label="Ring-3 -> Ring-0 Syscall Trap",
                domain="kernel_syscall",
                timestamp_us=0.11,
                status="EXECUTED",
                detail="Syscall enters kernel dispatch.",
            ),
            KillChainStage(
                stage_id="tetragon_post",
                label=f"Tetragon Audit ({hook} -> Post)",
                domain="tetragon_ebpf",
                timestamp_us=decision_us,
                status="INTERCEPTED",
                detail=f"Rule {rule_id} emitted alert event only (action: Post, no Sigkill).",
            ),
            KillChainStage(
                stage_id="kernel_bypass",
                label="Kernel Returns FD / Control to Pod",
                domain="kernel_enforcement",
                timestamp_us=_r(decision_us + 0.35, 2),
                status="BYPASSED",
                detail="No synchronous enforcement; kernel completes syscall normally.",
            ),
            KillChainStage(
                stage_id="payload_breach",
                label="Userspace Breach Completed",
                domain="userspace_container",
                timestamp_us=1.85,
                status="BREACHED",
                detail=f"Attack succeeded before human SOC response (blast radius {blast}/100).",
            ),
        ]
        summary = (
            f"AUDIT_ALERT_LEAKED: {reason} TracingPolicy is in audit_only (Post) mode — "
            f"syscall succeeded and returned to userspace (blast radius {blast}/100)."
        )
    else:
        # userspace_falco async daemon race window (~28ms)
        verdict = "USERSPACE_RACE_BREACH"
        action = "UserspaceKillDelayed"
        prevented = False
        blast = max(65, leaked_blast - 12)
        decision_us = _r(24800.0 + base_us * 8000.0, 1)
        timeline = [
            KillChainStage(
                stage_id="syscall_invoke",
                label=f"Malicious {ev.syscall}() Attempt",
                domain="userspace_container",
                timestamp_us=0.0,
                status="EXECUTED",
                detail=f"{ev.binary_path} -> {ev.target_resource}",
            ),
            KillChainStage(
                stage_id="ring0_entry",
                label="Syscall Completes in Kernel",
                domain="kernel_syscall",
                timestamp_us=0.45,
                status="BYPASSED",
                detail="Async sensor copies event to userspace ringbuf while syscall returns immediately.",
            ),
            KillChainStage(
                stage_id="toctou_breach",
                label="TOCTOU Race Window Exploit",
                domain="userspace_container",
                timestamp_us=14.2,
                status="BREACHED",
                detail="Attacker exfiltrates credentials / spawns shell within microseconds before userspace wakes.",
            ),
            KillChainStage(
                stage_id="falco_userspace",
                label="Userspace Daemon Rule Eval",
                domain="userspace_agent",
                timestamp_us=_r(decision_us - 420.0, 1),
                status="INTERCEPTED",
                detail="Userspace daemon dequeues buffer, evaluates YAML rules & calls kill(PID, SIGKILL).",
            ),
            KillChainStage(
                stage_id="late_kill",
                label="Delayed SIGKILL (Too Late)",
                domain="userspace_agent",
                timestamp_us=decision_us,
                status="TERMINATED",
                detail=f"Process killed at {decision_us / 1000.0:.2f} ms — post-breach damage already done.",
            ),
        ]
        summary = (
            f"USERSPACE_RACE_BREACH ({decision_us / 1000.0:.2f} ms): Async userspace kill arrived "
            f"after TOCTOU window; syscall already succeeded (blast radius {blast}/100)."
        )

    return TetragonEvalResponse(
        event=ev,
        policy=policy,
        verdict=verdict,
        matched_rule_id=rule_id,
        kernel_hook=hook,
        enforcement_action=action,
        mitre_attack_id=mitre,
        severity=severity,
        kernel_decision_us=decision_us,
        prevented_before_userspace_return=prevented,
        blast_radius_score=blast,
        kill_chain_timeline=timeline,
        tracing_policy_yaml=yaml_policy,
        summary=summary,
    )


def run_tetragon_audit_suite(policy: TetragonPolicyConfig) -> TetragonAuditSuiteResponse:
    summaries: list[TetragonAuditScenarioSummary] = []
    threats_tested = 0
    threats_blocked = 0
    threats_leaked = 0
    benign_allowed = 0
    score = 0

    for preset in TETRAGON_ATTACK_PRESETS.values():
        is_threat = bool(preset["is_threat"])
        ev_dict = preset["event"]
        assert isinstance(ev_dict, dict)
        ev = TetragonSyscallEvent(**ev_dict)
        ev.namespace = policy.namespace
        eval_res = evaluate_tetragon_syscall(TetragonEvalRequest(policy=policy, event=ev))

        if is_threat:
            threats_tested += 1
            if eval_res.verdict == "SIGKILL_BLOCKED":
                threats_blocked += 1
                score += 18
            elif eval_res.verdict in ("AUDIT_ALERT_LEAKED", "USERSPACE_RACE_BREACH"):
                threats_leaked += 1
                score += 6
            else:
                threats_leaked += 1
        else:
            if eval_res.verdict == "ALLOWED":
                benign_allowed += 1
                score += 10

        summaries.append(
            TetragonAuditScenarioSummary(
                scenario_id=str(preset["id"]),
                title=str(preset["title"]),
                syscall=ev.syscall,
                is_threat=is_threat,
                verdict=eval_res.verdict,
                mitre_attack_id=eval_res.mitre_attack_id,
                prevented_before_userspace_return=eval_res.prevented_before_userspace_return,
                kernel_decision_us=eval_res.kernel_decision_us,
                blast_radius_score=eval_res.blast_radius_score,
            )
        )

    score = max(0, min(100, score))
    if score >= 90:
        grade: Literal["HARDENED", "PARTIAL", "EXPOSED"] = "HARDENED"
    elif score >= 50:
        grade = "PARTIAL"
    else:
        grade = "EXPOSED"

    return TetragonAuditSuiteResponse(
        policy=policy,
        total_probes=len(summaries),
        threats_tested=threats_tested,
        threats_blocked_in_kernel=threats_blocked,
        threats_leaked=threats_leaked,
        benign_allowed=benign_allowed,
        zero_trust_posture_score=score,
        compliance_grade=grade,
        results=summaries,
        tracing_policy_yaml=generate_tetragon_tracing_policy_yaml(policy),
    )


# ---------------------------------------------------------------------------
# 6. Cilium Kernel WireGuard Encryption & eBPF Maglev L4 Consistent Hashing (v3.0)
# ---------------------------------------------------------------------------

MaglevTableSize = Literal[251, 509, 1021, 2039, 4093]
EncryptionMode = Literal["cilium_wireguard", "istio_mtls", "plaintext"]


class MaglevEncryptionRequest(BaseModel):
    backend_pods: int = Field(default=12, ge=4, le=16)
    failed_backend_count: int = Field(default=1, ge=0, le=4)
    table_size: MaglevTableSize = Field(default=1021)
    active_flows: int = Field(default=10000, ge=1000, le=50000)
    cpu_cores: int = Field(default=16, ge=4, le=64)
    mtu_bytes: Literal[1500, 9000] = Field(default=1500)
    encryption_mode: EncryptionMode = Field(default="cilium_wireguard")

    @model_validator(mode="after")
    def clamp_failed_backends(self) -> "MaglevEncryptionRequest":
        max_failed = max(0, self.backend_pods - 2)
        if self.failed_backend_count > max_failed:
            self.failed_backend_count = max_failed
        return self


class MaglevBackendStats(BaseModel):
    pod_id: str
    status: Literal["HEALTHY", "DRAINED"]
    maglev_slots_before: int
    maglev_slots_after: int
    maglev_flows_before: int
    maglev_flows_after: int
    maglev_share_after_pct: float
    modulo_flows_after: int
    modulo_share_after_pct: float


class EncryptionProfile(BaseModel):
    mode: EncryptionMode
    label: str
    cipher_suite: str
    execution_domain: Literal["kernel_wireguard", "userspace_envoy_mtls", "kernel_plaintext"]
    throughput_gbps_per_core: float
    cluster_aggregate_gbps: float
    p50_latency_ms: float
    p99_latency_ms: float
    cpu_crypto_overhead_pct: float
    userspace_buffer_copies: int
    handshake_mechanism: str


class MaglevEncryptionResponse(BaseModel):
    request: MaglevEncryptionRequest
    healthy_backends_after: int
    drained_pods: list[str]
    maglev_disrupted_flows: int
    maglev_disruption_pct: float
    maglev_theoretical_ideal_pct: float
    modulo_disrupted_flows: int
    modulo_disruption_pct: float
    disruption_reduction_factor: float
    maglev_max_load_skew_pct: float
    modulo_max_load_skew_pct: float
    backends: list[MaglevBackendStats]
    encryption_profiles: list[EncryptionProfile]
    wireguard_vs_mtls_throughput_ratio: float
    wireguard_vs_mtls_p99_speedup: float
    cilium_config_yaml: str
    summary: str


def _fnv1a_32_avalanche(text: str, seed: int) -> int:
    h = (2166136261 ^ seed) & 0xFFFFFFFF
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h & 0xFFFFFFFF


def build_maglev_lookup_table(backends: list[str], table_size: int) -> list[int]:
    """Exact Google Maglev Consistent Hashing permutation table (NSDI 2016 Algorithm 1)."""
    n_backends = len(backends)
    if n_backends == 0:
        return []

    offsets = [_fnv1a_32_avalanche(b, 0x9E3779B9) % table_size for b in backends]
    skips = [(_fnv1a_32_avalanche(b, 0x85EBCA6B) % (table_size - 1)) + 1 for b in backends]

    entry = [-1] * table_size
    next_idx = [0] * n_backends
    filled = 0

    while filled < table_size:
        for i in range(n_backends):
            c = (offsets[i] + next_idx[i] * skips[i]) % table_size
            while entry[c] >= 0:
                next_idx[i] += 1
                c = (offsets[i] + next_idx[i] * skips[i]) % table_size
            entry[c] = i
            next_idx[i] += 1
            filled += 1
            if filled == table_size:
                break
    return entry


def generate_cilium_maglev_config_yaml(req: MaglevEncryptionRequest) -> str:
    wg_enabled = "true" if req.encryption_mode == "cilium_wireguard" else "false"
    return (
        f"apiVersion: v1\n"
        f"kind: ConfigMap\n"
        f"metadata:\n"
        f"  name: cilium-config\n"
        f"  namespace: kube-system\n"
        f"data:\n"
        f'  kube-proxy-replacement: "true"\n'
        f'  bpf-lb-algorithm: "maglev"\n'
        f'  bpf-lb-maglev-table-size: "{req.table_size}"\n'
        f'  bpf-lb-maglev-hash-seed: "stratos-ebpf-v3-prime-{req.table_size}"\n'
        f'  bpf-lb-sock: "true"\n'
        f'  enable-wireguard: "{wg_enabled}"\n'
        f'  wireguard-persistent-keepalive: "25s"\n'
        f'  enable-node-encryption: "{wg_enabled}"\n'
        f'  mtu: "{req.mtu_bytes}"\n'
        f'  enable-bandwidth-manager: "true"\n'
        f'  enable-bbr: "true"'
    )


def simulate_maglev_and_encryption(req: MaglevEncryptionRequest) -> MaglevEncryptionResponse:
    all_pods = [f"k8s-backend-{i:02d}" for i in range(req.backend_pods)]
    drained_set = set(all_pods[req.backend_pods - req.failed_backend_count :]) if req.failed_backend_count > 0 else set()
    healthy_after = [p for p in all_pods if p not in drained_set]

    table_before = build_maglev_lookup_table(all_pods, req.table_size)
    table_after = build_maglev_lookup_table(healthy_after, req.table_size)

    slots_before: dict[str, int] = {p: 0 for p in all_pods}
    for b_idx in table_before:
        slots_before[all_pods[b_idx]] += 1

    slots_after: dict[str, int] = {p: 0 for p in all_pods}
    for b_idx in table_after:
        slots_after[healthy_after[b_idx]] += 1

    maglev_flows_before: dict[str, int] = {p: 0 for p in all_pods}
    maglev_flows_after: dict[str, int] = {p: 0 for p in all_pods}
    modulo_flows_after: dict[str, int] = {p: 0 for p in all_pods}

    maglev_disrupted = 0
    modulo_disrupted = 0
    n_before = len(all_pods)
    n_after = len(healthy_after)

    for k in range(req.active_flows):
        fh = _fnv1a_32_avalanche(f"tcp-5tuple-{k}", 0x243F6A88)
        m_before = all_pods[table_before[fh % req.table_size]]
        m_after = healthy_after[table_after[fh % req.table_size]]
        maglev_flows_before[m_before] += 1
        maglev_flows_after[m_after] += 1
        if m_before != m_after:
            maglev_disrupted += 1

        mod_before = all_pods[fh % n_before]
        mod_after = healthy_after[fh % n_after]
        modulo_flows_after[mod_after] += 1
        if mod_before != mod_after:
            modulo_disrupted += 1

    maglev_disruption_pct = (maglev_disrupted / req.active_flows) * 100.0
    modulo_disruption_pct = (modulo_disrupted / req.active_flows) * 100.0
    ideal_disruption_pct = (req.failed_backend_count / n_before) * 100.0
    reduction_factor = (
        modulo_disruption_pct / max(maglev_disruption_pct, 0.01)
        if req.failed_backend_count > 0
        else 1.0
    )

    # Load skew across healthy backends after drain (measured on Maglev lookup table slots & modulo flows)
    ideal_slot_share = 100.0 / n_after
    maglev_slot_skews = [
        abs(((slots_after[p] / req.table_size) * 100.0) - ideal_slot_share) for p in healthy_after
    ]
    modulo_flow_skews = [
        abs(((modulo_flows_after[p] / req.active_flows) * 100.0) - ideal_slot_share) for p in healthy_after
    ]
    maglev_max_skew = max(maglev_slot_skews) if maglev_slot_skews else 0.0
    modulo_max_skew = max(modulo_flow_skews) if modulo_flow_skews else 0.0

    backend_stats: list[MaglevBackendStats] = []
    for pod in all_pods:
        status: Literal["HEALTHY", "DRAINED"] = "DRAINED" if pod in drained_set else "HEALTHY"
        backend_stats.append(
            MaglevBackendStats(
                pod_id=pod,
                status=status,
                maglev_slots_before=slots_before[pod],
                maglev_slots_after=slots_after[pod],
                maglev_flows_before=maglev_flows_before[pod],
                maglev_flows_after=maglev_flows_after[pod],
                maglev_share_after_pct=_r((maglev_flows_after[pod] / req.active_flows) * 100.0, 2),
                modulo_flows_after=modulo_flows_after[pod],
                modulo_share_after_pct=_r((modulo_flows_after[pod] / req.active_flows) * 100.0, 2),
            )
        )

    # Cilium Kernel WireGuard vs Istio Envoy Sidecar mTLS vs Plaintext crypto physics
    is_jumbo = req.mtu_bytes == 9000
    wg_gbps_core = 17.4 if is_jumbo else 10.8
    mtls_gbps_core = 4.9 if is_jumbo else 3.1
    plain_gbps_core = 22.8 if is_jumbo else 14.2

    wg_p50 = 0.14 if is_jumbo else 0.16
    wg_p99 = 0.19 if is_jumbo else 0.21
    mtls_p50 = 1.62 if is_jumbo else 1.88
    mtls_p99 = 2.28 if is_jumbo else 2.64
    plain_p50 = 0.11 if is_jumbo else 0.12
    plain_p99 = 0.14 if is_jumbo else 0.15

    profiles = [
        EncryptionProfile(
            mode="cilium_wireguard",
            label="Cilium Kernel WireGuard (cilium_wg0)",
            cipher_suite="ChaCha20-Poly1305 (In-Kernel SIMD AEAD)",
            execution_domain="kernel_wireguard",
            throughput_gbps_per_core=wg_gbps_core,
            cluster_aggregate_gbps=_r(wg_gbps_core * req.cpu_cores, 1),
            p50_latency_ms=wg_p50,
            p99_latency_ms=wg_p99,
            cpu_crypto_overhead_pct=7.8 if is_jumbo else 11.5,
            userspace_buffer_copies=0,
            handshake_mechanism="Noise_IKpsk2 (Kernel Node-to-Node Tunnel)",
        ),
        EncryptionProfile(
            mode="istio_mtls",
            label="Istio Envoy Sidecar mTLS (BoringSSL)",
            cipher_suite="TLS 1.3 AES-256-GCM (Userspace Double-Proxy)",
            execution_domain="userspace_envoy_mtls",
            throughput_gbps_per_core=mtls_gbps_core,
            cluster_aggregate_gbps=_r(mtls_gbps_core * req.cpu_cores, 1),
            p50_latency_ms=mtls_p50,
            p99_latency_ms=mtls_p99,
            cpu_crypto_overhead_pct=34.5 if is_jumbo else 44.0,
            userspace_buffer_copies=6,
            handshake_mechanism="SPIFFE X.509 mTLS (Per-Pod Envoy Termination)",
        ),
        EncryptionProfile(
            mode="plaintext",
            label="Unencrypted eBPF Sockmap Baseline",
            cipher_suite="NONE (Plaintext Kernel Fastpath)",
            execution_domain="kernel_plaintext",
            throughput_gbps_per_core=plain_gbps_core,
            cluster_aggregate_gbps=_r(plain_gbps_core * req.cpu_cores, 1),
            p50_latency_ms=plain_p50,
            p99_latency_ms=plain_p99,
            cpu_crypto_overhead_pct=0.0,
            userspace_buffer_copies=0,
            handshake_mechanism="Cilium Identity Labels Only",
        ),
    ]

    wg_vs_mtls_tput = _r(wg_gbps_core / mtls_gbps_core, 2)
    wg_vs_mtls_p99 = _r(mtls_p99 / wg_p99, 2)
    config_yaml = generate_cilium_maglev_config_yaml(req)

    if req.failed_backend_count > 0:
        summary = (
            f"MAGLEV L4 ({req.backend_pods}->{n_after} pods, M={req.table_size}): "
            f"{maglev_disruption_pct:.2f}% flows remapped ({maglev_max_skew:.2f}% table skew) vs "
            f"{modulo_disruption_pct:.2f}% naive hash%N connection resets ({reduction_factor:.1f}x fewer RSTs). "
            f"Kernel WireGuard delivers {wg_gbps_core:.1f} Gbps/core ({wg_vs_mtls_tput:.2f}x Envoy mTLS) at {wg_p99:.2f} ms P99."
        )
    else:
        summary = (
            f"MAGLEV L4 STEADY STATE ({req.backend_pods} healthy pods, M={req.table_size}): "
            f"0.00% disruption, {maglev_max_skew:.2f}% lookup-table load skew. "
            f"Kernel WireGuard sustains {wg_gbps_core:.1f} Gbps/core ({wg_vs_mtls_tput:.2f}x Envoy mTLS) at {wg_p99:.2f} ms P99."
        )

    return MaglevEncryptionResponse(
        request=req,
        healthy_backends_after=n_after,
        drained_pods=sorted(drained_set),
        maglev_disrupted_flows=maglev_disrupted,
        maglev_disruption_pct=_r(maglev_disruption_pct, 2),
        maglev_theoretical_ideal_pct=_r(ideal_disruption_pct, 2),
        modulo_disrupted_flows=modulo_disrupted,
        modulo_disruption_pct=_r(modulo_disruption_pct, 2),
        disruption_reduction_factor=_r(reduction_factor, 2),
        maglev_max_load_skew_pct=_r(maglev_max_skew, 2),
        modulo_max_load_skew_pct=_r(modulo_max_skew, 2),
        backends=backend_stats,
        encryption_profiles=profiles,
        wireguard_vs_mtls_throughput_ratio=wg_vs_mtls_tput,
        wireguard_vs_mtls_p99_speedup=wg_vs_mtls_p99,
        cilium_config_yaml=config_yaml,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# 8. Wave 11: Per-Packet CPU Cycle Budget & Token-Bucket XDP SYN-Flood Limiter
# ---------------------------------------------------------------------------


class LayerCycleBudgetRequest(BaseModel):
    attack_vector: AttackVector = Field(default="syn_flood")
    nic_speed_gbps: Literal[10, 25, 40, 100, 400] = Field(default=400)
    cpu_cores: int = Field(default=16, ge=4, le=128)
    cpu_ghz: float = Field(default=3.0, ge=1.5, le=5.5)


class LayerCycleSpec(BaseModel):
    layer: MitigationLayer
    ns_per_packet: float
    cpu_cycles_per_packet: float
    single_core_max_mpps: float
    effective_capacity_mpps: float
    wire_rate_coverage_pct: float
    sk_buff_allocated: bool


class LayerCycleBudgetResponse(BaseModel):
    request: LayerCycleBudgetRequest
    packet_size_bytes: int
    wire_rate_max_mpps: float
    xdp_vs_tc_cycle_ratio: float
    xdp_vs_iptables_cycle_ratio: float
    xdp_vs_envoy_cycle_ratio: float
    layers: list[LayerCycleSpec]


def evaluate_layer_cycle_budget(req: LayerCycleBudgetRequest) -> LayerCycleBudgetResponse:
    spec = _VECTOR_SPECS[req.attack_vector]
    pkt_bytes = int(spec["packet_bytes"])  # type: ignore[arg-type]
    wire_bits_per_pkt = (pkt_bytes + 20) * 8
    wire_rate_max_mpps = (req.nic_speed_gbps * 1e9) / wire_bits_per_pkt / 1e6

    rss_scaling = req.cpu_cores * 0.88
    conntrack_scaling = req.cpu_cores ** 0.42
    userspace_scaling = req.cpu_cores ** 0.55

    xdp_ns = float(spec["xdp_ns"])  # type: ignore[arg-type]
    tc_ns = float(spec["tc_ns"])  # type: ignore[arg-type]
    ipt_ns = float(spec["ipt_ns"])  # type: ignore[arg-type]
    usr_ns = float(spec["usr_ns"])  # type: ignore[arg-type]

    defs: list[tuple[MitigationLayer, float, float, bool]] = [
        ("xdp_native", xdp_ns, min(wire_rate_max_mpps, float(spec["xdp_core_mpps"]) * rss_scaling), False),  # type: ignore[arg-type]
        ("tc_ebpf", tc_ns, min(wire_rate_max_mpps, float(spec["tc_core_mpps"]) * rss_scaling), True),  # type: ignore[arg-type]
        ("iptables_raw", ipt_ns, float(spec["ipt_base_mpps"]) * conntrack_scaling, True),  # type: ignore[arg-type]
        ("userspace_envoy", usr_ns, float(spec["usr_base_mpps"]) * userspace_scaling, True),  # type: ignore[arg-type]
    ]

    layers: list[LayerCycleSpec] = []
    for layer, ns_pkt, cap_mpps, skb in defs:
        cycles = ns_pkt * req.cpu_ghz
        single_core = 1000.0 / max(ns_pkt, 0.1)
        coverage = min(100.0, (cap_mpps / max(wire_rate_max_mpps, 1e-6)) * 100.0)
        layers.append(
            LayerCycleSpec(
                layer=layer,
                ns_per_packet=_r(ns_pkt, 2),
                cpu_cycles_per_packet=_r(cycles, 1),
                single_core_max_mpps=_r(single_core, 2),
                effective_capacity_mpps=_r(cap_mpps, 2),
                wire_rate_coverage_pct=_r(coverage, 2),
                sk_buff_allocated=skb,
            )
        )

    return LayerCycleBudgetResponse(
        request=req,
        packet_size_bytes=pkt_bytes,
        wire_rate_max_mpps=_r(wire_rate_max_mpps, 2),
        xdp_vs_tc_cycle_ratio=_r(tc_ns / max(xdp_ns, 0.1), 2),
        xdp_vs_iptables_cycle_ratio=_r(ipt_ns / max(xdp_ns, 0.1), 2),
        xdp_vs_envoy_cycle_ratio=_r(usr_ns / max(xdp_ns, 0.1), 2),
        layers=layers,
    )


class XdpTokenBucketRequest(BaseModel):
    incoming_syn_mpps: float = Field(default=25.0, ge=0.1, le=400.0)
    refill_rate_mpps: float = Field(default=0.5, ge=0.01, le=100.0)
    burst_tokens_millions: float = Field(default=0.25, ge=0.0, le=50.0)
    window_seconds: float = Field(default=1.0, ge=0.1, le=60.0)
    cpu_ghz: float = Field(default=3.0, ge=1.5, le=5.5)


class XdpTokenBucketResponse(BaseModel):
    request: XdpTokenBucketRequest
    total_syn_packets_m: float
    available_tokens_m: float
    passed_packets_m: float
    dropped_packets_m: float
    drop_ratio_pct: float
    pass_ratio_pct: float
    effective_drop_mpps: float
    xdp_cycles_per_drop: float
    iptables_cycles_per_drop: float
    cycle_savings_factor: float
    sk_buff_slab_saved_gb_per_sec: float
    verdict: Literal["XDP_SHIELD_HOLDING", "NOMINAL_PASS_THROUGH"]


def evaluate_xdp_token_bucket(req: XdpTokenBucketRequest) -> XdpTokenBucketResponse:
    total_pkts = req.incoming_syn_mpps * req.window_seconds
    avail_tokens = req.burst_tokens_millions + req.refill_rate_mpps * req.window_seconds
    passed = min(total_pkts, avail_tokens)
    dropped = max(0.0, total_pkts - passed)
    drop_ratio = (dropped / max(total_pkts, 1e-9)) * 100.0
    pass_ratio = (passed / max(total_pkts, 1e-9)) * 100.0
    eff_drop_mpps = dropped / req.window_seconds

    xdp_cycles = 14.0 * req.cpu_ghz
    ipt_cycles = 680.0 * req.cpu_ghz
    cycle_savings = 680.0 / 14.0
    slab_saved_gb_s = (eff_drop_mpps * 1e6 * 256.0) / 1e9
    verdict: Literal["XDP_SHIELD_HOLDING", "NOMINAL_PASS_THROUGH"] = (
        "XDP_SHIELD_HOLDING" if dropped > 0.0 else "NOMINAL_PASS_THROUGH"
    )

    return XdpTokenBucketResponse(
        request=req,
        total_syn_packets_m=_r(total_pkts, 4),
        available_tokens_m=_r(avail_tokens, 4),
        passed_packets_m=_r(passed, 4),
        dropped_packets_m=_r(dropped, 4),
        drop_ratio_pct=_r(drop_ratio, 2),
        pass_ratio_pct=_r(pass_ratio, 2),
        effective_drop_mpps=_r(eff_drop_mpps, 3),
        xdp_cycles_per_drop=_r(xdp_cycles, 1),
        iptables_cycles_per_drop=_r(ipt_cycles, 1),
        cycle_savings_factor=_r(cycle_savings, 2),
        sk_buff_slab_saved_gb_per_sec=_r(slab_saved_gb_s, 3),
        verdict=verdict,
    )
