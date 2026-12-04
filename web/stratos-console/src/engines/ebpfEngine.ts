/**
 * Deterministic TypeScript Browser Twin of `services/ebpf-kernel-python/app/ebpf_engine.py`.
 *
 * Guarantees exact 1:1 numerical parity with the Python FastAPI backend so the static
 * GitHub Pages console operates instantaneously with zero cold-start latency.
 */

export const MAX_BPF_STACK_BYTES = 512;
export const MAX_BPF_INSNS_LIMIT = 1_000_000;

export type AttackVector = "syn_flood" | "http2_rapid_reset" | "udp_amplification";
export type MeshMode = "ebpf_sockmap" | "istio_sidecar";
export type MitigationLayer = "xdp_native" | "tc_ebpf" | "iptables_raw" | "userspace_envoy";
export type StageDomain = "userspace_app" | "kernel_ebpf" | "kernel_netfilter" | "userspace_sidecar";
export type FlameLayer =
  | "hardware_nic"
  | "kernel_xdp"
  | "kernel_net"
  | "bpf_prog"
  | "userspace_proxy"
  | "app_runtime";

export const ALLOWED_BPF_HELPERS: ReadonlySet<string> = new Set([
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
]);

export const FORBIDDEN_UNSAFE_CALLS: ReadonlySet<string> = new Set([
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
]);

const C_TYPE_SIZES: Record<string, number> = {
  char: 1,
  __u8: 1,
  u8: 1,
  uint8_t: 1,
  __s8: 1,
  short: 2,
  __u16: 2,
  u16: 2,
  uint16_t: 2,
  __be16: 2,
  int: 4,
  __u32: 4,
  u32: 4,
  uint32_t: 4,
  __be32: 4,
  long: 8,
  __u64: 8,
  u64: 8,
  uint64_t: 8,
};

function roundDigits(val: number, digits = 2): number {
  const factor = Math.pow(10, digits);
  return Math.round((val + 1e-12) * factor) / factor;
}

// ---------------------------------------------------------------------------
// 1. Service Mesh Datapath Comparison
// ---------------------------------------------------------------------------

export interface MeshCompareRequest {
  pod_count: number;
  node_count: number;
  rps_per_pod: number;
  payload_bytes: number;
  mtls_enabled: boolean;
}

export interface HopStageLatency {
  stage_id: string;
  label: string;
  domain: StageDomain;
  latency_us: number;
}

export interface DatapathProfile {
  architecture: MeshMode;
  label: string;
  p50_latency_ms: number;
  p99_latency_ms: number;
  p50_latency_us: number;
  p99_latency_us: number;
  socket_buffer_copies: number;
  context_switches_per_hop: number;
  tcp_ip_stack_traversals: number;
  cluster_memory_mb: number;
  cluster_cpu_cores: number;
  stages: HopStageLatency[];
}

export interface ScalingPoint {
  pod_count: number;
  node_count: number;
  sidecar_memory_mb: number;
  ebpf_memory_mb: number;
  sidecar_p99_ms: number;
  ebpf_p99_ms: number;
}

export interface MeshCompareResponse {
  request: MeshCompareRequest;
  ebpf_sockmap: DatapathProfile;
  istio_sidecar: DatapathProfile;
  p99_speedup_factor: number;
  p99_latency_saved_ms: number;
  memory_saved_mb: number;
  memory_reduction_pct: number;
  cpu_cores_saved: number;
  cpu_reduction_pct: number;
  scaling_curve: ScalingPoint[];
}

function computeSidecarProfile(
  podCount: number,
  nodeCount: number,
  rpsPerPod: number,
  payloadBytes: number,
  mtlsEnabled: boolean,
): DatapathProfile {
  const kb = payloadBytes / 1024.0;
  const mtlsTx = mtlsEnabled ? 160.0 : 0.0;
  const mtlsRx = mtlsEnabled ? 160.0 : 0.0;

  const stages: HopStageLatency[] = [
    {
      stage_id: "app_write",
      label: "App sendmsg() Syscall",
      domain: "userspace_app",
      latency_us: roundDigits(18.0 + kb * 1.4, 2),
    },
    {
      stage_id: "iptables_tx",
      label: "iptables NAT + nf_conntrack (TX)",
      domain: "kernel_netfilter",
      latency_us: roundDigits(95.0 + Math.min(podCount * 0.14, 380.0), 2),
    },
    {
      stage_id: "tcp_loopback_tx",
      label: "Kernel TCP/IP Loopback (TX)",
      domain: "kernel_netfilter",
      latency_us: roundDigits(135.0 + kb * 3.8, 2),
    },
    {
      stage_id: "envoy_tx",
      label: mtlsEnabled ? "Envoy Sidecar TX (HTTP/2 + BoringSSL)" : "Envoy Sidecar TX (HTTP/2)",
      domain: "userspace_sidecar",
      latency_us: roundDigits(510.0 + mtlsTx + kb * 6.2, 2),
    },
    {
      stage_id: "veth_bridge",
      label: "Netfilter veth + Pod Routing",
      domain: "kernel_netfilter",
      latency_us: roundDigits(112.0 + kb * 2.5, 2),
    },
    {
      stage_id: "envoy_rx",
      label: mtlsEnabled ? "Envoy Sidecar RX (mTLS Terminate)" : "Envoy Sidecar RX (HTTP/2)",
      domain: "userspace_sidecar",
      latency_us: roundDigits(495.0 + mtlsRx + kb * 6.0, 2),
    },
    {
      stage_id: "tcp_loopback_rx",
      label: "Kernel TCP/IP Loopback (RX)",
      domain: "kernel_netfilter",
      latency_us: roundDigits(130.0 + kb * 3.6, 2),
    },
    {
      stage_id: "app_read",
      label: "Peer App recvmsg() Syscall",
      domain: "userspace_app",
      latency_us: roundDigits(16.0 + kb * 1.2, 2),
    },
  ];

  const p50Us = stages.reduce((acc, s) => acc + s.latency_us, 0);
  const tailFactor = 1.22 + Math.min(0.45, (rpsPerPod / 10000.0) * 0.18 + (podCount / 2000.0) * 0.14);
  const p99Us = p50Us * tailFactor;

  const totalRps = podCount * rpsPerPod;
  const clusterMemMb = podCount * 65.0 + nodeCount * 24.0;
  const clusterCpu = (totalRps / 1000.0) * (0.48 + (mtlsEnabled ? 0.14 : 0.0)) + podCount * 0.015;

  return {
    architecture: "istio_sidecar",
    label: "Istio Envoy Sidecar (iptables REDIRECT)",
    p50_latency_us: roundDigits(p50Us, 2),
    p99_latency_us: roundDigits(p99Us, 2),
    p50_latency_ms: roundDigits(p50Us / 1000.0, 3),
    p99_latency_ms: roundDigits(p99Us / 1000.0, 3),
    socket_buffer_copies: 6,
    context_switches_per_hop: 8,
    tcp_ip_stack_traversals: 4,
    cluster_memory_mb: roundDigits(clusterMemMb, 2),
    cluster_cpu_cores: roundDigits(clusterCpu, 2),
    stages,
  };
}

function computeEbpfProfile(
  podCount: number,
  nodeCount: number,
  rpsPerPod: number,
  payloadBytes: number,
  mtlsEnabled: boolean,
): DatapathProfile {
  const kb = payloadBytes / 1024.0;
  const cryptoUs = mtlsEnabled ? 34.0 + kb * 0.9 : 0.0;

  const stages: HopStageLatency[] = [
    {
      stage_id: "app_write",
      label: "App sendmsg() Syscall",
      domain: "userspace_app",
      latency_us: roundDigits(18.0 + kb * 1.1, 2),
    },
    {
      stage_id: "sockhash_lookup",
      label: "BPF_MAP_TYPE_SOCKHASH O(1) Lookup",
      domain: "kernel_ebpf",
      latency_us: 14.0,
    },
    {
      stage_id: "sk_msg_redirect",
      label: "BPF_PROG_TYPE_SK_MSG Zero-Copy Redirect",
      domain: "kernel_ebpf",
      latency_us: roundDigits(42.0 + kb * 1.6, 2),
    },
    {
      stage_id: "cilium_crypto",
      label: mtlsEnabled ? "Cilium Kernel WireGuard / SPIFFE Identity" : "Cilium Identity Policy Check",
      domain: "kernel_ebpf",
      latency_us: roundDigits(mtlsEnabled ? cryptoUs : 6.0, 2),
    },
    {
      stage_id: "sk_rcv_wake",
      label: "Peer Socket sk_receive_queue Wake",
      domain: "kernel_ebpf",
      latency_us: 16.0,
    },
    {
      stage_id: "app_read",
      label: "Peer App recvmsg() Syscall",
      domain: "userspace_app",
      latency_us: roundDigits(15.0 + kb * 1.0, 2),
    },
  ];

  const p50Us = stages.reduce((acc, s) => acc + s.latency_us, 0);
  const tailFactor = 1.19 + Math.min(0.12, (rpsPerPod / 50000.0) * 0.08);
  const p99Us = p50Us * tailFactor;

  const totalRps = podCount * rpsPerPod;
  const clusterMemMb = nodeCount * 18.0 + podCount * 0.12;
  const clusterCpu = (totalRps / 1000.0) * (0.045 + (mtlsEnabled ? 0.018 : 0.0)) + nodeCount * 0.04;

  return {
    architecture: "ebpf_sockmap",
    label: "Cilium eBPF Sockmap (Zero-Sidecar)",
    p50_latency_us: roundDigits(p50Us, 2),
    p99_latency_us: roundDigits(p99Us, 2),
    p50_latency_ms: roundDigits(p50Us / 1000.0, 3),
    p99_latency_ms: roundDigits(p99Us / 1000.0, 3),
    socket_buffer_copies: 2,
    context_switches_per_hop: 2,
    tcp_ip_stack_traversals: 0,
    cluster_memory_mb: roundDigits(clusterMemMb, 2),
    cluster_cpu_cores: roundDigits(clusterCpu, 2),
    stages,
  };
}

export function compareServiceMesh(input: Partial<MeshCompareRequest> = {}): MeshCompareResponse {
  const podCount = Math.max(10, Math.min(2000, Math.round(input.pod_count ?? 250)));
  const rawNodes = Math.max(1, Math.min(200, Math.round(input.node_count ?? 12)));
  const nodeCount = Math.min(rawNodes, podCount);
  const rpsPerPod = Math.max(10, Math.min(50000, input.rps_per_pod ?? 1200));
  const payloadBytes = Math.max(64, Math.min(65536, Math.round(input.payload_bytes ?? 2048)));
  const mtlsEnabled = input.mtls_enabled ?? true;

  const req: MeshCompareRequest = {
    pod_count: podCount,
    node_count: nodeCount,
    rps_per_pod: rpsPerPod,
    payload_bytes: payloadBytes,
    mtls_enabled: mtlsEnabled,
  };

  const ebpf = computeEbpfProfile(podCount, nodeCount, rpsPerPod, payloadBytes, mtlsEnabled);
  const sidecar = computeSidecarProfile(podCount, nodeCount, rpsPerPod, payloadBytes, mtlsEnabled);

  const speedup = sidecar.p99_latency_us / Math.max(ebpf.p99_latency_us, 0.001);
  const latencySavedMs = sidecar.p99_latency_ms - ebpf.p99_latency_ms;
  const memSaved = sidecar.cluster_memory_mb - ebpf.cluster_memory_mb;
  const memRedPct = (memSaved / Math.max(sidecar.cluster_memory_mb, 0.001)) * 100.0;
  const cpuSaved = sidecar.cluster_cpu_cores - ebpf.cluster_cpu_cores;
  const cpuRedPct = (cpuSaved / Math.max(sidecar.cluster_cpu_cores, 0.001)) * 100.0;

  const podSteps = [10, 50, 100, 250, 500, 1000, 1500, 2000];
  const podsPerNode = Math.max(podCount / Math.max(nodeCount, 1), 1.0);
  const scalingCurve: ScalingPoint[] = podSteps.map((pods) => {
    const estNodes = Math.max(1, Math.min(pods, Math.ceil(pods / podsPerNode)));
    const sProf = computeSidecarProfile(pods, estNodes, rpsPerPod, payloadBytes, mtlsEnabled);
    const eProf = computeEbpfProfile(pods, estNodes, rpsPerPod, payloadBytes, mtlsEnabled);
    return {
      pod_count: pods,
      node_count: estNodes,
      sidecar_memory_mb: sProf.cluster_memory_mb,
      ebpf_memory_mb: eProf.cluster_memory_mb,
      sidecar_p99_ms: sProf.p99_latency_ms,
      ebpf_p99_ms: eProf.p99_latency_ms,
    };
  });

  return {
    request: req,
    ebpf_sockmap: ebpf,
    istio_sidecar: sidecar,
    p99_speedup_factor: roundDigits(speedup, 2),
    p99_latency_saved_ms: roundDigits(latencySavedMs, 3),
    memory_saved_mb: roundDigits(memSaved, 2),
    memory_reduction_pct: roundDigits(memRedPct, 2),
    cpu_cores_saved: roundDigits(cpuSaved, 2),
    cpu_reduction_pct: roundDigits(cpuRedPct, 2),
    scaling_curve: scalingCurve,
  };
}

// ---------------------------------------------------------------------------
// 2. XDP DDoS Mitigation Simulator
// ---------------------------------------------------------------------------

export interface XdpDdosRequest {
  attack_pps_millions: number;
  legitimate_pps_millions: number;
  attack_vector: AttackVector;
  nic_speed_gbps: 10 | 25 | 40 | 100;
  cpu_cores: number;
}

export interface LayerMitigationResult {
  layer: MitigationLayer;
  label: string;
  hook_point: string;
  sk_buff_allocated: boolean;
  ns_per_packet: number;
  collapse_threshold_mpps: number;
  dropped_attack_mpps: number;
  leaked_attack_mpps: number;
  legitimate_forwarded_mpps: number;
  legitimate_delivery_pct: number;
  nic_rx_cpu_pct: number;
  pod_cpu_saturation_pct: number;
  status: "NOMINAL" | "DEGRADED" | "COLLAPSED";
  kernel_verdict: string;
}

export interface XdpDdosResponse {
  request: XdpDdosRequest;
  packet_size_bytes: number;
  wire_rate_max_mpps: number;
  total_ingress_mpps: number;
  ingress_bandwidth_gbps: number;
  cve_reference: string;
  layers: LayerMitigationResult[];
  xdp_vs_iptables_capacity_ratio: number;
}

interface VectorSpec {
  packet_bytes: number;
  cve: string;
  xdp_ns: number;
  xdp_core_mpps: number;
  tc_ns: number;
  tc_core_mpps: number;
  ipt_ns: number;
  ipt_base_mpps: number;
  usr_ns: number;
  usr_base_mpps: number;
}

const VECTOR_SPECS: Record<AttackVector, VectorSpec> = {
  syn_flood: {
    packet_bytes: 64,
    cve: "TCP SYN Flood (RFC 4987 — Stateless Half-Open Exhaustion)",
    xdp_ns: 14.0,
    xdp_core_mpps: 18.5,
    tc_ns: 145.0,
    tc_core_mpps: 3.2,
    ipt_ns: 680.0,
    ipt_base_mpps: 0.46,
    usr_ns: 4200.0,
    usr_base_mpps: 0.085,
  },
  http2_rapid_reset: {
    packet_bytes: 128,
    cve: "CVE-2023-44487 (HTTP/2 RST_STREAM Rapid Reset Zero-Day)",
    xdp_ns: 19.5,
    xdp_core_mpps: 14.0,
    tc_ns: 185.0,
    tc_core_mpps: 2.4,
    ipt_ns: 820.0,
    ipt_base_mpps: 0.36,
    usr_ns: 6800.0,
    usr_base_mpps: 0.042,
  },
  udp_amplification: {
    packet_bytes: 512,
    cve: "UDP Reflection / Amplification Volumetric Flood",
    xdp_ns: 15.0,
    xdp_core_mpps: 17.5,
    tc_ns: 155.0,
    tc_core_mpps: 3.0,
    ipt_ns: 710.0,
    ipt_base_mpps: 0.44,
    usr_ns: 4500.0,
    usr_base_mpps: 0.075,
  },
};

export function simulateXdpDdos(input: Partial<XdpDdosRequest> = {}): XdpDdosResponse {
  const req: XdpDdosRequest = {
    attack_pps_millions: Math.max(1.0, Math.min(40.0, input.attack_pps_millions ?? 25.0)),
    legitimate_pps_millions: Math.max(0.05, Math.min(10.0, input.legitimate_pps_millions ?? 0.85)),
    attack_vector: input.attack_vector ?? "syn_flood",
    nic_speed_gbps: input.nic_speed_gbps ?? 100,
    cpu_cores: Math.max(4, Math.min(128, Math.round(input.cpu_cores ?? 16))),
  };

  const spec = VECTOR_SPECS[req.attack_vector];
  const pktBytes = spec.packet_bytes;
  const wireBitsPerPkt = (pktBytes + 20) * 8;
  const wireRateMaxMpps = (req.nic_speed_gbps * 1e9) / wireBitsPerPkt / 1e6;
  const totalIngressMpps = req.attack_pps_millions + req.legitimate_pps_millions;
  const ingressBwGbps = (totalIngressMpps * 1e6 * wireBitsPerPkt) / 1e9;

  const rssScaling = req.cpu_cores * 0.88;
  const conntrackScaling = Math.pow(req.cpu_cores, 0.42);
  const userspaceScaling = Math.pow(req.cpu_cores, 0.55);

  const layerDefs: Array<[MitigationLayer, string, string, boolean, number, number, number]> = [
    [
      "xdp_native",
      "XDP Native Driver (XDP_DROP)",
      "NIC DMA rx_ring (Pre-sk_buff)",
      false,
      spec.xdp_ns,
      Math.min(wireRateMaxMpps, spec.xdp_core_mpps * rssScaling),
      0.0,
    ],
    [
      "tc_ebpf",
      "TC Ingress eBPF (cls_bpf)",
      "Kernel netif_receive_skb (Post-sk_buff)",
      true,
      spec.tc_ns,
      Math.min(wireRateMaxMpps, spec.tc_core_mpps * rssScaling),
      0.22,
    ],
    [
      "iptables_raw",
      "iptables / Netfilter (PREROUTING)",
      "NF_INET_PRE_ROUTING + nf_conntrack",
      true,
      spec.ipt_ns,
      spec.ipt_base_mpps * conntrackScaling,
      0.78,
    ],
    [
      "userspace_envoy",
      "Userspace L7 Proxy (Envoy Sidecar)",
      "Userspace Socket / HTTP2 Worker Pool",
      true,
      spec.usr_ns,
      spec.usr_base_mpps * userspaceScaling,
      1.0,
    ],
  ];

  let xdpCap = 1.0;
  let iptCap = 1.0;

  const layers: LayerMitigationResult[] = layerDefs.map(
    ([layer, label, hook, skbAlloc, nsPkt, capMpps, podLeakFactor]) => {
      if (layer === "xdp_native") xdpCap = capMpps;
      if (layer === "iptables_raw") iptCap = capMpps;

      const loadRatio = totalIngressMpps / Math.max(capMpps, 0.001);
      let status: "NOMINAL" | "DEGRADED" | "COLLAPSED";
      let droppedAttack: number;
      let leakedAttack: number;
      let legitFwd: number;
      let rxCpuPct: number;
      let podCpuPct: number;
      let verdict: string;

      if (loadRatio <= 0.85) {
        status = "NOMINAL";
        droppedAttack = req.attack_pps_millions;
        leakedAttack = 0.0;
        legitFwd = req.legitimate_pps_millions;
        rxCpuPct = Math.min(98.0, loadRatio * 82.0);
        podCpuPct =
          layer === "xdp_native"
            ? 0.0
            : Math.min(100.0, (req.attack_pps_millions / Math.max(capMpps, 0.001)) * 35.0 * podLeakFactor);
        verdict =
          layer === "xdp_native"
            ? "XDP_DROP in NIC driver ring before sk_buff allocation; Pod cgroups untouched (0% saturation)."
            : "Traffic mitigated within capacity; kernel sk_buff slab churn remains bounded.";
      } else if (loadRatio <= 1.15) {
        status = "DEGRADED";
        const dropEff = Math.max(0.65, 1.0 - (loadRatio - 0.85) * 0.9);
        droppedAttack = req.attack_pps_millions * dropEff;
        leakedAttack = req.attack_pps_millions - droppedAttack;
        const legitDelivery = Math.max(0.45, 1.0 - (loadRatio - 0.85) * 1.4);
        legitFwd = req.legitimate_pps_millions * legitDelivery;
        rxCpuPct = Math.min(99.5, 82.0 + (loadRatio - 0.85) * 58.0);
        podCpuPct =
          layer === "xdp_native"
            ? 0.0
            : Math.min(100.0, 28.0 + (loadRatio - 0.85) * 180.0 * podLeakFactor);
        verdict = "ksoftirqd approaching saturation; RX ring tail-drops impacting legitimate flows.";
      } else {
        status = "COLLAPSED";
        const overloadPenalty = Math.min(0.96, 1.0 - 1.0 / Math.pow(loadRatio, 1.15));
        const handledAttack = Math.min(req.attack_pps_millions, capMpps * 0.55);
        droppedAttack = handledAttack;
        leakedAttack = Math.max(0.0, req.attack_pps_millions - droppedAttack);
        const legitDelivery = Math.max(0.015, (1.0 - overloadPenalty) * 0.45);
        legitFwd = req.legitimate_pps_millions * legitDelivery;
        rxCpuPct = 100.0;
        podCpuPct =
          layer === "xdp_native"
            ? Math.min(18.0, (loadRatio - 1.0) * 10.0)
            : Math.min(100.0, 88.0 + Math.min(12.0, loadRatio * 1.2) * podLeakFactor);
        if (layer === "iptables_raw") {
          verdict = "COLLAPSED: nf_conntrack table exhausted & sk_buff OOM; ksoftirqd livelock at 100% CPU.";
        } else if (layer === "userspace_envoy") {
          verdict = "COLLAPSED: Envoy worker epoll & HTTP/2 stream reset storm exhausted pod CPU & FDs.";
        } else {
          verdict = "COLLAPSED: NIC wire-rate / softirq budget exceeded; rx_missed_errors spiking.";
        }
      }

      const legitPct = (legitFwd / Math.max(req.legitimate_pps_millions, 1e-6)) * 100.0;

      return {
        layer,
        label,
        hook_point: hook,
        sk_buff_allocated: skbAlloc,
        ns_per_packet: roundDigits(nsPkt, 2),
        collapse_threshold_mpps: roundDigits(capMpps, 2),
        dropped_attack_mpps: roundDigits(droppedAttack, 2),
        leaked_attack_mpps: roundDigits(leakedAttack, 2),
        legitimate_forwarded_mpps: roundDigits(legitFwd, 3),
        legitimate_delivery_pct: roundDigits(legitPct, 2),
        nic_rx_cpu_pct: roundDigits(rxCpuPct, 1),
        pod_cpu_saturation_pct: roundDigits(podCpuPct, 1),
        status,
        kernel_verdict: verdict,
      };
    },
  );

  return {
    request: req,
    packet_size_bytes: pktBytes,
    wire_rate_max_mpps: roundDigits(wireRateMaxMpps, 2),
    total_ingress_mpps: roundDigits(totalIngressMpps, 2),
    ingress_bandwidth_gbps: roundDigits(ingressBwGbps, 2),
    cve_reference: spec.cve,
    layers,
    xdp_vs_iptables_capacity_ratio: roundDigits(xdpCap / Math.max(iptCap, 0.001), 2),
  };
}

// ---------------------------------------------------------------------------
// 3. Static eBPF Bytecode Verifier Simulator
// ---------------------------------------------------------------------------

export interface VerifierCheckRequest {
  program_name: string;
  source_code: string;
}

export interface VerifierViolation {
  code: string;
  severity: "ERROR" | "WARNING";
  line: number;
  register_state: string;
  message: string;
}

export interface VerifierTraceStep {
  insn_idx: number;
  bytecode: string;
  register_annotation: string;
  status: "OK" | "FAIL";
}

export interface VerifierCheckResponse {
  program_name: string;
  verdict: "PASS" | "REJECT";
  program_section: string;
  stack_bytes_used: number;
  max_stack_bytes: number;
  estimated_insns: number;
  max_insns_limit: number;
  helpers_used: string[];
  violations: VerifierViolation[];
  register_trace: VerifierTraceStep[];
  summary: string;
}

export interface EbpfPreset {
  id: string;
  name: string;
  title: string;
  expected: "PASS" | "REJECT";
  code: string;
}

export const EBPF_PROGRAM_PRESETS: Record<string, EbpfPreset> = {
  xdp_syn_drop_safe: {
    id: "xdp_syn_drop_safe",
    name: "xdp_syn_shield.bpf.c",
    title: "SAFE // XDP SYN-Flood Dropper",
    expected: "PASS",
    code: `#include <linux/bpf.h>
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
char _license[] SEC("license") = "Dual BSD/GPL";`,
  },
  sk_msg_sockmap_safe: {
    id: "sk_msg_sockmap_safe",
    name: "cilium_sockmap_fastpath.bpf.c",
    title: "SAFE // Cilium Sockmap Redirect",
    expected: "PASS",
    code: `#include <linux/bpf.h>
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
char _license[] SEC("license") = "Dual BSD/GPL";`,
  },
  null_deref_bug: {
    id: "null_deref_bug",
    name: "unsafe_null_deref.bpf.c",
    title: "BUG // Map Lookup NULL Deref",
    expected: "REJECT",
    code: `#include <linux/bpf.h>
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
}`,
  },
  stack_overflow_640b: {
    id: "stack_overflow_640b",
    name: "unsafe_stack_640b.bpf.c",
    title: "BUG // 640B Stack Overflow",
    expected: "REJECT",
    code: `#include <linux/bpf.h>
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
}`,
  },
  unbounded_loop_bug: {
    id: "unbounded_loop_bug",
    name: "unsafe_unbounded_loop.bpf.c",
    title: "BUG // Unbounded Loop (Non-DAG)",
    expected: "REJECT",
    code: `#include <linux/bpf.h>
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
}`,
  },
};

function stripComments(code: string): string {
  const noBlock = code.replace(/\/\*[\s\S]*?\*\//g, (m) => "\n".repeat((m.match(/\n/g) ?? []).length));
  return noBlock.replace(/\/\/[^\n]*/g, "");
}

function findLine(lines: string[], needle: string): number {
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function verifyEbpfProgram(req: VerifierCheckRequest): VerifierCheckResponse {
  const raw = req.source_code;
  const clean = stripComments(raw);
  const lines = clean.split(/\r?\n/);

  const violations: VerifierViolation[] = [];
  const trace: VerifierTraceStep[] = [];

  const secMatch = /SEC\(\s*"([^"]+)"\s*\)/.exec(clean);
  const section = secMatch ? secMatch[1] : "unknown";
  if (!secMatch) {
    violations.push({
      code: "BPF_NO_SEC",
      severity: "WARNING",
      line: 1,
      register_state: "R1=ctx(off=0)",
      message: 'Missing SEC("xdp"|"sk_msg"|"tc") ELF program section attribute.',
    });
  }

  trace.push({
    insn_idx: 0,
    bytecode: `func#${section}: entry (ctx_type=${section})`,
    register_annotation: "R1=ctx(id=0,off=0,imm=0) R10=fp0",
    status: "OK",
  });

  // 1. Helper allowlist & unsafe calls
  const helperSet = new Set<string>();
  const helperRe = /\b(bpf_[a-zA-Z0-9_]+)\s*\(/g;
  let hm: RegExpExecArray | null;
  while ((hm = helperRe.exec(clean)) !== null) {
    helperSet.add(hm[1]);
  }
  const helperCalls = Array.from(helperSet).sort();

  for (const h of helperCalls) {
    if (!ALLOWED_BPF_HELPERS.has(h)) {
      const lineNo = findLine(lines, h);
      violations.push({
        code: "BPF_UNKNOWN_HELPER",
        severity: "ERROR",
        line: lineNo,
        register_state: "R0=inv(id=0)",
        message: `Helper '${h}' is not in kernel BPF_FUNC allowlist for SEC("${section}").`,
      });
      trace.push({
        insn_idx: trace.length * 4,
        bytecode: `(85) call ${h}#-1`,
        register_annotation: `REJECT: unknown/disallowed helper ${h}`,
        status: "FAIL",
      });
    }
  }

  for (const bad of FORBIDDEN_UNSAFE_CALLS) {
    const badRe = new RegExp(`\\b${escapeRegExp(bad)}\\s*\\(`);
    if (badRe.test(clean)) {
      const lineNo = findLine(lines, bad);
      violations.push({
        code: "BPF_UNSAFE_CALL",
        severity: "ERROR",
        line: lineNo,
        register_state: "R1=inv(id=0)",
        message: `Call to non-BPF/unsafe function '${bad}()' forbidden in kernel eBPF sandbox.`,
      });
      trace.push({
        insn_idx: trace.length * 4,
        bytecode: `(85) call ${bad}`,
        register_annotation: `REJECT: illegal call to ${bad}`,
        status: "FAIL",
      });
    }
  }

  // 2. Stack frame budget (MAX_BPF_STACK = 512B)
  let stackBytes = 24;
  const arrayPattern =
    /\b(char|__u8|u8|uint8_t|__s8|short|__u16|u16|uint16_t|__be16|int|__u32|u32|uint32_t|__be32|long|__u64|u64|uint64_t)\s+([a-zA-Z_]\w*)\s*\[\s*(\d+)\s*\]/g;
  let maxArrayLine = 1;
  lines.forEach((line, i) => {
    let am: RegExpExecArray | null;
    arrayPattern.lastIndex = 0;
    while ((am = arrayPattern.exec(line)) !== null) {
      const ctype = am[1];
      const varname = am[2];
      const count = parseInt(am[3], 10);
      const elemSize = C_TYPE_SIZES[ctype] ?? 4;
      stackBytes += elemSize * count;
      maxArrayLine = i + 1;
      trace.push({
        insn_idx: trace.length * 3,
        bytecode: `(bf) r6 = r10; r6 -= ${stackBytes} ; ${varname}[${count}]`,
        register_annotation: `R6=fp-${stackBytes} (stack_depth=${stackBytes}B/${MAX_BPF_STACK_BYTES}B)`,
        status: stackBytes > MAX_BPF_STACK_BYTES ? "FAIL" : "OK",
      });
    }
  });

  const scalarMatches =
    clean.match(/\b(__u64|u64|uint64_t|__u32|u32|uint32_t|__u16|u16|__u8|u8|int|long)\s+[a-zA-Z_]\w*\s*[=;]/g) ??
    [];
  stackBytes += Math.min(64, scalarMatches.length * 8);

  if (stackBytes > MAX_BPF_STACK_BYTES) {
    violations.push({
      code: "BPF_STACK_OVERFLOW",
      severity: "ERROR",
      line: maxArrayLine,
      register_state: `R10=fp0 fp-${stackBytes}`,
      message: `Combined stack depth ${stackBytes} bytes exceeds MAX_BPF_STACK (${MAX_BPF_STACK_BYTES} bytes).`,
    });
  }

  // 3. Packet bounds check
  const touchesPacket =
    clean.includes("ctx->data") && /(eth->|iph->|tcph->|udph->|\*cursor|data\s*\+)/.test(clean);
  if (touchesPacket) {
    trace.push({
      insn_idx: trace.length * 3 + 1,
      bytecode: "(61) r2 = *(u32 *)(r1 +0) ; r3 = *(u32 *)(r1 +4)",
      register_annotation: "R2_w=pkt(id=0,off=0,r=0) R3_w=pkt_end(id=0,off=0)",
      status: "OK",
    });
    const hasBounds =
      /data_end/.test(clean) && /(>|>=|<|<=)\s*data_end|data_end\s*(<|<=|>|>=)/.test(clean);
    if (!hasBounds) {
      violations.push({
        code: "BPF_PKT_OOB",
        severity: "ERROR",
        line: findLine(lines, "ctx->data"),
        register_state: "R2=pkt(id=0,off=0,r=0)",
        message:
          "Packet pointer dereference without dominating 'data_end' bounds check (invalid access to packet, r=0).",
      });
      trace.push({
        insn_idx: trace.length * 3 + 2,
        bytecode: "(71) r4 = *(u8 *)(r2 +0)",
        register_annotation: "REJECT: invalid access to packet, off=0 size=1, R2(r=0) outside packet",
        status: "FAIL",
      });
    } else {
      trace.push({
        insn_idx: trace.length * 3 + 2,
        bytecode: "(2d) if r4 > r3 goto pc+drop_pass",
        register_annotation: "R2=pkt(id=0,off=0,r=34) ; packet bounds proved safe",
        status: "OK",
      });
    }
  }

  // 4. Map lookup NULL check
  const mapLookupRe = /([a-zA-Z_]\w*)\s*=\s*bpf_map_lookup_elem\s*\([^;]*\)/g;
  let ml: RegExpExecArray | null;
  while ((ml = mapLookupRe.exec(clean)) !== null) {
    const varName = ml[1];
    const posAfter = ml.index + ml[0].length;
    const tail = clean.slice(posAfter);
    const lineNo = (clean.slice(0, ml.index).match(/\n/g) ?? []).length + 1;

    trace.push({
      insn_idx: trace.length * 3 + 3,
      bytecode: `(85) call bpf_map_lookup_elem#1 ; ${varName}`,
      register_annotation: "R0_w=map_value_or_null(id=1,off=0,ks=4,vs=8)",
      status: "OK",
    });

    const esc = escapeRegExp(varName);
    const derefRe = new RegExp(
      `(\\*\\s*${esc}\\b|\\b${esc}\\s*->|\\b${esc}\\s*\\[|__sync_fetch_and_add\\s*\\(\\s*${esc}\\b)`,
    );
    const derefM = derefRe.exec(tail);
    if (derefM) {
      const beforeDeref = tail.slice(0, derefM.index);
      const nullGuardRe = new RegExp(
        `if\\s*\\(\\s*!\\s*${esc}\\b|if\\s*\\(\\s*${esc}\\s*\\)|if\\s*\\(\\s*${esc}\\s*==\\s*(NULL|0)\\b|if\\s*\\(\\s*${esc}\\s*!=\\s*(NULL|0)\\b|if\\s*\\(\\s*(NULL|0)\\s*[!=]=\\s*${esc}\\b`,
      );
      if (!nullGuardRe.test(beforeDeref)) {
        const derefLine = lineNo + (beforeDeref.match(/\n/g) ?? []).length;
        violations.push({
          code: "BPF_MAP_NULL_DEREF",
          severity: "ERROR",
          line: derefLine,
          register_state: "R0=map_value_or_null(id=1,off=0)",
          message: `R0 invalid mem access 'map_value_or_null': pointer '${varName}' dereferenced without NULL check.`,
        });
        trace.push({
          insn_idx: trace.length * 3 + 4,
          bytecode: `(79) r5 = *(u64 *)(r0 +0) ; deref ${varName}`,
          register_annotation: "REJECT: R0 invalid mem access 'map_value_or_null'",
          status: "FAIL",
        });
      } else {
        trace.push({
          insn_idx: trace.length * 3 + 4,
          bytecode: `(15) if r0 == 0x0 goto pc+exit ; null guard on ${varName}`,
          register_annotation: "R0=map_value(id=0,off=0,ks=4,vs=8) ; non-null proved",
          status: "OK",
        });
      }
    }
  }

  // 5. Unbounded loops
  const hasUnroll = raw.includes("#pragma unroll");
  const hasBpfLoop = clean.includes("bpf_loop(");

  const whileRe = /\bwhile\s*\(([^)]*)\)/g;
  let wm: RegExpExecArray | null;
  while ((wm = whileRe.exec(clean)) !== null) {
    const cond = wm[1].trim();
    const lineNo = (clean.slice(0, wm.index).match(/\n/g) ?? []).length + 1;
    if (!hasUnroll) {
      violations.push({
        code: "BPF_UNBOUNDED_LOOP",
        severity: "ERROR",
        line: lineNo,
        register_state: "pc_back_edge -> loop_header",
        message: `Unbounded loop 'while (${cond})' creates verifier back-edge; use bpf_loop() or statically bounded #pragma unroll.`,
      });
      trace.push({
        insn_idx: trace.length * 3 + 5,
        bytecode: `(05) goto pc-6 ; back-edge while(${cond})`,
        register_annotation: "REJECT: back-edge from insn violates bounded loop DAG invariant",
        status: "FAIL",
      });
    }
  }

  const forRe = /\bfor\s*\(([^;]*);([^;]*);([^)]*)\)/g;
  let fm: RegExpExecArray | null;
  while ((fm = forRe.exec(clean)) !== null) {
    const cond = fm[2].trim();
    const lineNo = (clean.slice(0, fm.index).match(/\n/g) ?? []).length + 1;
    const hasStaticBound = /(<|<=)\s*\d+/.test(cond);
    if ((cond === "" || !hasStaticBound) && !hasUnroll && !hasBpfLoop) {
      violations.push({
        code: "BPF_UNBOUNDED_LOOP",
        severity: "ERROR",
        line: lineNo,
        register_state: "pc_back_edge -> for_header",
        message: `Unbounded 'for (; ${cond};)' loop without static compile-time upper bound or bpf_loop().`,
      });
      trace.push({
        insn_idx: trace.length * 3 + 5,
        bytecode: `(05) goto pc-8 ; back-edge for(${cond})`,
        register_annotation: "REJECT: unbounded loop cannot prove termination",
        status: "FAIL",
      });
    }
  }

  // 6. Instruction budget
  const nonEmptyLines = lines.filter((ln) => ln.trim().length > 0 && !ln.trim().startsWith("#"));
  const estimatedInsns = Math.max(12, nonEmptyLines.length * 4 + helperCalls.length * 6);
  const hasError = violations.some((v) => v.severity === "ERROR");
  const verdict: "PASS" | "REJECT" = hasError ? "REJECT" : "PASS";

  let summary: string;
  if (verdict === "PASS") {
    trace.push({
      insn_idx: estimatedInsns,
      bytecode: "(95) exit",
      register_annotation: `VERIFIED: processed ${estimatedInsns} insns (limit ${MAX_BPF_INSNS_LIMIT}), stack ${stackBytes}/${MAX_BPF_STACK_BYTES}B`,
      status: "OK",
    });
    summary = `VERIFIER PASS: Safe for kernel JIT load into SEC("${section}"). ${estimatedInsns} BPF insns, ${stackBytes}B/${MAX_BPF_STACK_BYTES}B stack, 0 memory/loop violations.`;
  } else {
    const errCodes = violations
      .filter((v) => v.severity === "ERROR")
      .map((v) => v.code)
      .join(", ");
    summary = `VERIFIER REJECT: Program blocked from kernel load (${errCodes}). Fix all ERROR diagnostics before bpf(BPF_PROG_LOAD).`;
  }

  return {
    program_name: req.program_name,
    verdict,
    program_section: section,
    stack_bytes_used: stackBytes,
    max_stack_bytes: MAX_BPF_STACK_BYTES,
    estimated_insns: estimatedInsns,
    max_insns_limit: MAX_BPF_INSNS_LIMIT,
    helpers_used: helperCalls,
    violations,
    register_trace: trace,
    summary,
  };
}

// ---------------------------------------------------------------------------
// 4. CPU Ring-Buffer Flamegraph Generator
// ---------------------------------------------------------------------------

export interface FlamegraphRequest {
  mode: MeshMode;
  attack_pps_millions: number;
  workload_rps: number;
}

export interface FlamegraphSpan {
  id: string;
  parent_id: string | null;
  symbol: string;
  layer: FlameLayer;
  depth: number;
  start_pct: number;
  width_pct: number;
  samples: number;
  description: string;
}

export interface FlamegraphResponse {
  request: FlamegraphRequest;
  total_samples: number;
  sampling_hz: number;
  app_useful_cpu_pct: number;
  kernel_network_cpu_pct: number;
  proxy_overhead_cpu_pct: number;
  xdp_filter_cpu_pct: number;
  spans: FlamegraphSpan[];
}

export function generateFlamegraph(input: Partial<FlamegraphRequest> = {}): FlamegraphResponse {
  const req: FlamegraphRequest = {
    mode: input.mode ?? "ebpf_sockmap",
    attack_pps_millions: Math.max(0.0, Math.min(40.0, input.attack_pps_millions ?? 25.0)),
    workload_rps: Math.max(1000, Math.min(500000, Math.round(input.workload_rps ?? 50000))),
  };

  const totalSamples = 10_000;
  const attackNorm = req.attack_pps_millions / 40.0;
  const rpsNorm = req.workload_rps / 500_000.0;
  const spans: FlamegraphSpan[] = [];

  const add = (
    id: string,
    parentId: string | null,
    symbol: string,
    layer: FlameLayer,
    depth: number,
    start: number,
    width: number,
    description: string,
  ): void => {
    const w = Math.max(0.0, roundDigits(width, 2));
    const s = roundDigits(start, 2);
    spans.push({
      id,
      parent_id: parentId,
      symbol,
      layer,
      depth,
      start_pct: s,
      width_pct: w,
      samples: Math.round(totalSamples * (w / 100.0)),
      description,
    });
  };

  add(
    "root",
    null,
    "all_cpu_samples (BPF_MAP_TYPE_RINGBUF @ 99Hz)",
    "hardware_nic",
    0,
    0.0,
    100.0,
    "Aggregate kernel + userspace stack traces sampled via perf_event ring buffer",
  );

  if (req.mode === "ebpf_sockmap") {
    const xdpPct = roundDigits(4.5 + attackNorm * 12.5, 2);
    const sockmapPct = roundDigits(7.5 + rpsNorm * 4.5, 2);
    const kernelMiscPct = roundDigits(5.0 + rpsNorm * 2.5, 2);
    const appPct = roundDigits(100.0 - xdpPct - sockmapPct - kernelMiscPct, 2);

    let c = 0.0;
    add("xdp_napi", "root", "mlx5e_napi_poll", "hardware_nic", 1, c, xdpPct, "100GbE NIC NAPI RX ring poll");
    add(
      "xdp_prog",
      "xdp_napi",
      "xdp_do_redirect / xdp_syn_drop_filter",
      "kernel_xdp",
      2,
      c,
      xdpPct * 0.84,
      "JIT-compiled XDP_DROP at driver ring before sk_buff allocation",
    );
    add(
      "xdp_lpm",
      "xdp_prog",
      "bpf_map_lookup_elem (percpu_hash)",
      "bpf_prog",
      3,
      c,
      xdpPct * 0.56,
      "Lock-free per-CPU BPF hash map lookup for SYN blocklist",
    );
    c += xdpPct;

    add(
      "bpf_sock",
      "root",
      "tcp_bpf_sendmsg",
      "kernel_net",
      1,
      c,
      sockmapPct,
      "Kernel socket sendmsg intercepted by Cilium Sockmap",
    );
    add(
      "sk_msg",
      "bpf_sock",
      "cilium_sk_msg_redirect",
      "bpf_prog",
      2,
      c,
      sockmapPct * 0.78,
      "BPF_PROG_TYPE_SK_MSG zero-copy redirect bypassing TCP/IP stack",
    );
    add(
      "wg_kcrypto",
      "sk_msg",
      "wg_packet_encrypt_worker (kernel AEAD)",
      "kernel_xdp",
      3,
      c,
      sockmapPct * 0.42,
      "In-kernel ChaCha20-Poly1305 mTLS/WireGuard node encryption",
    );
    c += sockmapPct;

    add(
      "kern_sched",
      "root",
      "__x64_sys_epoll_wait / schedule",
      "kernel_net",
      1,
      c,
      kernelMiscPct,
      "Lightweight epoll wakeups & scheduler tick",
    );
    c += kernelMiscPct;

    add(
      "k8s_app",
      "root",
      "k8s_app_handler",
      "app_runtime",
      1,
      c,
      appPct,
      "Production business logic executing unstarved in Kubernetes Pod",
    );
    add(
      "app_rpc",
      "k8s_app",
      "grpc_service_dispatch",
      "app_runtime",
      2,
      c,
      appPct * 0.62,
      "gRPC request deserialization & service execution",
    );
    add(
      "app_db",
      "k8s_app",
      "pg_wire_query_exec",
      "app_runtime",
      2,
      c + appPct * 0.62,
      appPct * 0.34,
      "Database query pooling & serialization",
    );

    return {
      request: req,
      total_samples: totalSamples,
      sampling_hz: 99,
      app_useful_cpu_pct: appPct,
      kernel_network_cpu_pct: roundDigits(sockmapPct + kernelMiscPct, 2),
      proxy_overhead_cpu_pct: 0.0,
      xdp_filter_cpu_pct: xdpPct,
      spans,
    };
  }

  let kernNetPct = roundDigits(26.0 + attackNorm * 34.0, 2);
  const proxyPct = roundDigits(Math.min(38.0, 24.0 + rpsNorm * 10.0 + attackNorm * 8.0), 2);
  const appPct = roundDigits(Math.max(6.0, 100.0 - kernNetPct - proxyPct), 2);
  const remainder = roundDigits(100.0 - kernNetPct - proxyPct - appPct, 2);
  kernNetPct = roundDigits(kernNetPct + remainder, 2);

  let c = 0.0;
  add(
    "softirq",
    "root",
    "ksoftirqd / net_rx_action",
    "kernel_net",
    1,
    c,
    kernNetPct,
    "SoftIRQ packet processing storm with full sk_buff allocation",
  );
  const allocW = kernNetPct * 0.32;
  const iptW = kernNetPct * 0.4;
  const tcpW = kernNetPct - allocW - iptW;
  add(
    "alloc_skb",
    "softirq",
    "__alloc_skb / kmem_cache_alloc",
    "kernel_net",
    2,
    c,
    allocW,
    "Per-packet sk_buff kernel slab allocation thrashing L3 cache",
  );
  add(
    "ipt_table",
    "softirq",
    "ipt_do_table / nf_conntrack_in",
    "kernel_net",
    2,
    c + allocW,
    iptW,
    "O(N) iptables rule walk & nf_conntrack global spinlock contention",
  );
  add(
    "tcp_v4",
    "softirq",
    "tcp_v4_rcv (loopback x2)",
    "kernel_net",
    2,
    c + allocW + iptW,
    tcpW,
    "Redundant TCP/IP stack traversals between app and sidecar",
  );
  add(
    "spinlock",
    "ipt_table",
    "native_queued_spin_lock_slowpath",
    "kernel_net",
    3,
    c + allocW,
    iptW * 0.68,
    "Multi-core lock contention inside nf_conntrack hash buckets",
  );
  c += kernNetPct;

  add(
    "envoy_root",
    "root",
    "envoy_worker_event_loop",
    "userspace_proxy",
    1,
    c,
    proxyPct,
    "Userspace Istio Envoy sidecar proxy consuming pod vCPU",
  );
  const h2W = proxyPct * 0.56;
  const tlsW = proxyPct - h2W;
  add(
    "envoy_h2",
    "envoy_root",
    "envoy_http2_parse (nghttp2)",
    "userspace_proxy",
    2,
    c,
    h2W,
    "L7 HTTP/2 frame reassembly, header HPACK & rapid reset pressure",
  );
  add(
    "envoy_tls",
    "envoy_root",
    "boringssl_tls_handshake / copy_to_user",
    "userspace_proxy",
    2,
    c + h2W,
    tlsW,
    "Double userspace mTLS termination & socket buffer copies",
  );
  c += proxyPct;

  add(
    "k8s_app",
    "root",
    "k8s_app_handler",
    "app_runtime",
    1,
    c,
    appPct,
    "Application business logic starved by sidecar & softirq CPU tax",
  );
  add(
    "app_rpc",
    "k8s_app",
    "grpc_service_dispatch",
    "app_runtime",
    2,
    c,
    appPct * 0.72,
    "Application RPC handler waiting on CPU CFS quota",
  );

  return {
    request: req,
    total_samples: totalSamples,
    sampling_hz: 99,
    app_useful_cpu_pct: appPct,
    kernel_network_cpu_pct: kernNetPct,
    proxy_overhead_cpu_pct: proxyPct,
    xdp_filter_cpu_pct: 0.0,
    spans,
  };
}

// ---------------------------------------------------------------------------
// 5. Production CiliumNetworkPolicy YAML & C XDP Program Generators
// ---------------------------------------------------------------------------

export interface PolicyExportConfig {
  namespace: string;
  serviceApp: string;
  allowedClientApp: string;
  ingressPort: number;
  xdpDropThresholdPps: number;
  enforceWireGuard: boolean;
}

export function generateCiliumPolicyYaml(cfg: PolicyExportConfig): string {
  const ns = cfg.namespace.replace(/[^a-z0-9-]/gi, "") || "prod-payments";
  const app = cfg.serviceApp.replace(/[^a-z0-9-]/gi, "") || "ledger-core";
  const client = cfg.allowedClientApp.replace(/[^a-z0-9-]/gi, "") || "api-gateway";
  const port = Math.max(1, Math.min(65535, Math.round(cfg.ingressPort)));

  return `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: stratos-${app}-zero-sidecar-policy
  namespace: ${ns}
  annotations:
    stratos.ebpf/datapath: "sockmap-sk-msg-bypass"
    stratos.ebpf/xdp-ddos-threshold-pps: "${Math.round(cfg.xdpDropThresholdPps)}"
    stratos.ebpf/encryption: "${cfg.enforceWireGuard ? "wireguard-kernel-aead" : "identity-only"}"
spec:
  endpointSelector:
    matchLabels:
      app: ${app}
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: ${client}
            io.kubernetes.pod.namespace: ${ns}
      toPorts:
        - ports:
            - port: "${port}"
              protocol: TCP
          rules:
            http:
              - method: "POST"
                path: "/v1/.*"
              - method: "GET"
                path: "/healthz"
  egress:
    - toEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: kube-system
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: UDP
          rules:
            dns:
              - matchPattern: "*.${ns}.svc.cluster.local"`;
}

export function generateXdpProgramSource(cfg: PolicyExportConfig): string {
  const port = Math.max(1, Math.min(65535, Math.round(cfg.ingressPort)));
  const limitPps = Math.max(1000, Math.round(cfg.xdpDropThresholdPps));

  return `// SPDX-License-Identifier: Dual BSD/GPL
// Stratos eBPF XDP Native Driver DDoS Shield (Pre-sk_buff Drop)
// Target Service: ${cfg.serviceApp} (TCP/${port}) | Threshold: ${limitPps} pps/src
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define TARGET_SVC_PORT ${port}
#define SYN_RATE_LIMIT_PPS ${limitPps}ULL

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 262144);
    __type(key, __u32);
    __type(value, __u64);
} syn_rate_map SEC(".maps");

SEC("xdp")
int stratos_xdp_ddos_shield(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;
    if (iph->protocol != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcph = (void *)iph + (iph->ihl * 4);
    if ((void *)(tcph + 1) > data_end)
        return XDP_PASS;

    if (tcph->dest == bpf_htons(TARGET_SVC_PORT) && tcph->syn && !tcph->ack) {
        __u32 src_ip = iph->saddr;
        __u64 *hits = bpf_map_lookup_elem(&syn_rate_map, &src_ip);
        if (hits) {
            if (*hits > SYN_RATE_LIMIT_PPS)
                return XDP_DROP; /* 14ns driver-ring drop; 0 sk_buff allocated */
            *hits += 1;
        } else {
            __u64 init = 1;
            bpf_map_update_elem(&syn_rate_map, &src_ip, &init, BPF_ANY);
        }
    }
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";`;
}
