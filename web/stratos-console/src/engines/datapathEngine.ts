/**
 * Lightweight Core Datapath & XDP DDoS Physics Engine (Eager Entry Slice).
 *
 * Extracted so the initial Vite entry bundle stays ultra-compact while heavy
 * Verifier, Flamegraph, Tetragon, and Maglev workbenches load lazily on demand.
 */

export type AttackVector = "syn_flood" | "http2_rapid_reset" | "udp_amplification";
export type MeshMode = "ebpf_sockmap" | "istio_sidecar";
export type MitigationLayer = "xdp_native" | "tc_ebpf" | "iptables_raw" | "userspace_envoy";
export type StageDomain = "userspace_app" | "kernel_ebpf" | "kernel_netfilter" | "userspace_sidecar";

export function roundDigits(val: number, digits = 2): number {
  const factor = Math.pow(10, digits);
  return Math.round((val + 1e-12) * factor) / factor;
}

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

export type NicSpeedGbps = 10 | 25 | 40 | 100 | 400;

export interface XdpDdosRequest {
  attack_pps_millions: number;
  legitimate_pps_millions: number;
  attack_vector: AttackVector;
  nic_speed_gbps: NicSpeedGbps;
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
// 3. Wave 11: Per-Packet CPU Cycle Budget & Token-Bucket XDP SYN-Flood Limiter
// ---------------------------------------------------------------------------

export interface LayerCycleBudgetRequest {
  attack_vector: AttackVector;
  nic_speed_gbps: NicSpeedGbps;
  cpu_cores: number;
  cpu_ghz: number;
}

export interface LayerCycleSpec {
  layer: MitigationLayer;
  ns_per_packet: number;
  cpu_cycles_per_packet: number;
  single_core_max_mpps: number;
  effective_capacity_mpps: number;
  wire_rate_coverage_pct: number;
  sk_buff_allocated: boolean;
}

export interface LayerCycleBudgetResponse {
  request: LayerCycleBudgetRequest;
  packet_size_bytes: number;
  wire_rate_max_mpps: number;
  xdp_vs_tc_cycle_ratio: number;
  xdp_vs_iptables_cycle_ratio: number;
  xdp_vs_envoy_cycle_ratio: number;
  layers: LayerCycleSpec[];
}

export function evaluateLayerCycleBudget(
  input: Partial<LayerCycleBudgetRequest> = {},
): LayerCycleBudgetResponse {
  const req: LayerCycleBudgetRequest = {
    attack_vector: input.attack_vector ?? "syn_flood",
    nic_speed_gbps: input.nic_speed_gbps ?? 400,
    cpu_cores: Math.max(4, Math.min(128, Math.round(input.cpu_cores ?? 16))),
    cpu_ghz: Math.max(1.5, Math.min(5.5, input.cpu_ghz ?? 3.0)),
  };

  const spec = VECTOR_SPECS[req.attack_vector];
  const pktBytes = spec.packet_bytes;
  const wireBitsPerPkt = (pktBytes + 20) * 8;
  const wireRateMaxMpps = (req.nic_speed_gbps * 1e9) / wireBitsPerPkt / 1e6;

  const rssScaling = req.cpu_cores * 0.88;
  const conntrackScaling = Math.pow(req.cpu_cores, 0.42);
  const userspaceScaling = Math.pow(req.cpu_cores, 0.55);

  const defs: Array<[MitigationLayer, number, number, boolean]> = [
    ["xdp_native", spec.xdp_ns, Math.min(wireRateMaxMpps, spec.xdp_core_mpps * rssScaling), false],
    ["tc_ebpf", spec.tc_ns, Math.min(wireRateMaxMpps, spec.tc_core_mpps * rssScaling), true],
    ["iptables_raw", spec.ipt_ns, spec.ipt_base_mpps * conntrackScaling, true],
    ["userspace_envoy", spec.usr_ns, spec.usr_base_mpps * userspaceScaling, true],
  ];

  const layers: LayerCycleSpec[] = defs.map(([layer, nsPkt, capMpps, skb]) => {
    const cycles = nsPkt * req.cpu_ghz;
    const singleCore = 1000.0 / Math.max(nsPkt, 0.1);
    const coverage = Math.min(100.0, (capMpps / Math.max(wireRateMaxMpps, 1e-6)) * 100.0);
    return {
      layer,
      ns_per_packet: roundDigits(nsPkt, 2),
      cpu_cycles_per_packet: roundDigits(cycles, 1),
      single_core_max_mpps: roundDigits(singleCore, 2),
      effective_capacity_mpps: roundDigits(capMpps, 2),
      wire_rate_coverage_pct: roundDigits(coverage, 2),
      sk_buff_allocated: skb,
    };
  });

  return {
    request: req,
    packet_size_bytes: pktBytes,
    wire_rate_max_mpps: roundDigits(wireRateMaxMpps, 2),
    xdp_vs_tc_cycle_ratio: roundDigits(spec.tc_ns / Math.max(spec.xdp_ns, 0.1), 2),
    xdp_vs_iptables_cycle_ratio: roundDigits(spec.ipt_ns / Math.max(spec.xdp_ns, 0.1), 2),
    xdp_vs_envoy_cycle_ratio: roundDigits(spec.usr_ns / Math.max(spec.xdp_ns, 0.1), 2),
    layers,
  };
}

export interface XdpTokenBucketRequest {
  incoming_syn_mpps: number;
  refill_rate_mpps: number;
  burst_tokens_millions: number;
  window_seconds: number;
  cpu_ghz: number;
}

export interface XdpTokenBucketResponse {
  request: XdpTokenBucketRequest;
  total_syn_packets_m: number;
  available_tokens_m: number;
  passed_packets_m: number;
  dropped_packets_m: number;
  drop_ratio_pct: number;
  pass_ratio_pct: number;
  effective_drop_mpps: number;
  xdp_cycles_per_drop: number;
  iptables_cycles_per_drop: number;
  cycle_savings_factor: number;
  sk_buff_slab_saved_gb_per_sec: number;
  verdict: "XDP_SHIELD_HOLDING" | "NOMINAL_PASS_THROUGH";
}

export function evaluateXdpTokenBucket(
  input: Partial<XdpTokenBucketRequest> = {},
): XdpTokenBucketResponse {
  const req: XdpTokenBucketRequest = {
    incoming_syn_mpps: Math.max(0.1, Math.min(400.0, input.incoming_syn_mpps ?? 25.0)),
    refill_rate_mpps: Math.max(0.01, Math.min(100.0, input.refill_rate_mpps ?? 0.5)),
    burst_tokens_millions: Math.max(0.0, Math.min(50.0, input.burst_tokens_millions ?? 0.25)),
    window_seconds: Math.max(0.1, Math.min(60.0, input.window_seconds ?? 1.0)),
    cpu_ghz: Math.max(1.5, Math.min(5.5, input.cpu_ghz ?? 3.0)),
  };

  const totalPkts = req.incoming_syn_mpps * req.window_seconds;
  const availTokens = req.burst_tokens_millions + req.refill_rate_mpps * req.window_seconds;
  const passed = Math.min(totalPkts, availTokens);
  const dropped = Math.max(0.0, totalPkts - passed);
  const dropRatio = (dropped / Math.max(totalPkts, 1e-9)) * 100.0;
  const passRatio = (passed / Math.max(totalPkts, 1e-9)) * 100.0;
  const effDropMpps = dropped / req.window_seconds;

  const xdpCycles = 14.0 * req.cpu_ghz;
  const iptCycles = 680.0 * req.cpu_ghz;
  const cycleSavings = 680.0 / 14.0;
  const slabSavedGbS = (effDropMpps * 1e6 * 256.0) / 1e9;
  const verdict: "XDP_SHIELD_HOLDING" | "NOMINAL_PASS_THROUGH" =
    dropped > 0.0 ? "XDP_SHIELD_HOLDING" : "NOMINAL_PASS_THROUGH";

  return {
    request: req,
    total_syn_packets_m: roundDigits(totalPkts, 4),
    available_tokens_m: roundDigits(availTokens, 4),
    passed_packets_m: roundDigits(passed, 4),
    dropped_packets_m: roundDigits(dropped, 4),
    drop_ratio_pct: roundDigits(dropRatio, 2),
    pass_ratio_pct: roundDigits(passRatio, 2),
    effective_drop_mpps: roundDigits(effDropMpps, 3),
    xdp_cycles_per_drop: roundDigits(xdpCycles, 1),
    iptables_cycles_per_drop: roundDigits(iptCycles, 1),
    cycle_savings_factor: roundDigits(cycleSavings, 2),
    sk_buff_slab_saved_gb_per_sec: roundDigits(slabSavedGbS, 3),
    verdict,
  };
}
