import { describe, expect, it } from "vitest";
import {
  EBPF_PROGRAM_PRESETS,
  MAX_BPF_STACK_BYTES,
  compareServiceMesh,
  generateCiliumPolicyYaml,
  generateFlamegraph,
  generateXdpProgramSource,
  simulateXdpDdos,
  verifyEbpfProgram,
} from "./ebpfEngine";

describe("Service Mesh Datapath Physics (Cilium eBPF Sockmap vs Istio Sidecar)", () => {
  it("calibrates default baseline to ~0.18ms eBPF vs ~2.41ms Istio Sidecar", () => {
    const res = compareServiceMesh();
    expect(res.ebpf_sockmap.p99_latency_ms).toBeGreaterThanOrEqual(0.14);
    expect(res.ebpf_sockmap.p99_latency_ms).toBeLessThanOrEqual(0.22);
    expect(res.istio_sidecar.p99_latency_ms).toBeGreaterThanOrEqual(2.2);
    expect(res.istio_sidecar.p99_latency_ms).toBeLessThanOrEqual(2.65);
    expect(res.p99_speedup_factor).toBeGreaterThan(10.0);
  });

  it("reduces socket buffer copies from 6 to 2 and context switches from 8 to 2", () => {
    const res = compareServiceMesh();
    expect(res.istio_sidecar.socket_buffer_copies).toBe(6);
    expect(res.ebpf_sockmap.socket_buffer_copies).toBe(2);
    expect(res.istio_sidecar.context_switches_per_hop).toBe(8);
    expect(res.ebpf_sockmap.context_switches_per_hop).toBe(2);
    expect(res.ebpf_sockmap.tcp_ip_stack_traversals).toBe(0);
    expect(res.istio_sidecar.tcp_ip_stack_traversals).toBe(4);
  });

  it("proves 99%+ cluster memory savings at 2,000 pods across 40 nodes", () => {
    const res = compareServiceMesh({ pod_count: 2000, node_count: 40 });
    expect(res.istio_sidecar.cluster_memory_mb).toBeCloseTo(130960.0, 1);
    expect(res.ebpf_sockmap.cluster_memory_mb).toBeCloseTo(960.0, 1);
    expect(res.memory_reduction_pct).toBeGreaterThan(99.0);
  });

  it("scales iptables O(N) latency with pod count while BPF_MAP_TYPE_SOCKHASH stays O(1)", () => {
    const small = compareServiceMesh({ pod_count: 20, node_count: 2 });
    const large = compareServiceMesh({ pod_count: 2000, node_count: 40 });
    expect(large.istio_sidecar.p50_latency_us).toBeGreaterThan(small.istio_sidecar.p50_latency_us + 200);
    expect(large.ebpf_sockmap.p50_latency_us).toBeCloseTo(small.ebpf_sockmap.p50_latency_us, 2);
  });

  it("lowers latency for both modes when mTLS encryption is disabled", () => {
    const mtlsOn = compareServiceMesh({ mtls_enabled: true });
    const mtlsOff = compareServiceMesh({ mtls_enabled: false });
    expect(mtlsOff.istio_sidecar.p50_latency_us).toBeLessThan(mtlsOn.istio_sidecar.p50_latency_us);
    expect(mtlsOff.ebpf_sockmap.p50_latency_us).toBeLessThan(mtlsOn.ebpf_sockmap.p50_latency_us);
  });

  it("emits 8 monotone pod tiers in scaling_curve", () => {
    const res = compareServiceMesh({ pod_count: 500, node_count: 20 });
    expect(res.scaling_curve).toHaveLength(8);
    expect(res.scaling_curve.map((p) => p.pod_count)).toEqual([10, 50, 100, 250, 500, 1000, 1500, 2000]);
    for (const pt of res.scaling_curve) {
      expect(pt.sidecar_memory_mb).toBeGreaterThan(pt.ebpf_memory_mb);
      expect(pt.sidecar_p99_ms).toBeGreaterThan(pt.ebpf_p99_ms);
    }
  });

  it("clamps node_count to pod_count if node_count > pod_count", () => {
    const res = compareServiceMesh({ pod_count: 16, node_count: 100 });
    expect(res.request.node_count).toBe(16);
  });
});

describe("XDP DDoS Mitigation Physics (SYN-Flood, HTTP/2 Rapid Reset, UDP Amp)", () => {
  it("drops 25M pps SYN-Flood at XDP NIC driver with 0% Pod CPU while iptables collapses", () => {
    const res = simulateXdpDdos({
      attack_pps_millions: 25.0,
      legitimate_pps_millions: 0.85,
      attack_vector: "syn_flood",
      nic_speed_gbps: 100,
      cpu_cores: 16,
    });
    const xdp = res.layers.find((l) => l.layer === "xdp_native")!;
    const ipt = res.layers.find((l) => l.layer === "iptables_raw")!;
    const usr = res.layers.find((l) => l.layer === "userspace_envoy")!;

    expect(xdp.sk_buff_allocated).toBe(false);
    expect(xdp.ns_per_packet).toBe(14.0);
    expect(xdp.status).toBe("NOMINAL");
    expect(xdp.pod_cpu_saturation_pct).toBe(0.0);
    expect(xdp.legitimate_delivery_pct).toBe(100.0);
    expect(xdp.dropped_attack_mpps).toBe(25.0);

    expect(ipt.sk_buff_allocated).toBe(true);
    expect(ipt.collapse_threshold_mpps).toBeGreaterThanOrEqual(1.2);
    expect(ipt.collapse_threshold_mpps).toBeLessThanOrEqual(1.8);
    expect(ipt.status).toBe("COLLAPSED");
    expect(ipt.legitimate_delivery_pct).toBeLessThan(20.0);

    expect(usr.status).toBe("COLLAPSED");
    expect(res.xdp_vs_iptables_capacity_ratio).toBeGreaterThan(50.0);
  });

  it("models CVE-2023-44487 HTTP/2 Rapid Reset collapsing Envoy while XDP remains NOMINAL", () => {
    const res = simulateXdpDdos({ attack_pps_millions: 15.0, attack_vector: "http2_rapid_reset" });
    expect(res.cve_reference).toContain("CVE-2023-44487");
    const xdp = res.layers.find((l) => l.layer === "xdp_native")!;
    const usr = res.layers.find((l) => l.layer === "userspace_envoy")!;
    expect(xdp.status).toBe("NOMINAL");
    expect(usr.status).toBe("COLLAPSED");
    expect(usr.collapse_threshold_mpps).toBeLessThan(0.35);
  });

  it("computes accurate 100GbE wire-rate Mpps for 512B UDP amplification packets", () => {
    const res = simulateXdpDdos({
      attack_pps_millions: 10.0,
      attack_vector: "udp_amplification",
      nic_speed_gbps: 100,
    });
    expect(res.packet_size_bytes).toBe(512);
    expect(res.wire_rate_max_mpps).toBeGreaterThan(23.0);
    expect(res.wire_rate_max_mpps).toBeLessThan(24.0);
  });

  it("caps XDP capacity at 10GbE physical wire rate (14.88 Mpps for 64B frames)", () => {
    const res = simulateXdpDdos({
      attack_pps_millions: 25.0,
      attack_vector: "syn_flood",
      nic_speed_gbps: 10,
      cpu_cores: 16,
    });
    expect(res.wire_rate_max_mpps).toBeCloseTo(14.88, 1);
    const xdp = res.layers.find((l) => l.layer === "xdp_native")!;
    expect(xdp.status).toBe("COLLAPSED");
  });

  it("handles 40M pps extreme flood on 100GbE 16-core host at XDP native layer", () => {
    const res = simulateXdpDdos({
      attack_pps_millions: 40.0,
      legitimate_pps_millions: 1.0,
      attack_vector: "syn_flood",
      nic_speed_gbps: 100,
      cpu_cores: 16,
    });
    const xdp = res.layers.find((l) => l.layer === "xdp_native")!;
    expect(xdp.status).toBe("NOMINAL");
    expect(xdp.dropped_attack_mpps).toBe(40.0);
  });
});

describe("Static eBPF Bytecode Verifier Simulator", () => {
  it("PASSES safe XDP SYN-Flood dropper preset", () => {
    const p = EBPF_PROGRAM_PRESETS.xdp_syn_drop_safe;
    const res = verifyEbpfProgram({ program_name: p.name, source_code: p.code });
    expect(res.verdict).toBe("PASS");
    expect(res.program_section).toBe("xdp");
    expect(res.stack_bytes_used).toBeLessThanOrEqual(MAX_BPF_STACK_BYTES);
    expect(res.helpers_used).toContain("bpf_map_lookup_elem");
  });

  it("PASSES safe Cilium sk_msg Sockmap redirect preset", () => {
    const p = EBPF_PROGRAM_PRESETS.sk_msg_sockmap_safe;
    const res = verifyEbpfProgram({ program_name: p.name, source_code: p.code });
    expect(res.verdict).toBe("PASS");
    expect(res.program_section).toBe("sk_msg");
    expect(res.helpers_used).toContain("bpf_msg_redirect_hash");
  });

  it("REJECTS map lookup dereference without NULL guard", () => {
    const p = EBPF_PROGRAM_PRESETS.null_deref_bug;
    const res = verifyEbpfProgram({ program_name: p.name, source_code: p.code });
    expect(res.verdict).toBe("REJECT");
    expect(res.violations.map((v) => v.code)).toContain("BPF_MAP_NULL_DEREF");
    expect(res.register_trace.some((t) => t.status === "FAIL")).toBe(true);
  });

  it("REJECTS 640-byte stack frame overflow exceeding MAX_BPF_STACK (512B)", () => {
    const p = EBPF_PROGRAM_PRESETS.stack_overflow_640b;
    const res = verifyEbpfProgram({ program_name: p.name, source_code: p.code });
    expect(res.verdict).toBe("REJECT");
    expect(res.stack_bytes_used).toBeGreaterThan(512);
    expect(res.violations.map((v) => v.code)).toContain("BPF_STACK_OVERFLOW");
  });

  it("REJECTS unbounded while loop violating DAG termination", () => {
    const p = EBPF_PROGRAM_PRESETS.unbounded_loop_bug;
    const res = verifyEbpfProgram({ program_name: p.name, source_code: p.code });
    expect(res.verdict).toBe("REJECT");
    expect(res.violations.map((v) => v.code)).toContain("BPF_UNBOUNDED_LOOP");
  });

  it("REJECTS packet access missing data_end bounds check", () => {
    const res = verifyEbpfProgram({
      program_name: "oob.bpf.c",
      source_code: `SEC("xdp") int f(struct xdp_md *ctx) { void *data = (void*)(long)ctx->data; struct ethhdr *eth = data; return eth->h_proto ? XDP_DROP : XDP_PASS; }`,
    });
    expect(res.verdict).toBe("REJECT");
    expect(res.violations.map((v) => v.code)).toContain("BPF_PKT_OOB");
  });

  it("REJECTS unknown BPF helper and unsafe malloc() call", () => {
    const res = verifyEbpfProgram({
      program_name: "bad.bpf.c",
      source_code: `SEC("xdp") int f(struct xdp_md *ctx) { void *x = malloc(64); bpf_nonexistent_helper(x); return XDP_PASS; }`,
    });
    expect(res.verdict).toBe("REJECT");
    const codes = res.violations.map((v) => v.code);
    expect(codes).toContain("BPF_UNSAFE_CALL");
    expect(codes).toContain("BPF_UNKNOWN_HELPER");
  });

  it("PASSES statically bounded for loop with numeric upper bound", () => {
    const res = verifyEbpfProgram({
      program_name: "bounded_for.bpf.c",
      source_code: `SEC("xdp") int f(struct xdp_md *ctx) { __u32 s = 0; for (int i = 0; i < 8; i++) { s += i; } return XDP_PASS; }`,
    });
    expect(res.verdict).toBe("PASS");
  });
});

describe("CPU Ring-Buffer Flamegraph & Policy Export Generators", () => {
  it("preserves >65% useful k8s_app_handler CPU in eBPF mode under 25M pps flood", () => {
    const res = generateFlamegraph({ mode: "ebpf_sockmap", attack_pps_millions: 25.0, workload_rps: 50000 });
    expect(res.total_samples).toBe(10000);
    expect(res.proxy_overhead_cpu_pct).toBe(0.0);
    expect(res.app_useful_cpu_pct).toBeGreaterThan(65.0);
    expect(res.spans.some((s) => s.symbol === "k8s_app_handler")).toBe(true);
    expect(res.spans.some((s) => s.symbol.includes("xdp_do_redirect"))).toBe(true);
  });

  it("starves k8s_app_handler under 30% in sidecar mode during 25M pps flood", () => {
    const res = generateFlamegraph({ mode: "istio_sidecar", attack_pps_millions: 25.0, workload_rps: 50000 });
    expect(res.proxy_overhead_cpu_pct).toBeGreaterThan(25.0);
    expect(res.kernel_network_cpu_pct).toBeGreaterThan(40.0);
    expect(res.app_useful_cpu_pct).toBeLessThan(30.0);
    expect(res.spans.some((s) => s.symbol.includes("envoy_http2_parse"))).toBe(true);
    expect(res.spans.some((s) => s.symbol.includes("tcp_v4_rcv"))).toBe(true);
  });

  it("generates valid CiliumNetworkPolicy YAML with configured labels and port", () => {
    const yaml = generateCiliumPolicyYaml({
      namespace: "prod-trading",
      serviceApp: "order-matcher",
      allowedClientApp: "edge-router",
      ingressPort: 8443,
      xdpDropThresholdPps: 50000,
      enforceWireGuard: true,
    });
    expect(yaml).toContain("kind: CiliumNetworkPolicy");
    expect(yaml).toContain("namespace: prod-trading");
    expect(yaml).toContain("app: order-matcher");
    expect(yaml).toContain('port: "8443"');
    expect(yaml).toContain("wireguard-kernel-aead");
  });

  it("generates C XDP dropper source that passes our own eBPF verifier", () => {
    const src = generateXdpProgramSource({
      namespace: "prod-payments",
      serviceApp: "ledger-core",
      allowedClientApp: "api-gateway",
      ingressPort: 8080,
      xdpDropThresholdPps: 100000,
      enforceWireGuard: true,
    });
    const check = verifyEbpfProgram({ program_name: "exported_xdp.bpf.c", source_code: src });
    expect(check.verdict).toBe("PASS");
    expect(src).toContain("return XDP_DROP;");
  });
});
