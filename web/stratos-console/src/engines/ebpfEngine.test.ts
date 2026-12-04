import { describe, expect, it } from "vitest";
import indexHtml from "../../index.html?raw";
import appSrc from "../App.tsx?raw";
import {
  EBPF_PROGRAM_PRESETS,
  MAX_BPF_STACK_BYTES,
  TETRAGON_ATTACK_PRESETS,
  buildMaglevLookupTable,
  compareServiceMesh,
  evaluateTetragonSyscall,
  generateCiliumMaglevConfigYaml,
  generateCiliumPolicyYaml,
  generateFlamegraph,
  generateTetragonTracingPolicyYaml,
  generateXdpProgramSource,
  isIpv4InCidrs,
  runTetragonAuditSuite,
  simulateMaglevAndEncryption,
  simulateXdpDdos,
  verifyEbpfProgram,
} from "./ebpfEngine";
import { DICTIONARIES } from "../i18n";

const ALL_SOURCE_MODULES = import.meta.glob<string>("../**/*.{ts,tsx}", {
  query: "?raw",
  import: "default",
  eager: true,
});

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

describe("Tetragon Runtime Syscall Guard & Zero-Trust K8s Audit (v2.0)", () => {
  it("blocks container breakout execve(/bin/sh) synchronously with SIGKILL before userspace return", () => {
    const res = evaluateTetragonSyscall({
      policy: { enforcement_mode: "enforce_sigkill" },
      event: TETRAGON_ATTACK_PRESETS.container_breakout_execve.event,
    });
    expect(res.verdict).toBe("SIGKILL_BLOCKED");
    expect(res.matched_rule_id).toBe("TETRAGON_RULE_EXECVE_SHELL_ESCAPE");
    expect(res.kernel_hook).toBe("kprobe/__x64_sys_execve");
    expect(res.enforcement_action).toBe("Sigkill");
    expect(res.prevented_before_userspace_return).toBe(true);
    expect(res.blast_radius_score).toBe(0);
    expect(res.kernel_decision_us).toBeLessThan(1.0);
  });

  it("blocks /etc/shadow credential read via lsm/file_open (security_file_open)", () => {
    const res = evaluateTetragonSyscall({
      policy: { enforcement_mode: "enforce_sigkill" },
      event: TETRAGON_ATTACK_PRESETS.etc_shadow_credential_read.event,
    });
    expect(res.verdict).toBe("SIGKILL_BLOCKED");
    expect(res.matched_rule_id).toBe("TETRAGON_RULE_FILE_SHADOW_CRED_READ");
    expect(res.mitre_attack_id).toContain("T1003.008");
    expect(res.prevented_before_userspace_return).toBe(true);
    expect(res.blast_radius_score).toBe(0);
  });

  it("blocks reverse shell tcp_connect to non-allowlisted external CIDR", () => {
    const res = evaluateTetragonSyscall({
      policy: {
        enforcement_mode: "enforce_sigkill",
        allowed_egress_cidrs: ["10.96.0.0/12", "10.244.0.0/16"],
      },
      event: TETRAGON_ATTACK_PRESETS.reverse_shell_egress_cidr.event,
    });
    expect(res.verdict).toBe("SIGKILL_BLOCKED");
    expect(res.matched_rule_id).toBe("TETRAGON_RULE_EGRESS_NON_ALLOWLIST_CIDR");
    expect(res.kernel_hook).toBe("kprobe/tcp_connect");
    expect(res.prevented_before_userspace_return).toBe(true);
  });

  it("allows benign internal cluster DB tcp_connect inside allowlisted CIDR", () => {
    const res = evaluateTetragonSyscall({
      policy: {
        enforcement_mode: "enforce_sigkill",
        allowed_egress_cidrs: ["10.96.0.0/12", "10.244.0.0/16"],
      },
      event: TETRAGON_ATTACK_PRESETS.benign_postgres_egress.event,
    });
    expect(res.verdict).toBe("ALLOWED");
    expect(res.enforcement_action).toBe("Allow");
    expect(res.blast_radius_score).toBe(0);
  });

  it("blocks ptrace process injection with SIGKILL in kernel", () => {
    const res = evaluateTetragonSyscall({
      policy: { enforcement_mode: "enforce_sigkill" },
      event: TETRAGON_ATTACK_PRESETS.ptrace_process_injection.event,
    });
    expect(res.verdict).toBe("SIGKILL_BLOCKED");
    expect(res.matched_rule_id).toBe("TETRAGON_RULE_PTRACE_INJECTION");
    expect(res.mitre_attack_id).toContain("T1055.008");
    expect(res.prevented_before_userspace_return).toBe(true);
  });

  it("blocks Kubernetes ServiceAccount JWT token theft (T1552.007)", () => {
    const res = evaluateTetragonSyscall({
      policy: { enforcement_mode: "enforce_sigkill" },
      event: TETRAGON_ATTACK_PRESETS.k8s_sa_token_exfil.event,
    });
    expect(res.verdict).toBe("SIGKILL_BLOCKED");
    expect(res.matched_rule_id).toBe("TETRAGON_RULE_K8S_SA_TOKEN_EXFIL");
    expect(res.mitre_attack_id).toContain("T1552.007");
  });

  it("exposes syscall leak in audit_only mode (Post without Sigkill)", () => {
    const res = evaluateTetragonSyscall({
      policy: { enforcement_mode: "audit_only" },
      event: TETRAGON_ATTACK_PRESETS.etc_shadow_credential_read.event,
    });
    expect(res.verdict).toBe("AUDIT_ALERT_LEAKED");
    expect(res.prevented_before_userspace_return).toBe(false);
    expect(res.blast_radius_score).toBeGreaterThanOrEqual(85);
    expect(res.kill_chain_timeline.some((s) => s.status === "BREACHED")).toBe(true);
  });

  it("demonstrates >20ms async TOCTOU race breach under legacy userspace_falco mode", () => {
    const res = evaluateTetragonSyscall({
      policy: { enforcement_mode: "userspace_falco" },
      event: TETRAGON_ATTACK_PRESETS.container_breakout_execve.event,
    });
    expect(res.verdict).toBe("USERSPACE_RACE_BREACH");
    expect(res.prevented_before_userspace_return).toBe(false);
    expect(res.kernel_decision_us).toBeGreaterThan(20_000);
    expect(res.blast_radius_score).toBeGreaterThanOrEqual(65);
  });

  it("scores 100/HARDENED under full SIGKILL suite and degrades when guards disabled", () => {
    const hardened = runTetragonAuditSuite({ enforcement_mode: "enforce_sigkill" });
    expect(hardened.total_probes).toBe(6);
    expect(hardened.threats_blocked_in_kernel).toBe(5);
    expect(hardened.benign_allowed).toBe(1);
    expect(hardened.zero_trust_posture_score).toBe(100);
    expect(hardened.compliance_grade).toBe("HARDENED");

    const partial = runTetragonAuditSuite({ enforcement_mode: "enforce_sigkill", block_ptrace: false });
    expect(partial.zero_trust_posture_score).toBe(82);
    expect(partial.compliance_grade).toBe("PARTIAL");

    const exposed = runTetragonAuditSuite({ enforcement_mode: "audit_only" });
    expect(exposed.zero_trust_posture_score).toBe(40);
    expect(exposed.compliance_grade).toBe("EXPOSED");
  });

  it("generates valid cilium.io/v1alpha1 TracingPolicyNamespaced YAML with kprobes", () => {
    const yaml = generateTetragonTracingPolicyYaml({
      namespace: "prod-clearing",
      pod_selector: "app=settlement-api",
      enforcement_mode: "enforce_sigkill",
      allowed_egress_cidrs: ["10.120.0.0/16"],
    });
    expect(yaml).toContain("apiVersion: cilium.io/v1alpha1");
    expect(yaml).toContain("kind: TracingPolicyNamespaced");
    expect(yaml).toContain("namespace: prod-clearing");
    expect(yaml).toContain("app: settlement-api");
    expect(yaml).toContain("action: Sigkill");
    expect(yaml).toContain("__x64_sys_execve");
    expect(yaml).toContain("security_file_open");
    expect(yaml).toContain("tcp_connect");
    expect(yaml).toContain("__x64_sys_ptrace");
    expect(yaml).toContain("10.120.0.0/16");
  });

  it("matches IPv4 CIDR bitmasks accurately across edge prefixes", () => {
    expect(isIpv4InCidrs("10.96.14.22", ["10.96.0.0/12"])).toBe(true);
    expect(isIpv4InCidrs("10.111.255.254", ["10.96.0.0/12"])).toBe(true);
    expect(isIpv4InCidrs("10.112.0.1", ["10.96.0.0/12"])).toBe(false);
    expect(isIpv4InCidrs("185.220.101.42", ["10.96.0.0/12", "10.244.0.0/16"])).toBe(false);
    expect(isIpv4InCidrs("192.168.1.5", ["192.168.1.5/32"])).toBe(true);
    expect(isIpv4InCidrs("999.1.1.1", ["0.0.0.0/0"])).toBe(false);
  });

  it("passes #pragma unroll bounded loop in static eBPF verifier", () => {
    const res = verifyEbpfProgram({
      program_name: "unroll.bpf.c",
      source_code: `SEC("xdp") int f(struct xdp_md *ctx) { __u32 s = 0; #pragma unroll\n for (int i = 0; i < 16; i++) { s += i; } return XDP_PASS; }`,
    });
    expect(res.verdict).toBe("PASS");
  });

  it("maintains strict EN/VI i18n dictionary key parity with zero emojis", () => {
    const collectLeafStrings = (obj: Record<string, unknown>, prefix = ""): Array<[string, string]> => {
      const out: Array<[string, string]> = [];
      for (const [k, v] of Object.entries(obj)) {
        const path = prefix ? `${prefix}.${k}` : k;
        if (typeof v === "string") {
          out.push([path, v]);
        } else if (v && typeof v === "object") {
          out.push(...collectLeafStrings(v as Record<string, unknown>, path));
        }
      }
      return out;
    };

    const enLeaves = collectLeafStrings(DICTIONARIES.en as unknown as Record<string, unknown>);
    const viLeaves = collectLeafStrings(DICTIONARIES.vi as unknown as Record<string, unknown>);
    expect(enLeaves.map(([k]) => k)).toEqual(viLeaves.map(([k]) => k));
    expect(enLeaves.length).toBeGreaterThan(80);
    const emojiRe = /\p{Extended_Pictographic}/u;
    for (const [, val] of [...enLeaves, ...viLeaves]) {
      expect(val.trim().length).toBeGreaterThan(0);
      expect(emojiRe.test(val)).toBe(false);
    }
  });
});

describe("Cilium Kernel WireGuard & eBPF Maglev L4 Consistent Hashing (v3.0)", () => {
  it("matches Python backend bit-for-bit on 12-pod single-drain Maglev golden vectors", () => {
    const res = simulateMaglevAndEncryption({
      backend_pods: 12,
      failed_backend_count: 1,
      table_size: 1021,
      active_flows: 10000,
    });
    expect(res.maglev_disrupted_flows).toBe(1161);
    expect(res.maglev_disruption_pct).toBe(11.61);
    expect(res.modulo_disrupted_flows).toBe(9147);
    expect(res.modulo_disruption_pct).toBe(91.47);
    expect(res.maglev_max_load_skew_pct).toBe(0.08);
    expect(res.disruption_reduction_factor).toBe(7.88);
    expect(res.backends[0].maglev_slots_after).toBe(93);
    expect(res.backends[0].maglev_flows_after).toBe(909);
  });

  it("matches Python backend bit-for-bit on 16-pod single-drain Maglev (M=2039) golden vectors", () => {
    const res = simulateMaglevAndEncryption({
      backend_pods: 16,
      failed_backend_count: 1,
      table_size: 2039,
      active_flows: 10000,
    });
    expect(res.maglev_disrupted_flows).toBe(814);
    expect(res.maglev_disruption_pct).toBe(8.14);
    expect(res.modulo_disrupted_flows).toBe(9422);
    expect(res.modulo_disruption_pct).toBe(94.22);
    expect(res.maglev_max_load_skew_pct).toBe(0.05);
    expect(res.disruption_reduction_factor).toBe(11.57);
    expect(res.backends[0].maglev_slots_after).toBe(136);
    expect(res.backends[0].maglev_flows_after).toBe(665);
  });

  it("produces deterministic Maglev lookup tables with max slot delta <= 1", () => {
    const pods = Array.from({ length: 12 }, (_, i) => `k8s-backend-${String(i).padStart(2, "0")}`);
    const t1 = buildMaglevLookupTable(pods, 1021);
    const t2 = buildMaglevLookupTable(pods, 1021);
    expect(t1).toEqual(t2);
    expect(t1).toHaveLength(1021);
    const counts = pods.map((_, idx) => t1.filter((x) => x === idx).length);
    expect(Math.max(...counts) - Math.min(...counts)).toBeLessThanOrEqual(1);
  });

  it("keeps single-node failure disruption < 20% while naive modulo exceeds 60% across 8..16 pods", () => {
    for (const n of [8, 12, 16]) {
      const res = simulateMaglevAndEncryption({ backend_pods: n, failed_backend_count: 1, table_size: 1021 });
      expect(res.maglev_disruption_pct).toBeLessThan(20.0);
      expect(res.modulo_disruption_pct).toBeGreaterThan(60.0);
      expect(res.maglev_max_load_skew_pct).toBeLessThan(1.2);
    }
  });

  it("guarantees Maglev outperforms naive modulo even on 4-pod clusters", () => {
    const res = simulateMaglevAndEncryption({ backend_pods: 4, failed_backend_count: 1, table_size: 1021 });
    expect(res.healthy_backends_after).toBe(3);
    expect(res.maglev_disruption_pct).toBeLessThan(32.0);
    expect(res.modulo_disruption_pct).toBeGreaterThan(70.0);
  });

  it("reports zero flow disruption when zero backend pods are drained", () => {
    const res = simulateMaglevAndEncryption({ backend_pods: 12, failed_backend_count: 0, table_size: 1021 });
    expect(res.maglev_disrupted_flows).toBe(0);
    expect(res.modulo_disrupted_flows).toBe(0);
    expect(res.maglev_disruption_pct).toBe(0.0);
    expect(res.drained_pods).toEqual([]);
  });

  it("contains multi-pod drain disruption (< 24%) vs naive modulo (> 75%)", () => {
    const res = simulateMaglevAndEncryption({ backend_pods: 12, failed_backend_count: 2, table_size: 1021 });
    expect(res.healthy_backends_after).toBe(10);
    expect(res.maglev_disruption_pct).toBeLessThan(24.0);
    expect(res.modulo_disruption_pct).toBeGreaterThan(75.0);
  });

  it("supports all 5 Cilium Maglev prime lookup table sizes with < 1.2% skew", () => {
    for (const m of [251, 509, 1021, 2039, 4093] as const) {
      const res = simulateMaglevAndEncryption({ backend_pods: 10, failed_backend_count: 1, table_size: m });
      const totalSlots = res.backends.reduce((acc, b) => acc + b.maglev_slots_after, 0);
      expect(totalSlots).toBe(m);
      expect(res.maglev_max_load_skew_pct).toBeLessThan(1.2);
    }
  });

  it("clamps failed_backend_count to preserve at least 2 healthy backends", () => {
    const res = simulateMaglevAndEncryption({ backend_pods: 4, failed_backend_count: 4 });
    expect(res.request.failed_backend_count).toBe(2);
    expect(res.healthy_backends_after).toBe(2);
  });

  it("proves Cilium Kernel WireGuard beats Istio Envoy mTLS by >3x Gbps/core and >10x P99", () => {
    const res = simulateMaglevAndEncryption({ mtu_bytes: 1500, cpu_cores: 16 });
    const wg = res.encryption_profiles.find((p) => p.mode === "cilium_wireguard")!;
    const mtls = res.encryption_profiles.find((p) => p.mode === "istio_mtls")!;
    expect(wg.throughput_gbps_per_core).toBeGreaterThan(10.0);
    expect(mtls.throughput_gbps_per_core).toBeLessThan(4.0);
    expect(res.wireguard_vs_mtls_throughput_ratio).toBeGreaterThan(3.0);
    expect(res.wireguard_vs_mtls_p99_speedup).toBeGreaterThan(10.0);
    expect(wg.userspace_buffer_copies).toBe(0);
    expect(mtls.userspace_buffer_copies).toBe(6);
  });

  it("scales WireGuard throughput higher with 9000B Jumbo MTU frames", () => {
    const std = simulateMaglevAndEncryption({ mtu_bytes: 1500 });
    const jumbo = simulateMaglevAndEncryption({ mtu_bytes: 9000 });
    const stdWg = std.encryption_profiles.find((p) => p.mode === "cilium_wireguard")!;
    const jmbWg = jumbo.encryption_profiles.find((p) => p.mode === "cilium_wireguard")!;
    expect(jmbWg.throughput_gbps_per_core).toBeGreaterThan(stdWg.throughput_gbps_per_core * 1.5);
    expect(jmbWg.p99_latency_ms).toBeLessThan(stdWg.p99_latency_ms);
  });

  it("generates production Cilium ConfigMap YAML for Maglev + WireGuard", () => {
    const yaml = generateCiliumMaglevConfigYaml({
      table_size: 2039,
      mtu_bytes: 9000,
      encryption_mode: "cilium_wireguard",
    });
    expect(yaml).toContain('bpf-lb-algorithm: "maglev"');
    expect(yaml).toContain('bpf-lb-maglev-table-size: "2039"');
    expect(yaml).toContain('enable-wireguard: "true"');
    expect(yaml).toContain('mtu: "9000"');
  });

  it("enforces Strict OWASP Content-Security-Policy in index.html without unsafe-eval", () => {
    expect(indexHtml).toContain('http-equiv="Content-Security-Policy"');
    expect(indexHtml).toContain("script-src 'self'");
    expect(indexHtml).toContain("object-src 'none'");
    expect(indexHtml).toContain("base-uri 'self'");
    expect(indexHtml).not.toContain("unsafe-eval");
  });

  it("guarantees zero SAST sinks and zero emojis across frontend TypeScript sources", () => {
    const entries = Object.entries(ALL_SOURCE_MODULES).filter(([file]) => !file.endsWith(".test.ts"));
    expect(entries.length).toBeGreaterThanOrEqual(8);
    const forbidden = [
      /dangerouslySetInnerHTML/,
      /\.innerHTML\b/,
      /\.outerHTML\b/,
      /\beval\s*\(/,
      /\bnew\s+Function\s*\(/,
      /\p{Extended_Pictographic}/u,
    ];
    for (const [file, text] of entries) {
      for (const rx of forbidden) {
        expect(rx.test(text), `Forbidden pattern ${rx} found in ${file}`).toBe(false);
      }
    }
  });

  it("uses React.lazy + Suspense code-splitting for heavy workbench panels in App.tsx", () => {
    expect(appSrc).toContain("lazy(");
    expect(appSrc).toContain("<Suspense");
    expect(appSrc).toContain('import("./components/KernelPipeline3D")');
    expect(appSrc).toContain('import("./components/VerifierLab")');
    expect(appSrc).toContain('import("./components/PolicyAndExportPanel")');
    expect(appSrc).toContain('import("./components/TetragonGuardLab")');
    expect(appSrc).toContain('import("./components/MaglevWireGuardLab")');
  });
});
