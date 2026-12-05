import { describe, expect, it } from "vitest";
import goldenVectorsRaw from "../../../../tests/golden_vectors.json?raw";
import indexHtml from "../../index.html?raw";
import viteConfigSrc from "../../vite.config.ts?raw";
import kernel3dSrc from "../components/KernelPipeline3D.tsx?raw";
import stageRuntimeSrc from "../graphics/studioStageRuntime.ts?raw";
import shadersSrc from "../graphics/ebpfShaders.ts?raw";
import pbrFoundrySrc from "../graphics/proceduralPbrFoundry.ts?raw";
import pmremSrc from "../graphics/proceduralPmrem.ts?raw";
import {
  EBPF_PROGRAM_PRESETS,
  compareServiceMesh,
  evaluateLayerCycleBudget,
  evaluateXdpTokenBucket,
  runTetragonAuditSuite,
  simulateMaglevAndEncryption,
  simulateXdpDdos,
  verifyEbpfProgram,
  type AttackVector,
  type EncryptionMode,
  type MaglevTableSize,
  type NicSpeedGbps,
  type TetragonPolicyConfig,
} from "./ebpfEngine";
import { DICTIONARIES } from "../i18n";

interface GoldenSuite {
  schema_version: string;
  service: string;
  mesh_comparison_vectors: Array<{
    id: string;
    input: {
      pod_count: number;
      node_count: number;
      rps_per_pod: number;
      payload_bytes: number;
      mtls_enabled: boolean;
    };
    expected: {
      ebpf_p50_us: number;
      ebpf_p99_us: number;
      ebpf_p99_ms: number;
      sidecar_p50_us: number;
      sidecar_p99_us: number;
      sidecar_p99_ms: number;
      p99_speedup_factor: number;
      p99_latency_saved_ms: number;
      ebpf_memory_mb: number;
      sidecar_memory_mb: number;
      memory_reduction_pct: number;
      ebpf_buffer_copies: number;
      sidecar_buffer_copies: number;
      ebpf_tcp_traversals: number;
      sidecar_tcp_traversals: number;
    };
  }>;
  xdp_cycle_budget_vectors: Array<{
    id: string;
    input: {
      attack_vector: AttackVector;
      nic_speed_gbps: NicSpeedGbps;
      cpu_cores: number;
      cpu_ghz: number;
    };
    expected: {
      packet_size_bytes: number;
      wire_rate_max_mpps: number;
      xdp_vs_tc_cycle_ratio: number;
      xdp_vs_iptables_cycle_ratio: number;
      xdp_vs_envoy_cycle_ratio: number;
      layers: Record<
        string,
        {
          layer: string;
          ns_per_packet: number;
          cpu_cycles_per_packet: number;
          single_core_max_mpps: number;
          effective_capacity_mpps: number;
          wire_rate_coverage_pct: number;
          sk_buff_allocated: boolean;
        }
      >;
    };
  }>;
  xdp_token_bucket_vectors: Array<{
    id: string;
    input: {
      incoming_syn_mpps: number;
      refill_rate_mpps: number;
      burst_tokens_millions: number;
      window_seconds: number;
      cpu_ghz: number;
    };
    expected: {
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
      verdict: string;
    };
  }>;
  xdp_ddos_vectors: Array<{
    id: string;
    input: {
      attack_pps_millions: number;
      legitimate_pps_millions: number;
      attack_vector: AttackVector;
      nic_speed_gbps: NicSpeedGbps;
      cpu_cores: number;
    };
    expected: {
      wire_rate_max_mpps: number;
      xdp_vs_iptables_capacity_ratio: number;
      xdp_status: string;
      xdp_ns_per_packet: number;
      xdp_pod_cpu_pct: number;
      xdp_legit_delivery_pct: number;
      tc_status: string;
      ipt_status: string;
      ipt_collapse_mpps: number;
      ipt_pod_cpu_pct: number;
      envoy_status: string;
    };
  }>;
  bpf_verifier_vectors: Array<{
    id: string;
    program_name: string;
    expected: {
      verdict: string;
      program_section: string;
      stack_bytes_used: number;
      max_stack_bytes: number;
      estimated_insns: number;
      violation_codes: string[];
    };
  }>;
  maglev_wireguard_vectors: Array<{
    id: string;
    input: {
      backend_pods: number;
      failed_backend_count: number;
      table_size: MaglevTableSize;
      active_flows: number;
      cpu_cores: number;
      mtu_bytes: 1500 | 9000;
      encryption_mode: EncryptionMode;
    };
    expected: {
      healthy_backends_after: number;
      maglev_disrupted_flows: number;
      maglev_disruption_pct: number;
      modulo_disrupted_flows: number;
      modulo_disruption_pct: number;
      disruption_reduction_factor: number;
      maglev_max_load_skew_pct: number;
      wireguard_gbps_core: number;
      mtls_gbps_core: number;
      wireguard_vs_mtls_p99_speedup: number;
    };
  }>;
  tetragon_audit_vectors: Array<{
    id: string;
    policy: Partial<TetragonPolicyConfig>;
    expected: {
      zero_trust_posture_score: number;
      compliance_grade: string;
      threats_blocked_in_kernel: number;
      threats_leaked: number;
    };
  }>;
}

const GOLDEN: GoldenSuite = JSON.parse(goldenVectorsRaw) as GoldenSuite;

describe("Shared tests/golden_vectors.json Cross-Language Parity (TS == Python FastAPI)", () => {
  it("loads Wave 11G.2.0 shared golden vector catalog with >= 25 locked cases", () => {
    expect(GOLDEN.schema_version).toBe("11G.2.0");
    expect(GOLDEN.service).toBe("stratos-ebpf-mesh");
    const total =
      GOLDEN.mesh_comparison_vectors.length +
      GOLDEN.xdp_cycle_budget_vectors.length +
      GOLDEN.xdp_token_bucket_vectors.length +
      GOLDEN.xdp_ddos_vectors.length +
      GOLDEN.bpf_verifier_vectors.length +
      GOLDEN.maglev_wireguard_vectors.length +
      GOLDEN.tetragon_audit_vectors.length;
    expect(total).toBeGreaterThanOrEqual(25);
  });

  it.each(GOLDEN.mesh_comparison_vectors)(
    "mesh comparison golden vector parity: $id",
    (vec) => {
      const res = compareServiceMesh(vec.input);
      const exp = vec.expected;
      expect(res.ebpf_sockmap.p50_latency_us).toBeCloseTo(exp.ebpf_p50_us, 1);
      expect(res.ebpf_sockmap.p99_latency_us).toBeCloseTo(exp.ebpf_p99_us, 1);
      expect(res.ebpf_sockmap.p99_latency_ms).toBeCloseTo(exp.ebpf_p99_ms, 2);
      expect(res.istio_sidecar.p50_latency_us).toBeCloseTo(exp.sidecar_p50_us, 1);
      expect(res.istio_sidecar.p99_latency_us).toBeCloseTo(exp.sidecar_p99_us, 1);
      expect(res.istio_sidecar.p99_latency_ms).toBeCloseTo(exp.sidecar_p99_ms, 2);
      expect(res.p99_speedup_factor).toBeCloseTo(exp.p99_speedup_factor, 1);
      expect(res.p99_latency_saved_ms).toBeCloseTo(exp.p99_latency_saved_ms, 2);
      expect(res.ebpf_sockmap.cluster_memory_mb).toBeCloseTo(exp.ebpf_memory_mb, 1);
      expect(res.istio_sidecar.cluster_memory_mb).toBeCloseTo(exp.sidecar_memory_mb, 1);
      expect(res.memory_reduction_pct).toBeCloseTo(exp.memory_reduction_pct, 1);
      expect(res.ebpf_sockmap.socket_buffer_copies).toBe(exp.ebpf_buffer_copies);
      expect(res.istio_sidecar.socket_buffer_copies).toBe(exp.sidecar_buffer_copies);
      expect(res.ebpf_sockmap.tcp_ip_stack_traversals).toBe(exp.ebpf_tcp_traversals);
      expect(res.istio_sidecar.tcp_ip_stack_traversals).toBe(exp.sidecar_tcp_traversals);
    }
  );

  it.each(GOLDEN.xdp_cycle_budget_vectors)(
    "XDP/TC/iptables/Envoy cycle budget golden vector parity: $id",
    (vec) => {
      const res = evaluateLayerCycleBudget(vec.input);
      const exp = vec.expected;
      expect(res.packet_size_bytes).toBe(exp.packet_size_bytes);
      expect(res.wire_rate_max_mpps).toBeCloseTo(exp.wire_rate_max_mpps, 1);
      expect(res.xdp_vs_tc_cycle_ratio).toBeCloseTo(exp.xdp_vs_tc_cycle_ratio, 1);
      expect(res.xdp_vs_iptables_cycle_ratio).toBeCloseTo(exp.xdp_vs_iptables_cycle_ratio, 1);
      expect(res.xdp_vs_envoy_cycle_ratio).toBeCloseTo(exp.xdp_vs_envoy_cycle_ratio, 0);

      for (const [layerKey, expLayer] of Object.entries(exp.layers)) {
        const actual = res.layers.find((l) => l.layer === layerKey);
        expect(actual).toBeDefined();
        expect(actual!.ns_per_packet).toBeCloseTo(expLayer.ns_per_packet, 1);
        expect(actual!.cpu_cycles_per_packet).toBeCloseTo(expLayer.cpu_cycles_per_packet, 1);
        expect(actual!.single_core_max_mpps).toBeCloseTo(expLayer.single_core_max_mpps, 1);
        expect(actual!.effective_capacity_mpps).toBeCloseTo(expLayer.effective_capacity_mpps, 1);
        expect(actual!.wire_rate_coverage_pct).toBeCloseTo(expLayer.wire_rate_coverage_pct, 1);
        expect(actual!.sk_buff_allocated).toBe(expLayer.sk_buff_allocated);
      }
    }
  );

  it.each(GOLDEN.xdp_token_bucket_vectors)(
    "XDP token-bucket SYN-flood golden vector parity: $id",
    (vec) => {
      const res = evaluateXdpTokenBucket(vec.input);
      const exp = vec.expected;
      expect(res.total_syn_packets_m).toBeCloseTo(exp.total_syn_packets_m, 2);
      expect(res.available_tokens_m).toBeCloseTo(exp.available_tokens_m, 2);
      expect(res.passed_packets_m).toBeCloseTo(exp.passed_packets_m, 2);
      expect(res.dropped_packets_m).toBeCloseTo(exp.dropped_packets_m, 2);
      expect(res.drop_ratio_pct).toBeCloseTo(exp.drop_ratio_pct, 1);
      expect(res.pass_ratio_pct).toBeCloseTo(exp.pass_ratio_pct, 1);
      expect(res.effective_drop_mpps).toBeCloseTo(exp.effective_drop_mpps, 1);
      expect(res.xdp_cycles_per_drop).toBeCloseTo(exp.xdp_cycles_per_drop, 1);
      expect(res.iptables_cycles_per_drop).toBeCloseTo(exp.iptables_cycles_per_drop, 1);
      expect(res.cycle_savings_factor).toBeCloseTo(exp.cycle_savings_factor, 1);
      expect(res.sk_buff_slab_saved_gb_per_sec).toBeCloseTo(exp.sk_buff_slab_saved_gb_per_sec, 2);
      expect(res.verdict).toBe(exp.verdict);
    }
  );

  it.each(GOLDEN.xdp_ddos_vectors)(
    "XDP DDoS mitigation golden vector parity: $id",
    (vec) => {
      const res = simulateXdpDdos(vec.input);
      const exp = vec.expected;
      const xdp = res.layers.find((l) => l.layer === "xdp_native")!;
      const tc = res.layers.find((l) => l.layer === "tc_ebpf")!;
      const ipt = res.layers.find((l) => l.layer === "iptables_raw")!;
      const envoy = res.layers.find((l) => l.layer === "userspace_envoy")!;
      expect(res.wire_rate_max_mpps).toBeCloseTo(exp.wire_rate_max_mpps, 1);
      expect(res.xdp_vs_iptables_capacity_ratio).toBeCloseTo(exp.xdp_vs_iptables_capacity_ratio, 0);
      expect(xdp.status).toBe(exp.xdp_status);
      expect(xdp.ns_per_packet).toBeCloseTo(exp.xdp_ns_per_packet, 1);
      expect(xdp.pod_cpu_saturation_pct).toBeCloseTo(exp.xdp_pod_cpu_pct, 1);
      expect(xdp.legitimate_delivery_pct).toBeCloseTo(exp.xdp_legit_delivery_pct, 1);
      expect(tc.status).toBe(exp.tc_status);
      expect(ipt.status).toBe(exp.ipt_status);
      expect(ipt.collapse_threshold_mpps).toBeCloseTo(exp.ipt_collapse_mpps, 1);
      expect(ipt.pod_cpu_saturation_pct).toBeCloseTo(exp.ipt_pod_cpu_pct, 1);
      expect(envoy.status).toBe(exp.envoy_status);
    }
  );

  it.each(GOLDEN.bpf_verifier_vectors)(
    "BPF verifier golden vector parity: $id",
    (vec) => {
      const preset = EBPF_PROGRAM_PRESETS[vec.id];
      expect(preset).toBeDefined();
      const res = verifyEbpfProgram({
        source_code: preset.code,
        program_name: vec.program_name,
      });
      const exp = vec.expected;
      expect(res.verdict).toBe(exp.verdict);
      expect(res.program_section).toBe(exp.program_section);
      expect(res.stack_bytes_used).toBe(exp.stack_bytes_used);
      expect(res.max_stack_bytes).toBe(exp.max_stack_bytes);
      expect(res.estimated_insns).toBe(exp.estimated_insns);
      expect(res.violations.map((v) => v.code)).toEqual(exp.violation_codes);
    }
  );

  it.each(GOLDEN.maglev_wireguard_vectors)(
    "Maglev L4 + WireGuard golden vector parity: $id",
    (vec) => {
      const res = simulateMaglevAndEncryption(vec.input);
      const exp = vec.expected;
      expect(res.healthy_backends_after).toBe(exp.healthy_backends_after);
      expect(res.maglev_disrupted_flows).toBe(exp.maglev_disrupted_flows);
      expect(res.maglev_disruption_pct).toBeCloseTo(exp.maglev_disruption_pct, 1);
      expect(res.modulo_disrupted_flows).toBe(exp.modulo_disrupted_flows);
      expect(res.modulo_disruption_pct).toBeCloseTo(exp.modulo_disruption_pct, 1);
      expect(res.disruption_reduction_factor).toBeCloseTo(exp.disruption_reduction_factor, 1);
      expect(res.maglev_max_load_skew_pct).toBeCloseTo(exp.maglev_max_load_skew_pct, 1);
      const wg = res.encryption_profiles.find((m) => m.mode === "cilium_wireguard")!;
      const mtls = res.encryption_profiles.find((m) => m.mode === "istio_mtls")!;
      expect(wg.throughput_gbps_per_core).toBeCloseTo(exp.wireguard_gbps_core, 1);
      expect(mtls.throughput_gbps_per_core).toBeCloseTo(exp.mtls_gbps_core, 1);
      expect(res.wireguard_vs_mtls_p99_speedup).toBeCloseTo(exp.wireguard_vs_mtls_p99_speedup, 1);
    }
  );

  it.each(GOLDEN.tetragon_audit_vectors)(
    "Tetragon audit golden vector parity: $id",
    (vec) => {
      const res = runTetragonAuditSuite(vec.policy);
      const exp = vec.expected;
      expect(res.zero_trust_posture_score).toBe(exp.zero_trust_posture_score);
      expect(res.compliance_grade).toBe(exp.compliance_grade);
      expect(res.threats_blocked_in_kernel).toBe(exp.threats_blocked_in_kernel);
      expect(res.threats_leaked).toBe(exp.threats_leaked);
    }
  );
});

describe("Wave 11 Kernel Physics & Field-Hardening Guards", () => {
  it("enforces strictly monotone CPU cycle cost XDP < TC < iptables < Envoy", () => {
    const res = evaluateLayerCycleBudget({
      attack_vector: "syn_flood",
      nic_speed_gbps: 400,
      cpu_cores: 16,
      cpu_ghz: 3.0,
    });
    const cycles = res.layers.map((l) => l.cpu_cycles_per_packet);
    expect(cycles[0]).toBeLessThan(cycles[1]);
    expect(cycles[1]).toBeLessThan(cycles[2]);
    expect(cycles[2]).toBeLessThan(cycles[3]);
    expect(res.layers[0].sk_buff_allocated).toBe(false);
    expect(res.layers[1].sk_buff_allocated).toBe(true);
  });

  it("scales CPU cycles linearly with processor clock frequency", () => {
    const at25 = evaluateLayerCycleBudget({ cpu_ghz: 2.5, nic_speed_gbps: 400 });
    const at50 = evaluateLayerCycleBudget({ cpu_ghz: 5.0, nic_speed_gbps: 400 });
    expect(at50.layers[0].cpu_cycles_per_packet).toBeCloseTo(at25.layers[0].cpu_cycles_per_packet * 2, 1);
  });

  it("conserves total packets passed + dropped == total incoming in token bucket", () => {
    const res = evaluateXdpTokenBucket({
      incoming_syn_mpps: 33.4,
      refill_rate_mpps: 0.8,
      burst_tokens_millions: 0.4,
      window_seconds: 2.0,
      cpu_ghz: 3.2,
    });
    expect(res.passed_packets_m + res.dropped_packets_m).toBeCloseTo(res.total_syn_packets_m, 3);
    expect(res.drop_ratio_pct + res.pass_ratio_pct).toBeCloseTo(100.0, 0);
  });

  it("handles zero incoming SYN packets cleanly without division by zero", () => {
    const res = evaluateXdpTokenBucket({
      incoming_syn_mpps: 0,
      refill_rate_mpps: 0.5,
      burst_tokens_millions: 0.25,
    });
    expect(res.dropped_packets_m).toBe(0);
    expect(res.drop_ratio_pct).toBe(0);
    expect(res.verdict).toBe("NOMINAL_PASS_THROUGH");
  });

  it("rejects all external CDN origins in index.html (Rule 10 / Zero-CDN)", () => {
    expect(indexHtml).not.toContain("fonts.googleapis.com");
    expect(indexHtml).not.toContain("fonts.gstatic.com");
    expect(indexHtml).not.toContain("unpkg.com");
    expect(indexHtml).not.toContain("cdn.jsdelivr.net");
    expect(indexHtml).not.toContain("cdnjs.cloudflare.com");
  });

  it("uses relative base './' and Windows-safe manualChunks in vite.config.ts (Rule 5)", () => {
    expect(viteConfigSrc).toContain('base: "./"');
    expect(viteConfigSrc).toContain('id.split("\\\\").join("/")');
    expect(viteConfigSrc).toContain('"workbench-deep"');
    expect(viteConfigSrc).toContain('"graphics-aaa"');
  });

  it("enforces procedural PMREM IBL presets with dirty-checked environment swapping", () => {
    expect(pmremSrc).toContain("ObsidianLabPMREM");
    expect(pmremSrc).toContain("ClinicalDaylightPMREM");
    expect(pmremSrc).toContain("ThermalAlertPMREM");
    expect(pmremSrc).toContain("PMREMGenerator");
  });

  it("enforces Wave 11 Rule 12 modifier-only canvas wheel zoom (bare wheel scrolls page)", () => {
    expect(kernel3dSrc).toContain("if (ev.ctrlKey || ev.metaKey || ev.altKey)");
    expect(kernel3dSrc).toContain("Bare wheel scrolls page natively");
  });

  it("enforces Wave 11 Rule 10 & Rule 14 WebGL renderer hardening and 3-frame warmup skip", () => {
    expect(stageRuntimeSrc).toContain("preserveDrawingBuffer: false");
    expect(stageRuntimeSrc).toContain("shadowMap.autoUpdate = false");
    expect(stageRuntimeSrc).toContain("fenceSync");
    expect(stageRuntimeSrc).toContain("frameCounter > 3");
    expect(stageRuntimeSrc).toContain("setSize(w, h, false)");
  });

  it("forbids instantiating PointLight inside 3D hardware stage (Rule 10 lighting discipline)", () => {
    expect(kernel3dSrc).not.toMatch(/new\s+THREE\.PointLight\b/);
  });

  it("registers >= 5 custom GLSL shaders tagged with userData.tvtCustomShader", () => {
    const matches = shadersSrc.match(/userData\.tvtCustomShader\s*=/g) ?? [];
    expect(matches.length).toBeGreaterThanOrEqual(5);
  });

  it("caps procedural PBR normalStrength to <= 0.65 to avoid noisy lighting artifacts", () => {
    expect(pbrFoundrySrc).toContain("Math.min(0.65, options.normalStrength");
  });

  it("provides concise zero-ellipsis control labels across both EN and VI dictionaries", () => {
    for (const locale of ["en", "vi"] as const) {
      const dict = DICTIONARIES[locale];
      expect(dict.scene.camHero.length).toBeLessThanOrEqual(20);
      expect(dict.scene.camXdpCutaway.length).toBeLessThanOrEqual(20);
      expect(dict.scene.camSockmapMacro.length).toBeLessThanOrEqual(20);
      expect(dict.scene.camTopDown.length).toBeLessThanOrEqual(20);
      expect(dict.scene.lightObsidian.length).toBeLessThanOrEqual(20);
      expect(dict.scene.lightNoon.length).toBeLessThanOrEqual(20);
      expect(dict.scene.lightDusk.length).toBeLessThanOrEqual(20);
      expect(dict.tabs.datapathShort.length).toBeLessThanOrEqual(20);
      expect(dict.tabs.verifierShort.length).toBeLessThanOrEqual(20);
      expect(dict.tabs.profilerShort.length).toBeLessThanOrEqual(20);
      expect(dict.tabs.tetragonShort.length).toBeLessThanOrEqual(20);
      expect(dict.tabs.maglevShort.length).toBeLessThanOrEqual(20);
    }
  });
});
