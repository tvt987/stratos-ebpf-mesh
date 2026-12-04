/**
 * Deterministic TypeScript Browser Twin for Cilium Kernel WireGuard & eBPF Maglev L4 Hashing (v3.0).
 *
 * Bit-for-bit identical 32-bit FNV-1a avalanche hashing & Google Maglev NSDI 2016 Algorithm 1
 * permutation tables matching `services/ebpf-kernel-python/app/ebpf_engine.py`.
 */

import { roundDigits } from "./datapathEngine";

export type MaglevTableSize = 251 | 509 | 1021 | 2039 | 4093;
export type EncryptionMode = "cilium_wireguard" | "istio_mtls" | "plaintext";

export interface MaglevEncryptionRequest {
  backend_pods: number;
  failed_backend_count: number;
  table_size: MaglevTableSize;
  active_flows: number;
  cpu_cores: number;
  mtu_bytes: 1500 | 9000;
  encryption_mode: EncryptionMode;
}

export interface MaglevBackendStats {
  pod_id: string;
  status: "HEALTHY" | "DRAINED";
  maglev_slots_before: number;
  maglev_slots_after: number;
  maglev_flows_before: number;
  maglev_flows_after: number;
  maglev_share_after_pct: number;
  modulo_flows_after: number;
  modulo_share_after_pct: number;
}

export interface EncryptionProfile {
  mode: EncryptionMode;
  label: string;
  cipher_suite: string;
  execution_domain: "kernel_wireguard" | "userspace_envoy_mtls" | "kernel_plaintext";
  throughput_gbps_per_core: number;
  cluster_aggregate_gbps: number;
  p50_latency_ms: number;
  p99_latency_ms: number;
  cpu_crypto_overhead_pct: number;
  userspace_buffer_copies: number;
  handshake_mechanism: string;
}

export interface MaglevEncryptionResponse {
  request: MaglevEncryptionRequest;
  healthy_backends_after: number;
  drained_pods: string[];
  maglev_disrupted_flows: number;
  maglev_disruption_pct: number;
  maglev_theoretical_ideal_pct: number;
  modulo_disrupted_flows: number;
  modulo_disruption_pct: number;
  disruption_reduction_factor: number;
  maglev_max_load_skew_pct: number;
  modulo_max_load_skew_pct: number;
  backends: MaglevBackendStats[];
  encryption_profiles: EncryptionProfile[];
  wireguard_vs_mtls_throughput_ratio: number;
  wireguard_vs_mtls_p99_speedup: number;
  cilium_config_yaml: string;
  summary: string;
}

const ALLOWED_PRIMES: ReadonlySet<number> = new Set([251, 509, 1021, 2039, 4093]);

function fnv1a32Avalanche(text: string, seed: number): number {
  let h = (2166136261 ^ seed) >>> 0;
  for (let i = 0; i < text.length; i += 1) {
    h = (h ^ (text.charCodeAt(i) & 0xff)) >>> 0;
    h = Math.imul(h, 16777619) >>> 0;
  }
  h = (h ^ (h >>> 16)) >>> 0;
  h = Math.imul(h, 0x85ebca6b) >>> 0;
  h = (h ^ (h >>> 13)) >>> 0;
  h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h = (h ^ (h >>> 16)) >>> 0;
  return h >>> 0;
}

export function buildMaglevLookupTable(backends: string[], tableSize: number): number[] {
  const nBackends = backends.length;
  if (nBackends === 0) return [];

  const offsets = backends.map((b) => fnv1a32Avalanche(b, 0x9e3779b9) % tableSize);
  const skips = backends.map((b) => (fnv1a32Avalanche(b, 0x85ebca6b) % (tableSize - 1)) + 1);

  const entry = new Array<number>(tableSize).fill(-1);
  const nextIdx = new Array<number>(nBackends).fill(0);
  let filled = 0;

  while (filled < tableSize) {
    for (let i = 0; i < nBackends; i += 1) {
      let c = (offsets[i] + nextIdx[i] * skips[i]) % tableSize;
      while (entry[c] >= 0) {
        nextIdx[i] += 1;
        c = (offsets[i] + nextIdx[i] * skips[i]) % tableSize;
      }
      entry[c] = i;
      nextIdx[i] += 1;
      filled += 1;
      if (filled === tableSize) break;
    }
  }
  return entry;
}

export function generateCiliumMaglevConfigYaml(input: Partial<MaglevEncryptionRequest> = {}): string {
  const tableSize: MaglevTableSize = ALLOWED_PRIMES.has(input.table_size ?? 1021)
    ? (input.table_size as MaglevTableSize) ?? 1021
    : 1021;
  const mtuBytes = input.mtu_bytes === 9000 ? 9000 : 1500;
  const encMode = input.encryption_mode ?? "cilium_wireguard";
  const wgEnabled = encMode === "cilium_wireguard" ? "true" : "false";

  return `apiVersion: v1
kind: ConfigMap
metadata:
  name: cilium-config
  namespace: kube-system
data:
  kube-proxy-replacement: "true"
  bpf-lb-algorithm: "maglev"
  bpf-lb-maglev-table-size: "${tableSize}"
  bpf-lb-maglev-hash-seed: "stratos-ebpf-v3-prime-${tableSize}"
  bpf-lb-sock: "true"
  enable-wireguard: "${wgEnabled}"
  wireguard-persistent-keepalive: "25s"
  enable-node-encryption: "${wgEnabled}"
  mtu: "${mtuBytes}"
  enable-bandwidth-manager: "true"
  enable-bbr: "true"`;
}

export function simulateMaglevAndEncryption(
  input: Partial<MaglevEncryptionRequest> = {},
): MaglevEncryptionResponse {
  const backendPods = Math.max(4, Math.min(16, Math.round(input.backend_pods ?? 12)));
  const maxFailed = Math.max(0, backendPods - 2);
  const failedCount = Math.max(0, Math.min(maxFailed, Math.min(4, Math.round(input.failed_backend_count ?? 1))));
  const tableSize: MaglevTableSize =
    input.table_size && ALLOWED_PRIMES.has(input.table_size) ? input.table_size : 1021;
  const activeFlows = Math.max(1000, Math.min(50000, Math.round(input.active_flows ?? 10000)));
  const cpuCores = Math.max(4, Math.min(64, Math.round(input.cpu_cores ?? 16)));
  const mtuBytes: 1500 | 9000 = input.mtu_bytes === 9000 ? 9000 : 1500;
  const encryptionMode: EncryptionMode = input.encryption_mode ?? "cilium_wireguard";

  const req: MaglevEncryptionRequest = {
    backend_pods: backendPods,
    failed_backend_count: failedCount,
    table_size: tableSize,
    active_flows: activeFlows,
    cpu_cores: cpuCores,
    mtu_bytes: mtuBytes,
    encryption_mode: encryptionMode,
  };

  const allPods = Array.from({ length: backendPods }, (_, i) => `k8s-backend-${String(i).padStart(2, "0")}`);
  const drainedSet = new Set<string>(failedCount > 0 ? allPods.slice(backendPods - failedCount) : []);
  const healthyAfter = allPods.filter((p) => !drainedSet.has(p));

  const tableBefore = buildMaglevLookupTable(allPods, tableSize);
  const tableAfter = buildMaglevLookupTable(healthyAfter, tableSize);

  const slotsBefore: Record<string, number> = {};
  const slotsAfter: Record<string, number> = {};
  const maglevFlowsBefore: Record<string, number> = {};
  const maglevFlowsAfter: Record<string, number> = {};
  const moduloFlowsAfter: Record<string, number> = {};

  for (const p of allPods) {
    slotsBefore[p] = 0;
    slotsAfter[p] = 0;
    maglevFlowsBefore[p] = 0;
    maglevFlowsAfter[p] = 0;
    moduloFlowsAfter[p] = 0;
  }

  for (const bIdx of tableBefore) slotsBefore[allPods[bIdx]] += 1;
  for (const bIdx of tableAfter) slotsAfter[healthyAfter[bIdx]] += 1;

  let maglevDisrupted = 0;
  let moduloDisrupted = 0;
  const nBefore = allPods.length;
  const nAfter = healthyAfter.length;

  for (let k = 0; k < activeFlows; k += 1) {
    const fh = fnv1a32Avalanche(`tcp-5tuple-${k}`, 0x243f6a88);
    const mBefore = allPods[tableBefore[fh % tableSize]];
    const mAfter = healthyAfter[tableAfter[fh % tableSize]];
    maglevFlowsBefore[mBefore] += 1;
    maglevFlowsAfter[mAfter] += 1;
    if (mBefore !== mAfter) maglevDisrupted += 1;

    const modBefore = allPods[fh % nBefore];
    const modAfter = healthyAfter[fh % nAfter];
    moduloFlowsAfter[modAfter] += 1;
    if (modBefore !== modAfter) moduloDisrupted += 1;
  }

  const maglevDisruptionPct = (maglevDisrupted / activeFlows) * 100.0;
  const moduloDisruptionPct = (moduloDisrupted / activeFlows) * 100.0;
  const idealDisruptionPct = (failedCount / nBefore) * 100.0;
  const reductionFactor =
    failedCount > 0 ? moduloDisruptionPct / Math.max(maglevDisruptionPct, 0.01) : 1.0;

  const idealSlotShare = 100.0 / nAfter;
  const maglevMaxSkew = healthyAfter.reduce(
    (maxV, p) => Math.max(maxV, Math.abs((slotsAfter[p] / tableSize) * 100.0 - idealSlotShare)),
    0.0,
  );
  const moduloMaxSkew = healthyAfter.reduce(
    (maxV, p) => Math.max(maxV, Math.abs((moduloFlowsAfter[p] / activeFlows) * 100.0 - idealSlotShare)),
    0.0,
  );

  const backends: MaglevBackendStats[] = allPods.map((pod) => ({
    pod_id: pod,
    status: drainedSet.has(pod) ? "DRAINED" : "HEALTHY",
    maglev_slots_before: slotsBefore[pod],
    maglev_slots_after: slotsAfter[pod],
    maglev_flows_before: maglevFlowsBefore[pod],
    maglev_flows_after: maglevFlowsAfter[pod],
    maglev_share_after_pct: roundDigits((maglevFlowsAfter[pod] / activeFlows) * 100.0, 2),
    modulo_flows_after: moduloFlowsAfter[pod],
    modulo_share_after_pct: roundDigits((moduloFlowsAfter[pod] / activeFlows) * 100.0, 2),
  }));

  const isJumbo = mtuBytes === 9000;
  const wgGbpsCore = isJumbo ? 17.4 : 10.8;
  const mtlsGbpsCore = isJumbo ? 4.9 : 3.1;
  const plainGbpsCore = isJumbo ? 22.8 : 14.2;

  const wgP50 = isJumbo ? 0.14 : 0.16;
  const wgP99 = isJumbo ? 0.19 : 0.21;
  const mtlsP50 = isJumbo ? 1.62 : 1.88;
  const mtlsP99 = isJumbo ? 2.28 : 2.64;
  const plainP50 = isJumbo ? 0.11 : 0.12;
  const plainP99 = isJumbo ? 0.14 : 0.15;

  const encryptionProfiles: EncryptionProfile[] = [
    {
      mode: "cilium_wireguard",
      label: "Cilium Kernel WireGuard (cilium_wg0)",
      cipher_suite: "ChaCha20-Poly1305 (In-Kernel SIMD AEAD)",
      execution_domain: "kernel_wireguard",
      throughput_gbps_per_core: wgGbpsCore,
      cluster_aggregate_gbps: roundDigits(wgGbpsCore * cpuCores, 1),
      p50_latency_ms: wgP50,
      p99_latency_ms: wgP99,
      cpu_crypto_overhead_pct: isJumbo ? 7.8 : 11.5,
      userspace_buffer_copies: 0,
      handshake_mechanism: "Noise_IKpsk2 (Kernel Node-to-Node Tunnel)",
    },
    {
      mode: "istio_mtls",
      label: "Istio Envoy Sidecar mTLS (BoringSSL)",
      cipher_suite: "TLS 1.3 AES-256-GCM (Userspace Double-Proxy)",
      execution_domain: "userspace_envoy_mtls",
      throughput_gbps_per_core: mtlsGbpsCore,
      cluster_aggregate_gbps: roundDigits(mtlsGbpsCore * cpuCores, 1),
      p50_latency_ms: mtlsP50,
      p99_latency_ms: mtlsP99,
      cpu_crypto_overhead_pct: isJumbo ? 34.5 : 44.0,
      userspace_buffer_copies: 6,
      handshake_mechanism: "SPIFFE X.509 mTLS (Per-Pod Envoy Termination)",
    },
    {
      mode: "plaintext",
      label: "Unencrypted eBPF Sockmap Baseline",
      cipher_suite: "NONE (Plaintext Kernel Fastpath)",
      execution_domain: "kernel_plaintext",
      throughput_gbps_per_core: plainGbpsCore,
      cluster_aggregate_gbps: roundDigits(plainGbpsCore * cpuCores, 1),
      p50_latency_ms: plainP50,
      p99_latency_ms: plainP99,
      cpu_crypto_overhead_pct: 0.0,
      userspace_buffer_copies: 0,
      handshake_mechanism: "Cilium Identity Labels Only",
    },
  ];

  const wgVsMtlsTput = roundDigits(wgGbpsCore / mtlsGbpsCore, 2);
  const wgVsMtlsP99 = roundDigits(mtlsP99 / wgP99, 2);
  const configYaml = generateCiliumMaglevConfigYaml(req);

  const summary =
    failedCount > 0
      ? `MAGLEV L4 (${backendPods}->${nAfter} pods, M=${tableSize}): ${maglevDisruptionPct.toFixed(2)}% flows remapped (${maglevMaxSkew.toFixed(2)}% table skew) vs ${moduloDisruptionPct.toFixed(2)}% naive hash%N connection resets (${reductionFactor.toFixed(1)}x fewer RSTs). Kernel WireGuard delivers ${wgGbpsCore.toFixed(1)} Gbps/core (${wgVsMtlsTput.toFixed(2)}x Envoy mTLS) at ${wgP99.toFixed(2)} ms P99.`
      : `MAGLEV L4 STEADY STATE (${backendPods} healthy pods, M=${tableSize}): 0.00% disruption, ${maglevMaxSkew.toFixed(2)}% lookup-table load skew. Kernel WireGuard sustains ${wgGbpsCore.toFixed(1)} Gbps/core (${wgVsMtlsTput.toFixed(2)}x Envoy mTLS) at ${wgP99.toFixed(2)} ms P99.`;

  return {
    request: req,
    healthy_backends_after: nAfter,
    drained_pods: Array.from(drainedSet).sort(),
    maglev_disrupted_flows: maglevDisrupted,
    maglev_disruption_pct: roundDigits(maglevDisruptionPct, 2),
    maglev_theoretical_ideal_pct: roundDigits(idealDisruptionPct, 2),
    modulo_disrupted_flows: moduloDisrupted,
    modulo_disruption_pct: roundDigits(moduloDisruptionPct, 2),
    disruption_reduction_factor: roundDigits(reductionFactor, 2),
    maglev_max_load_skew_pct: roundDigits(maglevMaxSkew, 2),
    modulo_max_load_skew_pct: roundDigits(moduloMaxSkew, 2),
    backends,
    encryption_profiles: encryptionProfiles,
    wireguard_vs_mtls_throughput_ratio: wgVsMtlsTput,
    wireguard_vs_mtls_p99_speedup: wgVsMtlsP99,
    cilium_config_yaml: configYaml,
    summary,
  };
}
