import React, { useMemo, useState } from "react";
import {
  type MaglevBackendStats,
  type MaglevTableSize,
  simulateMaglevAndEncryption,
} from "../engines/maglevEngine";
import type { UiDictionary } from "../i18n";

interface MaglevWireGuardLabProps {
  t: UiDictionary;
}

const PRIME_SIZES: MaglevTableSize[] = [251, 509, 1021, 2039, 4093];

export const MaglevWireGuardLab: React.FC<MaglevWireGuardLabProps> = ({ t }) => {
  const [backendPods, setBackendPods] = useState<number>(12);
  const [failedCount, setFailedCount] = useState<number>(1);
  const [tableSize, setTableSize] = useState<MaglevTableSize>(1021);
  const [mtuBytes, setMtuBytes] = useState<1500 | 9000>(1500);
  const [cpuCores, setCpuCores] = useState<number>(16);
  const [hoveredPod, setHoveredPod] = useState<MaglevBackendStats | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const data = useMemo(
    () =>
      simulateMaglevAndEncryption({
        backend_pods: backendPods,
        failed_backend_count: failedCount,
        table_size: tableSize,
        active_flows: 10000,
        cpu_cores: cpuCores,
        mtu_bytes: mtuBytes,
        encryption_mode: "cilium_wireguard",
      }),
    [backendPods, failedCount, tableSize, cpuCores, mtuBytes],
  );

  const wgProfile = data.encryption_profiles.find((p) => p.mode === "cilium_wireguard")!;
  const mtlsProfile = data.encryption_profiles.find((p) => p.mode === "istio_mtls")!;

  const triggerDrainToggle = () => {
    if (failedCount === 0) {
      setFailedCount(1);
    } else if (failedCount === 1 && backendPods >= 6) {
      setFailedCount(2);
    } else {
      setFailedCount(0);
    }
  };

  const copyText = (key: string, text: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const downloadFile = (filename: string, content: string) => {
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // SVG 1: Maglev Backend Flow Distribution Bar Chart
  const distW = 860;
  const distH = 258;
  const padL = 52;
  const padR = 20;
  const padT = 36;
  const padB = 46;
  const innerW = distW - padL - padR;
  const innerH = distH - padT - padB;
  const idealShare = 100 / Math.max(data.healthy_backends_after, 1);
  const maxBarPct = Math.max(idealShare * 1.45, ...data.backends.map((b) => b.maglev_share_after_pct), 12);
  const slotW = innerW / data.backends.length;
  const barW = Math.max(18, Math.min(44, slotW * 0.68));
  const idealY = padT + innerH - (idealShare / maxBarPct) * innerH;

  // SVG 2: WireGuard vs Envoy mTLS Throughput & Tail Latency Chart
  const cryptoW = 640;
  const cryptoH = 216;
  const maxGbps = Math.max(...data.encryption_profiles.map((p) => p.throughput_gbps_per_core), 20);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Top KPI Strip */}
      <section className="kpi-strip" aria-label="Maglev and Kernel WireGuard Telemetry">
        <div className="kpi-card">
          <span className="kpi-label">{t.maglev.kpiDisruption}</span>
          <span className={`kpi-value ${data.maglev_disruption_pct < 20 ? "lime" : "crimson"}`}>
            {data.maglev_disruption_pct.toFixed(2)}%
          </span>
          <span className="kpi-sub">
            {t.maglev.vsModulo}: {data.modulo_disruption_pct.toFixed(2)}% (
            {data.disruption_reduction_factor.toFixed(1)}x {t.maglev.fewerResets})
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">{t.maglev.kpiSkew}</span>
          <span className="kpi-value cyan">{data.maglev_max_load_skew_pct.toFixed(2)}%</span>
          <span className="kpi-sub">
            M={data.request.table_size} // {t.maglev.tableSkewSub}
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">{t.maglev.kpiWgThroughput}</span>
          <span className="kpi-value lime">{wgProfile.throughput_gbps_per_core.toFixed(1)} Gbps/c</span>
          <span className="kpi-sub">
            {data.wireguard_vs_mtls_throughput_ratio.toFixed(2)}x {t.maglev.vsEnvoyMtls} (
            {mtlsProfile.throughput_gbps_per_core.toFixed(1)} Gbps/c)
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">{t.maglev.kpiWgP99}</span>
          <span className="kpi-value cyan">{wgProfile.p99_latency_ms.toFixed(2)} ms</span>
          <span className="kpi-sub">
            vs {mtlsProfile.p99_latency_ms.toFixed(2)} ms ({data.wireguard_vs_mtls_p99_speedup.toFixed(1)}x{" "}
            {t.maglev.fasterThanMtls})
          </span>
        </div>
      </section>

      {/* Controls + SVG Maglev Distribution & Connection Disruption Comparison */}
      <section className="tetragon-grid">
        <aside className="plate">
          <div className="plate-header">
            <span className="plate-title">{t.maglev.controlsTitle}</span>
            <span className="status-chip lime">BPF_LB_MAGLEV</span>
          </div>
          <div className="plate-body">
            <div className="control-group">
              <button
                type="button"
                className={`action-btn ${failedCount > 0 ? "active-flood" : ""}`}
                onClick={triggerDrainToggle}
              >
                {failedCount === 0
                  ? t.maglev.simulateDrainBtn
                  : failedCount === 1
                    ? `${t.maglev.simulateDrainBtn} (1 -> 2)`
                    : t.maglev.restoreHealthyBtn}
              </button>
            </div>

            <div className="control-group">
              <div className="control-row">
                <span className="control-label">{t.maglev.backendPodsLabel}</span>
                <span className="control-val">
                  {backendPods} PODS ({data.healthy_backends_after} UP)
                </span>
              </div>
              <input
                type="range"
                min={4}
                max={16}
                step={1}
                value={backendPods}
                onChange={(e) => {
                  const next = Number(e.target.value);
                  setBackendPods(next);
                  if (failedCount > next - 2) setFailedCount(Math.max(0, next - 2));
                }}
              />
            </div>

            <div className="control-group">
              <div className="control-row">
                <span className="control-label">{t.maglev.failedPodsLabel}</span>
                <span className="control-val" style={{ color: failedCount > 0 ? "#F43F5E" : "#84CC16" }}>
                  {failedCount} {t.maglev.drainedLabel}
                </span>
              </div>
              <div className="segmented three">
                {([0, 1, 2] as const).map((cnt) => (
                  <button
                    key={cnt}
                    type="button"
                    className={`seg-btn ${failedCount === cnt ? (cnt === 0 ? "active-lime" : "active-crimson") : ""}`}
                    onClick={() => setFailedCount(Math.min(cnt, backendPods - 2))}
                  >
                    {cnt === 0 ? "0 DRAIN" : `${cnt} CRASH`}
                  </button>
                ))}
              </div>
            </div>

            <div className="control-group">
              <div className="control-row">
                <span className="control-label">{t.maglev.primeTableLabel}</span>
                <span className="control-val">M = {tableSize}</span>
              </div>
              <div className="preset-strip" style={{ marginBottom: 0 }}>
                {PRIME_SIZES.map((m) => (
                  <button
                    key={m}
                    type="button"
                    className={`mini-btn ${tableSize === m ? "active" : ""}`}
                    onClick={() => setTableSize(m)}
                  >
                    {m}
                  </button>
                ))}
              </div>
            </div>

            <div className="control-group">
              <div className="control-row">
                <span className="control-label">{t.maglev.mtuLabel}</span>
              </div>
              <div className="segmented">
                <button
                  type="button"
                  className={`seg-btn ${mtuBytes === 1500 ? "active-cyan" : ""}`}
                  onClick={() => setMtuBytes(1500)}
                >
                  1500B STD
                </button>
                <button
                  type="button"
                  className={`seg-btn ${mtuBytes === 9000 ? "active-lime" : ""}`}
                  onClick={() => setMtuBytes(9000)}
                >
                  9000B JUMBO
                </button>
              </div>
            </div>

            <div className="control-group">
              <div className="control-row">
                <span className="control-label">{t.maglev.cpuCoresLabel}</span>
                <span className="control-val">{cpuCores} vCPU</span>
              </div>
              <div className="segmented three">
                {([8, 16, 32] as const).map((c) => (
                  <button
                    key={c}
                    type="button"
                    className={`seg-btn ${cpuCores === c ? "active-cyan" : ""}`}
                    onClick={() => setCpuCores(c)}
                  >
                    {c} CORES
                  </button>
                ))}
              </div>
            </div>
          </div>
        </aside>

        {/* Right: SVG Maglev Distribution + Disruption Comparison Bars */}
        <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
          <div className="plate">
            <div className="plate-header">
              <span className="plate-title">{t.maglev.distributionChartTitle}</span>
              <span className={`status-chip ${failedCount > 0 ? "crimson" : "lime"}`}>
                {failedCount > 0
                  ? `${failedCount} POD ${t.maglev.drainedLabel} // 10,000 FLOWS`
                  : `${backendPods} PODS ${t.maglev.healthyLabel}`}
              </span>
            </div>
            <div className="plate-body">
              <svg
                viewBox={`0 0 ${distW} ${distH}`}
                width="100%"
                className="responsive-svg"
                role="img"
                aria-label="Maglev Backend Load Distribution Chart"
              >
                {/* Horizontal Y Grid */}
                {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                  const y = padT + innerH - frac * innerH;
                  const pct = (maxBarPct * frac).toFixed(0);
                  return (
                    <g key={frac}>
                      <line x1={padL} y1={y} x2={distW - padR} y2={y} stroke="#1E293B" strokeDasharray="3 3" />
                      <text x={padL - 8} y={y + 4} textAnchor="end" fill="#8C9DB5" fontSize="10" fontFamily="JetBrains Mono">
                        {pct}%
                      </text>
                    </g>
                  );
                })}

                {/* Ideal uniform load line + non-overlapping top-right legend */}
                <line
                  x1={padL}
                  y1={idealY}
                  x2={distW - padR}
                  y2={idealY}
                  stroke="#06B6D4"
                  strokeWidth={1.5}
                  strokeDasharray="6 4"
                />
                <line
                  x1={distW - padR - 235}
                  y1={12}
                  x2={distW - padR - 210}
                  y2={12}
                  stroke="#06B6D4"
                  strokeWidth={2}
                  strokeDasharray="5 3"
                />
                <text
                  x={distW - padR}
                  y={16}
                  textAnchor="end"
                  fill="#06B6D4"
                  fontSize="10"
                  fontWeight="700"
                  fontFamily="JetBrains Mono"
                >
                  {t.maglev.idealTargetLabel}: {idealShare.toFixed(1)}%
                </text>

                {/* Per-Pod Bars */}
                {data.backends.map((b, idx) => {
                  const cx = padL + idx * slotW + slotW / 2;
                  const x = cx - barW / 2;
                  const isDrained = b.status === "DRAINED";
                  const barH = isDrained ? 22 : Math.max(4, (b.maglev_share_after_pct / maxBarPct) * innerH);
                  const y = padT + innerH - barH;
                  const isHover = hoveredPod?.pod_id === b.pod_id;
                  const podShort = `P${String(idx).padStart(2, "0")}`;

                  return (
                    <g
                      key={b.pod_id}
                      onMouseEnter={() => setHoveredPod(b)}
                      onMouseLeave={() => setHoveredPod(null)}
                      style={{ cursor: "pointer" }}
                    >
                      <rect
                        x={x}
                        y={y}
                        width={barW}
                        height={barH}
                        fill={isDrained ? "rgba(244, 63, 94, 0.25)" : "#84CC16"}
                        stroke={isHover ? "#EEF2F7" : isDrained ? "#F43F5E" : "#A3E635"}
                        strokeDasharray={isDrained ? "3 2" : undefined}
                        strokeWidth={isHover ? 1.8 : 1}
                        opacity={isDrained ? 1 : isHover ? 1 : 0.88}
                      />
                      <text
                        x={cx}
                        y={y - 5}
                        textAnchor="middle"
                        fill={isDrained ? "#F43F5E" : "#EEF2F7"}
                        fontSize="9"
                        fontWeight="600"
                        fontFamily="JetBrains Mono"
                      >
                        {isDrained ? "DOWN" : `${b.maglev_share_after_pct.toFixed(1)}%`}
                      </text>
                      <text
                        x={cx}
                        y={distH - 22}
                        textAnchor="middle"
                        fill={isDrained ? "#F43F5E" : "#AEBFD4"}
                        fontSize="10"
                        fontWeight="700"
                        fontFamily="JetBrains Mono"
                      >
                        {podShort}
                      </text>
                      <text
                        x={cx}
                        y={distH - 8}
                        textAnchor="middle"
                        fill="#8C9DB5"
                        fontSize="8.5"
                        fontFamily="JetBrains Mono"
                      >
                        {isDrained ? "0s" : `${b.maglev_slots_after}s`}
                      </text>
                    </g>
                  );
                })}
              </svg>

              {/* Connection Disruption Comparison Bar Chart */}
              <div
                style={{
                  marginTop: 12,
                  padding: "12px 14px",
                  background: "#0D121A",
                  border: "1px solid #243042",
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                }}
              >
                <div className="control-row">
                  <span className="control-label" style={{ color: "#EEF2F7", fontWeight: 700 }}>
                    {t.maglev.disruptionCompareTitle}
                  </span>
                  <span className="mono" style={{ fontSize: 10.5, color: "#84CC16" }}>
                    IDEAL 1/N: {data.maglev_theoretical_ideal_pct.toFixed(1)}%
                  </span>
                </div>

                <div>
                  <div className="control-row" style={{ marginBottom: 4 }}>
                    <span className="control-label" style={{ color: "#84CC16" }}>
                      {t.maglev.maglevLabel}
                    </span>
                    <span className="control-val" style={{ color: "#84CC16" }}>
                      {data.maglev_disrupted_flows.toLocaleString()} / 10,000 ({data.maglev_disruption_pct.toFixed(2)}%)
                    </span>
                  </div>
                  <div className="stack-meter-track" style={{ height: 12, marginTop: 0 }}>
                    <div
                      className="stack-meter-fill"
                      style={{ width: `${Math.max(1.5, data.maglev_disruption_pct)}%` }}
                    />
                  </div>
                </div>

                <div>
                  <div className="control-row" style={{ marginBottom: 4 }}>
                    <span className="control-label" style={{ color: "#F43F5E" }}>
                      {t.maglev.moduloLabel}
                    </span>
                    <span className="control-val" style={{ color: "#F43F5E" }}>
                      {data.modulo_disrupted_flows.toLocaleString()} / 10,000 ({data.modulo_disruption_pct.toFixed(2)}%)
                    </span>
                  </div>
                  <div className="stack-meter-track" style={{ height: 12, marginTop: 0 }}>
                    <div
                      className="stack-meter-fill overflow"
                      style={{ width: `${Math.max(1.5, data.modulo_disruption_pct)}%` }}
                    />
                  </div>
                </div>

                <div className="mono" style={{ fontSize: 11, color: "#AEBFD4" }}>
                  {hoveredPod
                    ? `${hoveredPod.pod_id.toUpperCase()} (${hoveredPod.status}) // MAGLEV SLOTS: ${hoveredPod.maglev_slots_before} -> ${hoveredPod.maglev_slots_after} | FLOWS: ${hoveredPod.maglev_flows_before} -> ${hoveredPod.maglev_flows_after} (${hoveredPod.maglev_share_after_pct.toFixed(2)}%)`
                    : data.summary}
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Bottom Row: Kernel WireGuard vs Istio mTLS Comparison + cilium-config ConfigMap YAML */}
      <section className="grid-two-col">
        <div className="plate">
          <div className="plate-header">
            <span className="plate-title">{t.maglev.cryptoCompareTitle}</span>
            <span className="status-chip cyan">MTU {mtuBytes}B</span>
          </div>
          <div className="plate-body">
            <svg
              viewBox={`0 0 ${cryptoW} ${cryptoH}`}
              width="100%"
              className="responsive-svg"
              role="img"
              aria-label="Cilium Kernel WireGuard vs Istio Envoy mTLS Throughput and Latency Chart"
            >
              <text x="12" y="18" fill="#8C9DB5" fontSize="10" fontWeight="700" fontFamily="JetBrains Mono">
                {t.maglev.throughputAxis}
              </text>
              <text x="450" y="18" fill="#8C9DB5" fontSize="10" fontWeight="700" fontFamily="JetBrains Mono">
                {t.maglev.p99Axis}
              </text>

              {data.encryption_profiles.map((prof, idx) => {
                const y = 38 + idx * 58;
                const tputW = Math.max(12, (prof.throughput_gbps_per_core / maxGbps) * 280);
                const p99W = Math.max(10, (prof.p99_latency_ms / 3.0) * 145);
                const barColor =
                  prof.mode === "cilium_wireguard"
                    ? "#84CC16"
                    : prof.mode === "istio_mtls"
                      ? "#A855F7"
                      : "#06B6D4";
                return (
                  <g key={prof.mode}>
                    <text x="12" y={y} fill="#EEF2F7" fontSize="10.5" fontWeight="700" fontFamily="JetBrains Mono">
                      {prof.label}
                    </text>
                    <rect x="12" y={y + 8} width={tputW} height="20" fill={barColor} opacity={0.9} />
                    <text
                      x={18 + tputW}
                      y={y + 22}
                      fill={barColor}
                      fontSize="10.5"
                      fontWeight="700"
                      fontFamily="JetBrains Mono"
                    >
                      {prof.throughput_gbps_per_core.toFixed(1)} Gbps/c
                    </text>

                    <rect
                      x="450"
                      y={y + 8}
                      width={p99W}
                      height="20"
                      fill={prof.mode === "istio_mtls" ? "#F43F5E" : barColor}
                      opacity={0.85}
                    />
                    <text
                      x={456 + p99W}
                      y={y + 22}
                      fill={prof.mode === "istio_mtls" ? "#FDA4AF" : "#EEF2F7"}
                      fontSize="10"
                      fontWeight="700"
                      fontFamily="JetBrains Mono"
                    >
                      {prof.p99_latency_ms.toFixed(2)} ms
                    </text>
                  </g>
                );
              })}
            </svg>

            <div className="table-scroll" style={{ marginTop: 12 }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{t.maglev.colProfile}</th>
                    <th className="nowrap">{t.maglev.colGbpsCore}</th>
                    <th className="nowrap">{t.maglev.colClusterGbps}</th>
                    <th className="nowrap">{t.maglev.colP99}</th>
                    <th className="nowrap">{t.maglev.colCpuTax}</th>
                    <th className="nowrap">{t.maglev.colCopies}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.encryption_profiles.map((prof) => (
                    <tr key={prof.mode}>
                      <td>
                        <div style={{ fontWeight: 700 }}>{prof.label}</div>
                        <div style={{ fontSize: 10, color: "#8C9DB5" }}>{prof.cipher_suite}</div>
                      </td>
                      <td
                        className="nowrap"
                        style={{
                          color: prof.mode === "istio_mtls" ? "#F43F5E" : "#84CC16",
                          fontWeight: 700,
                        }}
                      >
                        {prof.throughput_gbps_per_core.toFixed(1)} Gbps
                      </td>
                      <td className="nowrap">{prof.cluster_aggregate_gbps.toFixed(1)} Gbps</td>
                      <td className="nowrap">{prof.p99_latency_ms.toFixed(2)} ms</td>
                      <td className="nowrap">{prof.cpu_crypto_overhead_pct.toFixed(1)}%</td>
                      <td className="nowrap">{prof.userspace_buffer_copies}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div className="plate">
          <div className="plate-header">
            <span className="plate-title">{t.maglev.configYamlTitle}</span>
            <div className="scene-hud-group">
              <button
                type="button"
                className="mini-btn"
                onClick={() => copyText("cilium_cfg", data.cilium_config_yaml)}
              >
                {copiedKey === "cilium_cfg" ? t.policy.copied : t.maglev.copyConfigYaml}
              </button>
              <button
                type="button"
                className="mini-btn active"
                onClick={() => downloadFile("cilium-maglev-wireguard-config.yaml", data.cilium_config_yaml)}
              >
                {t.maglev.exportConfigYaml}
              </button>
            </div>
          </div>
          <div className="plate-body">
            <pre className="code-block">{data.cilium_config_yaml}</pre>
          </div>
        </div>
      </section>
    </div>
  );
};

export default MaglevWireGuardLab;
