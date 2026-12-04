import React, { useState } from "react";
import type { HopStageLatency, MeshCompareResponse, StageDomain } from "../engines/datapathEngine";
import type { UiDictionary } from "../i18n";

interface LatencyWaterfallChartProps {
  meshData: MeshCompareResponse;
  t: UiDictionary;
}

const DOMAIN_COLOR: Record<StageDomain, string> = {
  userspace_app: "#06B6D4",
  kernel_ebpf: "#84CC16",
  kernel_netfilter: "#F59E0B",
  userspace_sidecar: "#A855F7",
};

const DOMAIN_LABELS: Array<{ domain: StageDomain; label: string }> = [
  { domain: "userspace_app", label: "APP SYSCALL" },
  { domain: "kernel_ebpf", label: "KERNEL EBPF" },
  { domain: "kernel_netfilter", label: "NETFILTER / TCP" },
  { domain: "userspace_sidecar", label: "ENVOY SIDECAR" },
];

export const LatencyWaterfallChart: React.FC<LatencyWaterfallChartProps> = ({ meshData, t }) => {
  const [view, setView] = useState<"waterfall" | "memory">("waterfall");
  const [hoveredStage, setHoveredStage] = useState<HopStageLatency | null>(null);

  const sidecarMaxUs = Math.max(meshData.istio_sidecar.p99_latency_us, 1);
  const waterfallScale = 475 / sidecarMaxUs;
  const ebpfBarEndX =
    135 +
    meshData.ebpf_sockmap.stages.reduce((acc, st) => acc + Math.max(3, st.latency_us * waterfallScale), 0);
  const calloutX = Math.max(205, Math.min(360, ebpfBarEndX + 16));

  // Memory scaling chart coordinates
  const chartW = 640;
  const chartH = 220;
  const padL = 64;
  const padR = 24;
  const padT = 18;
  const padB = 34;
  const innerW = chartW - padL - padR;
  const innerH = chartH - padT - padB;
  const curve = meshData.scaling_curve;
  const maxMemMb = Math.max(...curve.map((p) => p.sidecar_memory_mb), 1000);

  const toX = (pods: number) => padL + ((pods - 10) / (2000 - 10)) * innerW;
  const toY = (mb: number) => padT + innerH - (mb / maxMemMb) * innerH;

  const sidecarPoly = curve.map((p) => `${toX(p.pod_count).toFixed(1)},${toY(p.sidecar_memory_mb).toFixed(1)}`).join(" ");
  const ebpfPoly = curve.map((p) => `${toX(p.pod_count).toFixed(1)},${toY(p.ebpf_memory_mb).toFixed(1)}`).join(" ");

  return (
    <div className="plate">
      <div className="plate-header">
        <span className="plate-title">
          {view === "waterfall" ? t.waterfall.titleWaterfall : t.waterfall.titleMemory}
        </span>
        <div className="scene-hud-group">
          <button
            type="button"
            className={`mini-btn ${view === "waterfall" ? "active" : ""}`}
            onClick={() => setView("waterfall")}
          >
            {t.waterfall.btnWaterfall}
          </button>
          <button
            type="button"
            className={`mini-btn ${view === "memory" ? "active" : ""}`}
            onClick={() => setView("memory")}
          >
            {t.waterfall.btnMemory}
          </button>
        </div>
      </div>

      <div className="plate-body">
        {view === "waterfall" ? (
          <>
            <svg viewBox="0 0 640 225" width="100%" className="responsive-svg" role="img" aria-label="P99 Latency Waterfall Chart">
              {/* Axis grid */}
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const x = 135 + frac * 475;
                const usVal = Math.round(sidecarMaxUs * frac);
                return (
                  <g key={frac}>
                    <line x1={x} y1={18} x2={x} y2={170} stroke="#1E293B" strokeDasharray="3 3" />
                    <text x={x} y={188} textAnchor="middle" fill="#8C9DB5" fontSize="10" fontFamily="JetBrains Mono">
                      {(usVal / 1000).toFixed(2)}ms
                    </text>
                  </g>
                );
              })}

              {/* Row 1: Istio Envoy Sidecar */}
              <text x={8} y={54} fill="#A855F7" fontSize="11" fontWeight="700" fontFamily="JetBrains Mono">
                ISTIO SIDECAR
              </text>
              <text x={8} y={70} fill="#AEBFD4" fontSize="10" fontFamily="JetBrains Mono">
                P99 {meshData.istio_sidecar.p99_latency_ms.toFixed(2)} ms
              </text>
              {(() => {
                let offset = 135;
                return meshData.istio_sidecar.stages.map((st) => {
                  const w = Math.max(2, st.latency_us * waterfallScale);
                  const rx = offset;
                  offset += w;
                  return (
                    <rect
                      key={`sc-${st.stage_id}`}
                      x={rx}
                      y={38}
                      width={Math.max(1.5, w - 1)}
                      height={36}
                      fill={DOMAIN_COLOR[st.domain]}
                      opacity={hoveredStage?.stage_id === st.stage_id ? 1 : 0.88}
                      style={{ cursor: "pointer" }}
                      onMouseEnter={() => setHoveredStage(st)}
                      onMouseLeave={() => setHoveredStage(null)}
                    />
                  );
                });
              })()}
              {/* Sidecar Tail jitter bar */}
              {(() => {
                const p50X = 135 + meshData.istio_sidecar.p50_latency_us * waterfallScale;
                const tailW = Math.max(
                  4,
                  (meshData.istio_sidecar.p99_latency_us - meshData.istio_sidecar.p50_latency_us) * waterfallScale,
                );
                return (
                  <rect
                    x={p50X}
                    y={38}
                    width={tailW}
                    height={36}
                    fill="#F43F5E"
                    fillOpacity={0.35}
                    stroke="#F43F5E"
                    strokeDasharray="3 2"
                  />
                );
              })()}

              {/* Row 2: Cilium eBPF Sockmap */}
              <text x={8} y={128} fill="#84CC16" fontSize="11" fontWeight="700" fontFamily="JetBrains Mono">
                CILIUM EBPF
              </text>
              <text x={8} y={144} fill="#AEBFD4" fontSize="10" fontFamily="JetBrains Mono">
                P99 {meshData.ebpf_sockmap.p99_latency_ms.toFixed(2)} ms
              </text>
              {(() => {
                let offset = 135;
                return meshData.ebpf_sockmap.stages.map((st) => {
                  const w = Math.max(3, st.latency_us * waterfallScale);
                  const rx = offset;
                  offset += w;
                  return (
                    <rect
                      key={`eb-${st.stage_id}`}
                      x={rx}
                      y={112}
                      width={Math.max(2, w - 1)}
                      height={36}
                      fill={DOMAIN_COLOR[st.domain]}
                      opacity={hoveredStage?.stage_id === st.stage_id ? 1 : 0.94}
                      style={{ cursor: "pointer" }}
                      onMouseEnter={() => setHoveredStage(st)}
                      onMouseLeave={() => setHoveredStage(null)}
                    />
                  );
                });
              })()}

              {/* Dynamic Speedup callout annotation */}
              <text x={calloutX} y={134} fill="#84CC16" fontSize="11" fontWeight="700" fontFamily="JetBrains Mono">
                {meshData.p99_speedup_factor.toFixed(1)}x {t.waterfall.fasterP99} (-{meshData.p99_latency_saved_ms.toFixed(2)} ms {t.waterfall.saved})
              </text>

              {/* Inline Domain Legend */}
              {DOMAIN_LABELS.map((item, idx) => {
                const lx = 12 + idx * 155;
                return (
                  <g key={item.domain}>
                    <rect x={lx} y={205} width={8} height={8} fill={DOMAIN_COLOR[item.domain]} />
                    <text x={lx + 13} y={213} fill="#8C9DB5" fontSize="9.5" fontFamily="JetBrains Mono">
                      {item.label}
                    </text>
                  </g>
                );
              })}
            </svg>

            <div
              className="mono"
              style={{
                marginTop: 8,
                padding: "8px 10px",
                background: "#0D121A",
                border: "1px solid #243042",
                fontSize: 11,
                display: "flex",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 8,
              }}
            >
              {hoveredStage ? (
                <>
                  <span style={{ color: "#EEF2F7" }}>
                    {t.waterfall.stagePrefix}: {hoveredStage.label}
                  </span>
                  <span style={{ color: DOMAIN_COLOR[hoveredStage.domain], fontWeight: 700 }}>
                    {hoveredStage.latency_us.toFixed(1)} us ({hoveredStage.domain})
                  </span>
                </>
              ) : (
                <>
                  <span style={{ color: "#AEBFD4" }}>{t.waterfall.hoverHint}</span>
                  <span style={{ color: "#84CC16" }}>
                    {t.waterfall.copiesCtx}: {meshData.ebpf_sockmap.socket_buffer_copies} vs{" "}
                    {meshData.istio_sidecar.socket_buffer_copies} | {meshData.ebpf_sockmap.context_switches_per_hop} vs{" "}
                    {meshData.istio_sidecar.context_switches_per_hop}
                  </span>
                </>
              )}
            </div>
          </>
        ) : (
          <>
            <svg viewBox={`0 0 ${chartW} ${chartH}`} width="100%" className="responsive-svg" role="img" aria-label="Cluster Memory Scaling Chart">
              {[0, 0.25, 0.5, 0.75, 1].map((f) => {
                const y = padT + innerH - f * innerH;
                const gb = ((maxMemMb * f) / 1024).toFixed(0);
                return (
                  <g key={f}>
                    <line x1={padL} y1={y} x2={chartW - padR} y2={y} stroke="#1E293B" strokeDasharray="3 3" />
                    <text x={padL - 8} y={y + 4} textAnchor="end" fill="#8C9DB5" fontSize="10" fontFamily="JetBrains Mono">
                      {gb} GB
                    </text>
                  </g>
                );
              })}

              {[10, 500, 1000, 1500, 2000].map((pods) => (
                <text
                  key={pods}
                  x={toX(pods)}
                  y={chartH - 10}
                  textAnchor="middle"
                  fill="#8C9DB5"
                  fontSize="10"
                  fontFamily="JetBrains Mono"
                >
                  {pods} pods
                </text>
              ))}

              <polyline fill="none" stroke="#A855F7" strokeWidth="2.5" points={sidecarPoly} />
              <polyline fill="none" stroke="#84CC16" strokeWidth="2.5" points={ebpfPoly} />

              {curve.map((pt) => (
                <g key={pt.pod_count}>
                  <circle cx={toX(pt.pod_count)} cy={toY(pt.sidecar_memory_mb)} r="3.5" fill="#A855F7" />
                  <circle cx={toX(pt.pod_count)} cy={toY(pt.ebpf_memory_mb)} r="3.5" fill="#84CC16" />
                </g>
              ))}

              <text x={padL + 12} y={padT + 14} fill="#A855F7" fontSize="10" fontWeight="700" fontFamily="JetBrains Mono">
                ISTIO SIDECAR (~65 MB / POD)
              </text>
              <text x={padL + 12} y={padT + 30} fill="#84CC16" fontSize="10" fontWeight="700" fontFamily="JetBrains Mono">
                CILIUM EBPF DAEMONSET (~18 MB / NODE)
              </text>
            </svg>
            <div
              className="mono"
              style={{
                marginTop: 8,
                padding: "8px 10px",
                background: "#0D121A",
                border: "1px solid #243042",
                fontSize: 11,
                display: "flex",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 8,
              }}
            >
              <span style={{ color: "#AEBFD4" }}>
                {t.waterfall.activeCluster} ({meshData.request.pod_count} {t.kpi.podsUnit} / {meshData.request.node_count} {t.controls.nodesUnit}):
              </span>
              <span style={{ color: "#84CC16", fontWeight: 700 }}>
                {(meshData.memory_saved_mb / 1024).toFixed(2)} GB {t.waterfall.ramSaved} ({meshData.memory_reduction_pct.toFixed(1)}% {t.waterfall.reduction})
              </span>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
