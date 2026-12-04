import React, { useState } from "react";
import type { FlameLayer, FlamegraphResponse, FlamegraphSpan } from "../engines/ebpfEngine";
import type { UiDictionary } from "../i18n";

interface FlamegraphChartProps {
  data: FlamegraphResponse;
  t: UiDictionary;
}

const LAYER_COLORS: Record<FlameLayer, { fill: string; stroke: string; label: string }> = {
  hardware_nic: { fill: "#1E293B", stroke: "#64748B", label: "NIC / RINGBUF" },
  kernel_xdp: { fill: "#4D7C0F", stroke: "#84CC16", label: "XDP DRIVER" },
  bpf_prog: { fill: "#65A30D", stroke: "#A3E635", label: "BPF JIT PROG" },
  kernel_net: { fill: "#B45309", stroke: "#F59E0B", label: "KERNEL NET / IPTABLES" },
  userspace_proxy: { fill: "#7E22CE", stroke: "#A855F7", label: "ENVOY SIDECAR" },
  app_runtime: { fill: "#0E7490", stroke: "#06B6D4", label: "K8S APP HANDLER" },
};

export const FlamegraphChart: React.FC<FlamegraphChartProps> = ({ data, t }) => {
  const [selectedSpan, setSelectedSpan] = useState<FlamegraphSpan | null>(null);

  const maxDepth = Math.max(...data.spans.map((s) => s.depth), 3);
  const rowH = 34;
  const rowGap = 4;
  const svgW = 860;
  const svgH = (maxDepth + 1) * (rowH + rowGap) + 18;

  const active = selectedSpan ?? data.spans.find((s) => s.id === "k8s_app") ?? data.spans[0];

  return (
    <div className="plate">
      <div className="plate-header">
        <span className="plate-title">
          {t.policy.flameTitle} // {data.sampling_hz}Hz ({data.total_samples.toLocaleString()} {t.policy.samplesUnit.toUpperCase()})
        </span>
        <div className="scene-hud-group">
          <span className="status-chip cyan">
            {t.policy.appCpuChip}: {data.app_useful_cpu_pct.toFixed(1)}%
          </span>
          <span className="status-chip lime">XDP: {data.xdp_filter_cpu_pct.toFixed(1)}%</span>
          <span className="status-chip violet">
            {t.policy.proxyTaxChip}: {data.proxy_overhead_cpu_pct.toFixed(1)}%
          </span>
        </div>
      </div>

      <div className="plate-body">
        <svg viewBox={`0 0 ${svgW} ${svgH}`} width="100%" className="responsive-svg" role="img" aria-label="CPU Ring-Buffer Flamegraph">
          {data.spans.map((span) => {
            const x = (span.start_pct / 100) * svgW;
            const w = Math.max(2, (span.width_pct / 100) * svgW - 1.5);
            const y = svgH - 10 - (span.depth + 1) * (rowH + rowGap);
            const palette = LAYER_COLORS[span.layer];
            const isSel = active?.id === span.id;
            const maxChars = Math.floor(w / 6.8);
            const label =
              maxChars >= 6
                ? span.symbol.length > maxChars
                  ? `${span.symbol.slice(0, maxChars - 2)}..`
                  : span.symbol
                : "";

            return (
              <g
                key={span.id}
                onClick={() => setSelectedSpan(span)}
                onMouseEnter={() => setSelectedSpan(span)}
                style={{ cursor: "pointer" }}
              >
                <rect
                  x={x}
                  y={y}
                  width={w}
                  height={rowH}
                  fill={palette.fill}
                  stroke={isSel ? "#EEF2F7" : palette.stroke}
                  strokeWidth={isSel ? 1.8 : 1}
                  opacity={isSel ? 1 : 0.92}
                />
                {label && (
                  <text
                    x={x + 6}
                    y={y + 21}
                    fill="#F8FAFC"
                    fontSize="10.5"
                    fontFamily="JetBrains Mono"
                    fontWeight={isSel ? "700" : "500"}
                  >
                    {label} ({span.width_pct.toFixed(1)}%)
                  </text>
                )}
              </g>
            );
          })}
        </svg>

        {active && (
          <div
            style={{
              marginTop: 10,
              padding: "10px 12px",
              background: "#0D121A",
              border: "1px solid #243042",
              display: "flex",
              flexWrap: "wrap",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 10,
            }}
          >
            <div>
              <div className="mono" style={{ fontSize: 12, color: "#EEF2F7", fontWeight: 700 }}>
                {t.policy.framePrefix}: {active.symbol}
              </div>
              <div style={{ fontSize: 12, color: "#AEBFD4", marginTop: 2 }}>{active.description}</div>
            </div>
            <div className="mono" style={{ fontSize: 11, textAlign: "right" }}>
              <div style={{ color: LAYER_COLORS[active.layer].stroke, fontWeight: 700 }}>
                {LAYER_COLORS[active.layer].label}
              </div>
              <div style={{ color: "#CBD5E1" }}>
                {active.width_pct.toFixed(2)}% CPU // {active.samples.toLocaleString()} {t.policy.samplesUnit}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
