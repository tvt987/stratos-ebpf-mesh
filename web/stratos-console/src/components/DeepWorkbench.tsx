import React, { startTransition, useDeferredValue, useMemo, useState } from "react";
import {
  type AttackVector,
  type MeshCompareResponse,
  type MeshMode,
  type NicSpeedGbps,
  type XdpDdosResponse,
  evaluateLayerCycleBudget,
  evaluateXdpTokenBucket,
} from "../engines/datapathEngine";
import type { UiDictionary } from "../i18n";
import { LatencyWaterfallChart } from "./LatencyWaterfallChart";
import { VerifierLab } from "./VerifierLab";
import { PolicyAndExportPanel } from "./PolicyAndExportPanel";
import { TetragonGuardLab } from "./TetragonGuardLab";
import { MaglevWireGuardLab } from "./MaglevWireGuardLab";

export type DeepModuleId = "datapath" | "verifier" | "profiler" | "tetragon" | "maglev";

export interface DeepWorkbenchProps {
  activeModule: DeepModuleId;
  onSelectModule: (mod: DeepModuleId) => void;
  mode: MeshMode;
  onModeChange: (m: MeshMode) => void;
  attackPps: number;
  floodActive: boolean;
  attackVector: AttackVector;
  nicSpeedGbps: NicSpeedGbps;
  meshData: MeshCompareResponse;
  xdpData: XdpDdosResponse;
  compactDrawer?: boolean;
  onCloseDrawer?: () => void;
  t: UiDictionary;
}

export const DeepWorkbench: React.FC<DeepWorkbenchProps> = ({
  activeModule,
  onSelectModule,
  mode,
  onModeChange,
  attackPps,
  floodActive,
  attackVector,
  nicSpeedGbps,
  meshData,
  xdpData,
  compactDrawer = false,
  onCloseDrawer,
  t,
}) => {
  const [refillMpps, setRefillMpps] = useState<number>(0.5);
  const [burstTokensM, setBurstTokensM] = useState<number>(0.25);
  const [cpuGhz, setCpuGhz] = useState<number>(3.0);

  const deferredAttackPps = useDeferredValue(attackPps);
  const deferredAttackVector = useDeferredValue(attackVector);
  const deferredNicSpeedGbps = useDeferredValue(nicSpeedGbps);
  const deferredRefillMpps = useDeferredValue(refillMpps);
  const deferredBurstTokensM = useDeferredValue(burstTokensM);
  const deferredCpuGhz = useDeferredValue(cpuGhz);

  const cycleBudget = useMemo(
    () =>
      evaluateLayerCycleBudget({
        attack_vector: deferredAttackVector,
        nic_speed_gbps: deferredNicSpeedGbps,
        cpu_cores: 16,
        cpu_ghz: deferredCpuGhz,
      }),
    [deferredAttackVector, deferredNicSpeedGbps, deferredCpuGhz],
  );

  const tokenBucket = useMemo(
    () =>
      evaluateXdpTokenBucket({
        incoming_syn_mpps: floodActive ? deferredAttackPps : 0.4,
        refill_rate_mpps: deferredRefillMpps,
        burst_tokens_millions: deferredBurstTokensM,
        window_seconds: 1.0,
        cpu_ghz: deferredCpuGhz,
      }),
    [floodActive, deferredAttackPps, deferredRefillMpps, deferredBurstTokensM, deferredCpuGhz],
  );

  const cyclesByLayer = useMemo(() => {
    const map: Record<string, number> = {};
    for (const item of cycleBudget.layers) {
      map[item.layer] = item.cpu_cycles_per_packet;
    }
    return map;
  }, [cycleBudget]);

  const activeMitigation =
    mode === "ebpf_sockmap"
      ? xdpData.layers.find((l) => l.layer === "xdp_native")!
      : xdpData.layers.find((l) => l.layer === "iptables_raw")!;

  const moduleList: Array<{ id: DeepModuleId; label: string }> = [
    { id: "datapath", label: t.tabs.datapathShort },
    { id: "verifier", label: t.tabs.verifierShort },
    { id: "profiler", label: t.tabs.profilerShort },
    { id: "tetragon", label: t.tabs.tetragonShort },
    { id: "maglev", label: t.tabs.maglevShort },
  ];

  return (
    <div className={`deep-workbench-root ${compactDrawer ? "compact-drawer" : ""}`}>
      <div className="workbench-nav-bar">
        <div className="workbench-tab-strip" role="tablist" aria-label="Kernel Engineering Labs">
          {moduleList.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={activeModule === item.id}
              className={`wb-tab-btn mono ${activeModule === item.id ? "active" : ""}`}
              onClick={() => startTransition(() => onSelectModule(item.id))}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="workbench-actions">
          <button
            type="button"
            className="mini-btn"
            onClick={() => window.print()}
          >
            {t.controls.printAuditPdf}
          </button>
          {compactDrawer && onCloseDrawer && (
            <button type="button" className="mini-btn active" onClick={onCloseDrawer}>
              {t.controls.closeWorkbench}
            </button>
          )}
        </div>
      </div>

      {activeModule === "datapath" && (
        <div className="wb-module-stack">
          <div className="grid-two-col">
            <LatencyWaterfallChart meshData={meshData} t={t} />

            <div className="plate">
              <div className="plate-header">
                <span className="plate-title">
                  {t.matrix.titlePrefix} // {attackPps.toFixed(1)}M PPS
                </span>
                <span className="status-chip lime">
                  {t.matrix.xdpCapacityPrefix}: {xdpData.xdp_vs_iptables_capacity_ratio.toFixed(0)}x IPTABLES
                </span>
              </div>
              <div className="plate-body">
                <div className="table-scroll">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>{t.matrix.colLayer}</th>
                        <th className="nowrap">{t.matrix.colSkBuff}</th>
                        <th className="nowrap">{t.matrix.colCost}</th>
                        <th className="nowrap">{t.matrix.colCycles}</th>
                        <th className="nowrap">{t.matrix.colCollapse}</th>
                        <th className="nowrap">{t.matrix.colLegit}</th>
                        <th className="nowrap">{t.matrix.colPodCpu}</th>
                        <th className="nowrap">{t.matrix.colState}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {xdpData.layers.map((layer) => (
                        <tr key={layer.layer}>
                          <td>
                            <div className="cell-strong">{layer.label}</div>
                            <div className="cell-sub">{layer.hook_point}</div>
                          </td>
                          <td className="nowrap" style={{ color: layer.sk_buff_allocated ? "#F43F5E" : "#84CC16" }}>
                            {layer.sk_buff_allocated ? "ALLOC" : "ZERO"}
                          </td>
                          <td className="nowrap">{layer.ns_per_packet.toFixed(0)} ns</td>
                          <td className="nowrap" style={{ color: "#EAB308" }}>
                            {(cyclesByLayer[layer.layer] ?? 0).toFixed(0)} cyc
                          </td>
                          <td className="nowrap">{layer.collapse_threshold_mpps.toFixed(2)}</td>
                          <td
                            className="nowrap"
                            style={{ color: layer.legitimate_delivery_pct > 95 ? "#84CC16" : "#F43F5E" }}
                          >
                            {layer.legitimate_delivery_pct.toFixed(1)}%
                          </td>
                          <td className="nowrap">{layer.pod_cpu_saturation_pct.toFixed(1)}%</td>
                          <td className="nowrap">
                            <span
                              className={`badge ${
                                layer.status === "NOMINAL"
                                  ? "badge-nominal"
                                  : layer.status === "DEGRADED"
                                    ? "badge-degraded"
                                    : "badge-collapsed"
                              }`}
                            >
                              {layer.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="verdict-banner mono">
                  {t.matrix.wireMax} ({nicSpeedGbps}GbE @ {xdpData.packet_size_bytes}B):{" "}
                  <strong style={{ color: "#22D3EE" }}>{xdpData.wire_rate_max_mpps.toFixed(2)} Mpps</strong> //{" "}
                  {activeMitigation.kernel_verdict}
                </div>
              </div>
            </div>
          </div>

          {!compactDrawer && (
            <div className="plate">
              <div className="plate-header">
                <span className="plate-title">{t.matrix.tokenBucketTitle}</span>
                <span
                  className={`status-chip ${tokenBucket.verdict === "XDP_SHIELD_HOLDING" ? "lime" : "cyan"}`}
                >
                  {tokenBucket.verdict} // {tokenBucket.drop_ratio_pct.toFixed(2)}% DROPPED
                </span>
              </div>
              <div className="plate-body">
                <div className="token-bucket-grid">
                  <div className="control-group">
                    <div className="control-row">
                      <span className="control-label">{t.matrix.refillRate}</span>
                      <span className="control-val">{refillMpps.toFixed(2)} Mpps</span>
                    </div>
                    <input
                      type="range"
                      min={0.1}
                      max={5.0}
                      step={0.1}
                      value={refillMpps}
                      onChange={(e) => setRefillMpps(Number(e.target.value))}
                    />
                  </div>

                  <div className="control-group">
                    <div className="control-row">
                      <span className="control-label">{t.matrix.burstTokens}</span>
                      <span className="control-val">{burstTokensM.toFixed(2)}M pkts</span>
                    </div>
                    <input
                      type="range"
                      min={0.05}
                      max={2.5}
                      step={0.05}
                      value={burstTokensM}
                      onChange={(e) => setBurstTokensM(Number(e.target.value))}
                    />
                  </div>

                  <div className="control-group">
                    <div className="control-row">
                      <span className="control-label">XEON CLOCK</span>
                      <span className="control-val">{cpuGhz.toFixed(1)} GHz</span>
                    </div>
                    <input
                      type="range"
                      min={2.0}
                      max={4.5}
                      step={0.5}
                      value={cpuGhz}
                      onChange={(e) => setCpuGhz(Number(e.target.value))}
                    />
                  </div>

                  <div className="tb-stat-card">
                    <span className="kpi-label">{t.matrix.dropRatio}</span>
                    <span className="tb-stat-val lime">{tokenBucket.drop_ratio_pct.toFixed(2)}%</span>
                    <span className="kpi-sub">
                      {tokenBucket.effective_drop_mpps.toFixed(2)} Mpps dropped
                    </span>
                  </div>

                  <div className="tb-stat-card">
                    <span className="kpi-label">{t.matrix.slabSaved}</span>
                    <span className="tb-stat-val cyan">
                      {tokenBucket.sk_buff_slab_saved_gb_per_sec.toFixed(2)} GB/s
                    </span>
                    <span className="kpi-sub">256B sk_buff slab avoided</span>
                  </div>

                  <div className="tb-stat-card">
                    <span className="kpi-label">{t.matrix.cycleAdvantage}</span>
                    <span className="tb-stat-val copper">{tokenBucket.cycle_savings_factor.toFixed(1)}x</span>
                    <span className="kpi-sub">
                      {tokenBucket.xdp_cycles_per_drop.toFixed(0)} vs{" "}
                      {tokenBucket.iptables_cycles_per_drop.toFixed(0)} cyc
                    </span>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {activeModule === "verifier" && <VerifierLab t={t} />}

      {activeModule === "profiler" && (
        <PolicyAndExportPanel
          mode={mode}
          onModeChange={onModeChange}
          attackPpsMillions={floodActive ? attackPps : 0.0}
          t={t}
        />
      )}

      {activeModule === "tetragon" && <TetragonGuardLab t={t} />}

      {activeModule === "maglev" && <MaglevWireGuardLab t={t} />}
    </div>
  );
};

export default DeepWorkbench;
