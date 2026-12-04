import React, { useMemo, useState } from "react";
import {
  type MeshMode,
  type PolicyExportConfig,
  generateCiliumPolicyYaml,
  generateFlamegraph,
  generateXdpProgramSource,
  verifyEbpfProgram,
} from "../engines/ebpfEngine";
import type { UiDictionary } from "../i18n";
import { FlamegraphChart } from "./FlamegraphChart";

interface PolicyAndExportPanelProps {
  mode: MeshMode;
  onModeChange: (m: MeshMode) => void;
  attackPpsMillions: number;
  t: UiDictionary;
}

export const PolicyAndExportPanel: React.FC<PolicyAndExportPanelProps> = ({
  mode,
  onModeChange,
  attackPpsMillions,
  t,
}) => {
  const [workloadRps, setWorkloadRps] = useState<number>(85000);
  const [cfg, setCfg] = useState<PolicyExportConfig>({
    namespace: "prod-payments",
    serviceApp: "ledger-core",
    allowedClientApp: "api-gateway",
    ingressPort: 8080,
    xdpDropThresholdPps: 50000,
    enforceWireGuard: true,
  });
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const flameData = useMemo(
    () =>
      generateFlamegraph({
        mode,
        attack_pps_millions: attackPpsMillions,
        workload_rps: workloadRps,
      }),
    [mode, attackPpsMillions, workloadRps],
  );

  const policyYaml = useMemo(() => generateCiliumPolicyYaml(cfg), [cfg]);
  const xdpSource = useMemo(() => generateXdpProgramSource(cfg), [cfg]);
  const xdpVerify = useMemo(
    () => verifyEbpfProgram({ program_name: `${cfg.serviceApp}_xdp.bpf.c`, source_code: xdpSource }),
    [cfg.serviceApp, xdpSource],
  );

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

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Profiler controls */}
      <div className="plate">
        <div className="plate-header">
          <span className="plate-title">{t.policy.profilerTitle}</span>
          <div className="scene-hud-group">
            <button
              type="button"
              className={`mini-btn ${mode === "ebpf_sockmap" ? "active" : ""}`}
              onClick={() => onModeChange("ebpf_sockmap")}
            >
              {t.policy.ebpfModeBtn}
            </button>
            <button
              type="button"
              className={`mini-btn ${mode === "istio_sidecar" ? "active" : ""}`}
              onClick={() => onModeChange("istio_sidecar")}
            >
              {t.policy.sidecarModeBtn}
            </button>
          </div>
        </div>
        <div className="plate-body">
          <div className="control-row" style={{ marginBottom: 6 }}>
            <span className="control-label">{t.policy.workloadRpsLabel}</span>
            <span className="control-val">
              {workloadRps.toLocaleString()} RPS // {t.policy.attackFloodLabel} {attackPpsMillions.toFixed(1)}M PPS
            </span>
          </div>
          <input
            type="range"
            min={5000}
            max={400000}
            step={5000}
            value={workloadRps}
            onChange={(e) => setWorkloadRps(Number(e.target.value))}
          />
        </div>
      </div>

      {/* Interactive Flamegraph */}
      <FlamegraphChart data={flameData} t={t} />

      {/* Policy & XDP Generator Form */}
      <div className="plate">
        <div className="plate-header">
          <span className="plate-title">{t.policy.generatorTitle}</span>
          <span className={`status-chip ${xdpVerify.verdict === "PASS" ? "lime" : "crimson"}`}>
            {t.policy.generatedCVerifier}: {xdpVerify.verdict} ({xdpVerify.stack_bytes_used}B STACK)
          </span>
        </div>
        <div className="plate-body">
          <div className="form-grid-4">
            <label className="control-group" style={{ marginBottom: 0 }}>
              <span className="control-label mono" style={{ fontSize: 10 }}>
                {t.policy.namespaceLabel}
              </span>
              <input
                className="input-field"
                value={cfg.namespace}
                onChange={(e) => setCfg((prev) => ({ ...prev, namespace: e.target.value }))}
              />
            </label>
            <label className="control-group" style={{ marginBottom: 0 }}>
              <span className="control-label mono" style={{ fontSize: 10 }}>
                {t.policy.serviceLabel}
              </span>
              <input
                className="input-field"
                value={cfg.serviceApp}
                onChange={(e) => setCfg((prev) => ({ ...prev, serviceApp: e.target.value }))}
              />
            </label>
            <label className="control-group" style={{ marginBottom: 0 }}>
              <span className="control-label mono" style={{ fontSize: 10 }}>
                {t.policy.clientLabel}
              </span>
              <input
                className="input-field"
                value={cfg.allowedClientApp}
                onChange={(e) => setCfg((prev) => ({ ...prev, allowedClientApp: e.target.value }))}
              />
            </label>
            <label className="control-group" style={{ marginBottom: 0 }}>
              <span className="control-label mono" style={{ fontSize: 10 }}>
                {t.policy.portCapLabel}
              </span>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1.3fr", gap: 6 }}>
                <input
                  className="input-field"
                  type="number"
                  min={1}
                  max={65535}
                  value={cfg.ingressPort}
                  onChange={(e) => setCfg((prev) => ({ ...prev, ingressPort: Number(e.target.value) || 8080 }))}
                />
                <input
                  className="input-field"
                  type="number"
                  min={1000}
                  max={10000000}
                  step={5000}
                  value={cfg.xdpDropThresholdPps}
                  onChange={(e) =>
                    setCfg((prev) => ({ ...prev, xdpDropThresholdPps: Number(e.target.value) || 50000 }))
                  }
                />
              </div>
            </label>
          </div>

          <div className="grid-two-col" style={{ marginBottom: 0 }}>
            <div className="plate">
              <div className="plate-header">
                <span className="plate-title">CiliumNetworkPolicy.yaml</span>
                <div className="scene-hud-group">
                  <button
                    type="button"
                    className="mini-btn"
                    onClick={() => copyText("yaml", policyYaml)}
                  >
                    {copiedKey === "yaml" ? t.policy.copied : t.policy.copyYaml}
                  </button>
                  <button
                    type="button"
                    className="mini-btn active"
                    onClick={() => downloadFile(`cilium-${cfg.serviceApp}-policy.yaml`, policyYaml)}
                  >
                    {t.policy.exportYaml}
                  </button>
                </div>
              </div>
              <pre className="code-block">{policyYaml}</pre>
            </div>

            <div className="plate">
              <div className="plate-header">
                <span className="plate-title">{cfg.serviceApp}_xdp_shield.bpf.c</span>
                <div className="scene-hud-group">
                  <button
                    type="button"
                    className="mini-btn"
                    onClick={() => copyText("xdp", xdpSource)}
                  >
                    {copiedKey === "xdp" ? t.policy.copied : t.policy.copyC}
                  </button>
                  <button
                    type="button"
                    className="mini-btn active"
                    onClick={() => downloadFile(`${cfg.serviceApp}_xdp_shield.bpf.c`, xdpSource)}
                  >
                    {t.policy.exportBpfC}
                  </button>
                </div>
              </div>
              <pre className="code-block">{xdpSource}</pre>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
