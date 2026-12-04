import React, { useMemo, useState } from "react";
import {
  DEFAULT_TETRAGON_POLICY,
  TETRAGON_ATTACK_PRESETS,
  type EnforcementMode,
  type KillChainStage,
  type KillChainStatus,
  type SyscallType,
  type TetragonPolicyConfig,
  type TetragonSyscallEvent,
  evaluateTetragonSyscall,
  runTetragonAuditSuite,
} from "../engines/ebpfEngine";
import type { UiDictionary } from "../i18n";

interface TetragonGuardLabProps {
  t: UiDictionary;
}

const STATUS_PALETTE: Record<KillChainStatus, { stroke: string; fill: string; text: string }> = {
  EXECUTED: { stroke: "#06B6D4", fill: "rgba(6, 182, 212, 0.14)", text: "#38BDF8" },
  INTERCEPTED: { stroke: "#84CC16", fill: "rgba(132, 204, 22, 0.16)", text: "#A3E635" },
  TERMINATED: { stroke: "#84CC16", fill: "rgba(132, 204, 22, 0.24)", text: "#BEF264" },
  BYPASSED: { stroke: "#F59E0B", fill: "rgba(245, 158, 11, 0.16)", text: "#FCD34D" },
  BREACHED: { stroke: "#F43F5E", fill: "rgba(244, 63, 94, 0.20)", text: "#FDA4AF" },
};

function formatDecisionUs(us: number): string {
  if (us >= 1000) {
    return `${(us / 1000).toFixed(2)} ms`;
  }
  return `${us.toFixed(2)} us`;
}

function splitStageLabel(label: string): [string, string] {
  if (label.length <= 20) return [label, ""];
  const words = label.split(/\s+/);
  let line1 = "";
  let idx = 0;
  while (idx < words.length) {
    const candidate = line1 ? `${line1} ${words[idx]}` : words[idx];
    if (candidate.length > 20 && line1.length > 0) break;
    line1 = candidate;
    idx += 1;
  }
  const rest = words.slice(idx).join(" ");
  if (!rest) {
    return [label.slice(0, 20), label.slice(20, 40)];
  }
  const line2 = rest.length > 21 ? `${rest.slice(0, 19)}..` : rest;
  return [line1.length > 21 ? `${line1.slice(0, 19)}..` : line1, line2];
}

export const TetragonGuardLab: React.FC<TetragonGuardLabProps> = ({ t }) => {
  const [policy, setPolicy] = useState<TetragonPolicyConfig>({
    ...DEFAULT_TETRAGON_POLICY,
    allowed_egress_cidrs: [...DEFAULT_TETRAGON_POLICY.allowed_egress_cidrs],
    allowlisted_binaries: [...DEFAULT_TETRAGON_POLICY.allowlisted_binaries],
    sensitive_paths: [...DEFAULT_TETRAGON_POLICY.sensitive_paths],
  });
  const [cidrText, setCidrText] = useState<string>(DEFAULT_TETRAGON_POLICY.allowed_egress_cidrs.join(", "));
  const [activePresetId, setActivePresetId] = useState<string>("container_breakout_execve");
  const [probeEvent, setProbeEvent] = useState<TetragonSyscallEvent>({
    ...TETRAGON_ATTACK_PRESETS.container_breakout_execve.event,
  });
  const [selectedStageId, setSelectedStageId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const effectivePolicy = useMemo<TetragonPolicyConfig>(() => {
    const parsedCidrs = cidrText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      ...policy,
      allowed_egress_cidrs: parsedCidrs.length > 0 ? parsedCidrs : ["10.96.0.0/12"],
    };
  }, [policy, cidrText]);

  const evalResult = useMemo(
    () =>
      evaluateTetragonSyscall({
        policy: effectivePolicy,
        event: { ...probeEvent, namespace: effectivePolicy.namespace },
      }),
    [effectivePolicy, probeEvent],
  );

  const auditSuite = useMemo(() => runTetragonAuditSuite(effectivePolicy), [effectivePolicy]);

  const activeStage: KillChainStage =
    evalResult.kill_chain_timeline.find((s) => s.stage_id === selectedStageId) ??
    evalResult.kill_chain_timeline[Math.min(3, evalResult.kill_chain_timeline.length - 1)] ??
    evalResult.kill_chain_timeline[0];

  const selectPreset = (presetId: string) => {
    const preset = TETRAGON_ATTACK_PRESETS[presetId];
    if (!preset) return;
    setActivePresetId(presetId);
    setProbeEvent({ ...preset.event, namespace: effectivePolicy.namespace });
    setSelectedStageId(null);
  };

  const setEnforcementMode = (mode: EnforcementMode) => {
    setPolicy((prev) => ({ ...prev, enforcement_mode: mode }));
    setSelectedStageId(null);
  };

  const copyText = (key: string, text: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const downloadFile = (filename: string, content: string, mime = "text/plain;charset=utf-8") => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const exportAuditJson = () => {
    const report = {
      generated_by: "stratos-ebpf-mesh v2.0",
      kernel_enforcement_engine: "cilium-tetragon-tracingpolicy",
      policy: effectivePolicy,
      posture: {
        zero_trust_posture_score: auditSuite.zero_trust_posture_score,
        compliance_grade: auditSuite.compliance_grade,
        threats_tested: auditSuite.threats_tested,
        threats_blocked_in_kernel: auditSuite.threats_blocked_in_kernel,
        threats_leaked: auditSuite.threats_leaked,
        benign_allowed: auditSuite.benign_allowed,
      },
      active_probe: {
        event: evalResult.event,
        verdict: evalResult.verdict,
        matched_rule_id: evalResult.matched_rule_id,
        kernel_hook: evalResult.kernel_hook,
        mitre_attack_id: evalResult.mitre_attack_id,
        kernel_decision_us: evalResult.kernel_decision_us,
        prevented_before_userspace_return: evalResult.prevented_before_userspace_return,
        blast_radius_score: evalResult.blast_radius_score,
      },
      audit_results: auditSuite.results,
    };
    downloadFile(
      `tetragon-zero-trust-audit-${effectivePolicy.namespace}.json`,
      JSON.stringify(report, null, 2),
      "application/json;charset=utf-8",
    );
  };

  const verdictChipClass =
    evalResult.verdict === "SIGKILL_BLOCKED"
      ? "lime"
      : evalResult.verdict === "ALLOWED"
        ? "cyan"
        : "crimson";

  const postureColor =
    auditSuite.compliance_grade === "HARDENED"
      ? "lime"
      : auditSuite.compliance_grade === "PARTIAL"
        ? "violet"
        : "crimson";

  // SVG kill-chain layout
  const svgW = 860;
  const svgH = 248;
  const stages = evalResult.kill_chain_timeline;
  const nodeW = 152;
  const nodeH = 78;
  const stepX = stages.length > 1 ? (svgW - 40 - nodeW) / (stages.length - 1) : 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Top Zero-Trust KPI Strip */}
      <section className="kpi-strip" aria-label="Tetragon Runtime Security Telemetry">
        <div className="kpi-card">
          <span className="kpi-label">{t.tetragon.kpiPosture}</span>
          <span className={`kpi-value ${postureColor}`}>{auditSuite.zero_trust_posture_score} / 100</span>
          <span className="kpi-sub">
            {auditSuite.compliance_grade} // {effectivePolicy.enforcement_mode.toUpperCase()}
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">{t.tetragon.kpiBlocked}</span>
          <span
            className={`kpi-value ${
              auditSuite.threats_blocked_in_kernel === auditSuite.threats_tested ? "lime" : "crimson"
            }`}
          >
            {auditSuite.threats_blocked_in_kernel} / {auditSuite.threats_tested}
          </span>
          <span className="kpi-sub">
            {auditSuite.threats_blocked_in_kernel} {t.tetragon.threatsSuffix}
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">{t.tetragon.kpiLatency}</span>
          <span className={`kpi-value ${evalResult.kernel_decision_us < 10 ? "cyan" : "crimson"}`}>
            {formatDecisionUs(evalResult.kernel_decision_us)}
          </span>
          <span className="kpi-sub">
            {evalResult.kernel_hook}
          </span>
        </div>

        <div className="kpi-card">
          <span className="kpi-label">{t.tetragon.kpiBlastRadius}</span>
          <span className={`kpi-value ${evalResult.blast_radius_score === 0 ? "lime" : "crimson"}`}>
            {evalResult.blast_radius_score} / 100
          </span>
          <span className="kpi-sub">
            {evalResult.verdict === "ALLOWED"
              ? t.tetragon.benignSafe
              : evalResult.prevented_before_userspace_return
                ? t.tetragon.preReturnYes
                : t.tetragon.preReturnNo}
          </span>
        </div>
      </section>

      {/* Controls + Live Syscall Kill-Chain Lab */}
      <section className="tetragon-grid">
        {/* Left: TracingPolicy Controls */}
        <aside className="plate">
          <div className="plate-header">
            <span className="plate-title">{t.tetragon.policyControlsTitle}</span>
            <span className="status-chip cyan">LSM + KPROBE</span>
          </div>
          <div className="plate-body">
            <div className="control-group">
              <div className="control-row">
                <span className="control-label">{t.tetragon.enforcementModeLabel}</span>
              </div>
              <div className="segmented three">
                <button
                  type="button"
                  className={`seg-btn ${policy.enforcement_mode === "enforce_sigkill" ? "active-lime" : ""}`}
                  onClick={() => setEnforcementMode("enforce_sigkill")}
                >
                  {t.tetragon.modeSigkill}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${policy.enforcement_mode === "audit_only" ? "active-violet" : ""}`}
                  onClick={() => setEnforcementMode("audit_only")}
                >
                  {t.tetragon.modeAuditOnly}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${policy.enforcement_mode === "userspace_falco" ? "active-crimson" : ""}`}
                  onClick={() => setEnforcementMode("userspace_falco")}
                >
                  {t.tetragon.modeFalco}
                </button>
              </div>
            </div>

            <div className="control-group">
              <div className="control-row">
                <span className="control-label">{t.tetragon.guardSwitchesLabel}</span>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
                <button
                  type="button"
                  className={`seg-btn guard-toggle ${policy.block_shell_spawn ? "active-lime" : ""}`}
                  onClick={() => setPolicy((p) => ({ ...p, block_shell_spawn: !p.block_shell_spawn }))}
                >
                  <span>{t.tetragon.guardShell}</span>
                  <span>{policy.block_shell_spawn ? "ON" : "OFF"}</span>
                </button>
                <button
                  type="button"
                  className={`seg-btn guard-toggle ${policy.block_sensitive_files ? "active-lime" : ""}`}
                  onClick={() => setPolicy((p) => ({ ...p, block_sensitive_files: !p.block_sensitive_files }))}
                >
                  <span>{t.tetragon.guardSensitiveFiles}</span>
                  <span>{policy.block_sensitive_files ? "ON" : "OFF"}</span>
                </button>
                <button
                  type="button"
                  className={`seg-btn guard-toggle ${policy.block_non_allowlisted_egress ? "active-lime" : ""}`}
                  onClick={() =>
                    setPolicy((p) => ({ ...p, block_non_allowlisted_egress: !p.block_non_allowlisted_egress }))
                  }
                >
                  <span>{t.tetragon.guardEgressCidr}</span>
                  <span>{policy.block_non_allowlisted_egress ? "ON" : "OFF"}</span>
                </button>
                <button
                  type="button"
                  className={`seg-btn guard-toggle ${policy.block_ptrace ? "active-lime" : ""}`}
                  onClick={() => setPolicy((p) => ({ ...p, block_ptrace: !p.block_ptrace }))}
                >
                  <span>{t.tetragon.guardPtrace}</span>
                  <span>{policy.block_ptrace ? "ON" : "OFF"}</span>
                </button>
              </div>
            </div>

            <div className="control-group">
              <label className="control-row" htmlFor="tg-ns">
                <span className="control-label">{t.tetragon.namespaceLabel}</span>
              </label>
              <input
                id="tg-ns"
                className="input-field"
                value={policy.namespace}
                onChange={(e) => setPolicy((p) => ({ ...p, namespace: e.target.value }))}
              />
            </div>

            <div className="control-group">
              <label className="control-row" htmlFor="tg-sel">
                <span className="control-label">{t.tetragon.podSelectorLabel}</span>
              </label>
              <input
                id="tg-sel"
                className="input-field"
                value={policy.pod_selector}
                onChange={(e) => setPolicy((p) => ({ ...p, pod_selector: e.target.value }))}
              />
            </div>

            <div className="control-group">
              <label className="control-row" htmlFor="tg-cidrs">
                <span className="control-label">{t.tetragon.allowedCidrsLabel}</span>
              </label>
              <input
                id="tg-cidrs"
                className="input-field"
                value={cidrText}
                onChange={(e) => setCidrText(e.target.value)}
              />
            </div>
          </div>
        </aside>

        {/* Right: Scenarios + Custom Payload + Live SVG Kill-Chain */}
        <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
          <div className="plate">
            <div className="plate-header">
              <span className="plate-title">{t.tetragon.probeLabTitle}</span>
              <span className={`status-chip ${verdictChipClass}`}>
                {evalResult.verdict} // {evalResult.enforcement_action.toUpperCase()}
              </span>
            </div>
            <div className="plate-body">
              <div className="preset-strip">
                {Object.values(TETRAGON_ATTACK_PRESETS).map((preset) => {
                  const isActive = activePresetId === preset.id;
                  const activeCls = isActive
                    ? preset.is_threat
                      ? "active-crimson"
                      : "active-cyan"
                    : "";
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      className={`seg-btn ${activeCls}`}
                      onClick={() => selectPreset(preset.id)}
                    >
                      {preset.title}
                    </button>
                  );
                })}
              </div>

              <div className="custom-probe-grid">
                <label className="control-group" style={{ marginBottom: 0 }}>
                  <span className="control-label mono" style={{ fontSize: 10 }}>
                    {t.tetragon.syscallLabel}
                  </span>
                  <select
                    className="input-field"
                    value={probeEvent.syscall}
                    onChange={(e) => {
                      setActivePresetId("custom");
                      setProbeEvent((ev) => ({ ...ev, syscall: e.target.value as SyscallType }));
                    }}
                  >
                    <option value="execve">execve (sys_execve)</option>
                    <option value="openat">openat (lsm/file_open)</option>
                    <option value="tcp_connect">tcp_connect (kprobe)</option>
                    <option value="ptrace">ptrace (sys_ptrace)</option>
                  </select>
                </label>

                <label className="control-group" style={{ marginBottom: 0 }}>
                  <span className="control-label mono" style={{ fontSize: 10 }}>
                    {t.tetragon.binaryPathLabel}
                  </span>
                  <input
                    className="input-field"
                    value={probeEvent.binary_path}
                    onChange={(e) => {
                      setActivePresetId("custom");
                      setProbeEvent((ev) => ({ ...ev, binary_path: e.target.value }));
                    }}
                  />
                </label>

                <label className="control-group" style={{ marginBottom: 0 }}>
                  <span className="control-label mono" style={{ fontSize: 10 }}>
                    {t.tetragon.targetResourceLabel}
                  </span>
                  <input
                    className="input-field"
                    value={probeEvent.target_resource}
                    onChange={(e) => {
                      setActivePresetId("custom");
                      setProbeEvent((ev) => ({ ...ev, target_resource: e.target.value }));
                    }}
                  />
                </label>
              </div>
            </div>
          </div>

          {/* Live SVG Syscall Kill-Chain Timeline */}
          <div className="plate">
            <div className="plate-header">
              <span className="plate-title">{t.tetragon.killChainTitle}</span>
              <span className="mono" style={{ fontSize: 10, color: "#8C9DB5" }}>
                {t.tetragon.killChainSub}
              </span>
            </div>
            <div className="plate-body">
              <svg
                viewBox={`0 0 ${svgW} ${svgH}`}
                width="100%"
                className="responsive-svg"
                role="img"
                aria-label="Live Tetragon Syscall Kill-Chain Timeline"
              >
                {/* Ring-3 vs Ring-0 Architectural Boundary */}
                <rect x="10" y="8" width={svgW - 20} height="108" fill="rgba(6, 182, 212, 0.04)" stroke="#1E293B" />
                <text x="20" y="23" fill="#8C9DB5" fontSize="9.5" fontFamily="JetBrains Mono" fontWeight="600">
                  RING-3 // CONTAINER USERSPACE &amp; AGENT BOUNDARY
                </text>

                <rect x="10" y="124" width={svgW - 20} height="116" fill="rgba(132, 204, 22, 0.04)" stroke="#1E293B" />
                <text x="20" y="230" fill="#84CC16" fontSize="9.5" fontFamily="JetBrains Mono" fontWeight="600">
                  RING-0 // LINUX KERNEL EBPF KPROBE / LSM ENFORCEMENT CONTEXT
                </text>

                {/* Connecting Flow Segments */}
                {stages.map((st, idx) => {
                  if (idx === stages.length - 1) return null;
                  const next = stages[idx + 1];
                  const x1 = 20 + idx * stepX + nodeW;
                  const y1 =
                    st.domain === "userspace_container" || st.domain === "userspace_agent" ? 70 : 172;
                  const x2 = 20 + (idx + 1) * stepX;
                  const y2 =
                    next.domain === "userspace_container" || next.domain === "userspace_agent" ? 70 : 172;
                  const segColor =
                    next.status === "BREACHED"
                      ? "#F43F5E"
                      : next.status === "TERMINATED" && evalResult.prevented_before_userspace_return
                        ? "#84CC16"
                        : next.status === "BYPASSED"
                          ? "#F59E0B"
                          : "#06B6D4";
                  return (
                    <line
                      key={`edge-${st.stage_id}`}
                      x1={x1}
                      y1={y1}
                      x2={x2}
                      y2={y2}
                      stroke={segColor}
                      strokeWidth={2}
                      strokeDasharray={next.status === "BREACHED" || next.status === "BYPASSED" ? "5 3" : undefined}
                    />
                  );
                })}

                {/* Timeline Stage Nodes */}
                {stages.map((st, idx) => {
                  const x = 20 + idx * stepX;
                  const isRing3 = st.domain === "userspace_container" || st.domain === "userspace_agent";
                  const y = isRing3 ? 31 : 133;
                  const isLateKill =
                    st.status === "TERMINATED" && !evalResult.prevented_before_userspace_return;
                  const palette = isLateKill
                    ? { stroke: "#F43F5E", fill: "rgba(244, 63, 94, 0.18)", text: "#FDA4AF" }
                    : STATUS_PALETTE[st.status];
                  const isSelected = activeStage?.stage_id === st.stage_id;
                  const [line1, line2] = splitStageLabel(st.label);

                  return (
                    <g
                      key={st.stage_id}
                      onClick={() => setSelectedStageId(st.stage_id)}
                      onMouseEnter={() => setSelectedStageId(st.stage_id)}
                      style={{ cursor: "pointer" }}
                    >
                      <rect
                        x={x}
                        y={y}
                        width={nodeW}
                        height={nodeH}
                        fill={palette.fill}
                        stroke={isSelected ? "#EEF2F7" : palette.stroke}
                        strokeWidth={isSelected ? 2 : 1.2}
                      />
                      <text
                        x={x + 8}
                        y={y + 16}
                        fill={palette.text}
                        fontSize="8.8"
                        fontWeight="700"
                        fontFamily="JetBrains Mono"
                      >
                        T+{formatDecisionUs(st.timestamp_us)} // {st.status}
                      </text>
                      <text
                        x={x + 8}
                        y={y + 34}
                        fill="#EEF2F7"
                        fontSize="9.8"
                        fontWeight="600"
                        fontFamily="JetBrains Mono"
                      >
                        {line1}
                      </text>
                      {line2 && (
                        <text
                          x={x + 8}
                          y={y + 49}
                          fill="#CBD5E1"
                          fontSize="9.2"
                          fontWeight="500"
                          fontFamily="JetBrains Mono"
                        >
                          {line2}
                        </text>
                      )}
                      <text x={x + 8} y={y + 67} fill="#8C9DB5" fontSize="8.3" fontFamily="JetBrains Mono">
                        {st.domain.replace("_", " ").toUpperCase()}
                      </text>
                    </g>
                  );
                })}
              </svg>

              {/* Selected Stage Detail + Summary Verdict */}
              <div
                className="mono"
                style={{
                  marginTop: 10,
                  padding: "10px 12px",
                  background: "#0D121A",
                  border: "1px solid #243042",
                  borderLeft: `3px solid ${
                    evalResult.verdict === "SIGKILL_BLOCKED"
                      ? "#84CC16"
                      : evalResult.verdict === "ALLOWED"
                        ? "#06B6D4"
                        : "#F43F5E"
                  }`,
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                  fontSize: 11,
                }}
              >
                <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ color: "#EEF2F7", fontWeight: 700 }}>
                    {activeStage.label} (T+{formatDecisionUs(activeStage.timestamp_us)})
                  </span>
                  <span style={{ color: "#06B6D4" }}>
                    {evalResult.matched_rule_id} // {evalResult.mitre_attack_id}
                  </span>
                </div>
                <div style={{ color: "#AEBFD4" }}>{activeStage.detail}</div>
                <div
                  style={{
                    color:
                      evalResult.verdict === "SIGKILL_BLOCKED"
                        ? "#84CC16"
                        : evalResult.verdict === "ALLOWED"
                          ? "#06B6D4"
                          : "#FDA4AF",
                  }}
                >
                  {evalResult.summary}
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Bottom Row: Zero-Trust Audit Matrix + TracingPolicy YAML Exporter */}
      <section className="grid-two-col">
        <div className="plate">
          <div className="plate-header">
            <span className="plate-title">{t.tetragon.auditMatrixTitle}</span>
            <button type="button" className="mini-btn active" onClick={exportAuditJson}>
              {t.tetragon.exportAuditJson}
            </button>
          </div>
          <div className="plate-body">
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>{t.tetragon.colScenario}</th>
                    <th className="nowrap">{t.tetragon.colSyscall}</th>
                    <th className="nowrap">{t.tetragon.colDecision}</th>
                    <th className="nowrap">{t.tetragon.colPreReturn}</th>
                    <th className="nowrap">{t.tetragon.colVerdict}</th>
                  </tr>
                </thead>
                <tbody>
                  {auditSuite.results.map((row) => {
                    const isRowActive = activePresetId === row.scenario_id;
                    const badgeCls =
                      row.verdict === "SIGKILL_BLOCKED"
                        ? "badge-nominal"
                        : row.verdict === "ALLOWED"
                          ? "badge-cyan"
                          : row.verdict === "AUDIT_ALERT_LEAKED"
                            ? "badge-degraded"
                            : "badge-collapsed";
                    return (
                      <tr
                        key={row.scenario_id}
                        onClick={() => selectPreset(row.scenario_id)}
                        style={{
                          cursor: "pointer",
                          background: isRowActive ? "rgba(6, 182, 212, 0.08)" : undefined,
                        }}
                      >
                        <td>
                          <div style={{ fontWeight: 700 }}>{row.title}</div>
                          <div style={{ fontSize: 10, color: "#8C9DB5" }}>{row.mitre_attack_id}</div>
                        </td>
                        <td className="nowrap" style={{ color: "#06B6D4" }}>
                          {row.syscall}()
                        </td>
                        <td className="nowrap">{formatDecisionUs(row.kernel_decision_us)}</td>
                        <td
                          className="nowrap"
                          style={{
                            color: row.is_threat
                              ? row.prevented_before_userspace_return
                                ? "#84CC16"
                                : "#F43F5E"
                              : "#06B6D4",
                          }}
                        >
                          {row.is_threat ? (row.prevented_before_userspace_return ? "YES" : "NO") : "PASS"}
                        </td>
                        <td className="nowrap">
                          <span className={`badge ${badgeCls}`}>{row.verdict}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div className="plate">
          <div className="plate-header">
            <span className="plate-title">{t.tetragon.yamlPanelTitle}</span>
            <div className="scene-hud-group">
              <button
                type="button"
                className="mini-btn"
                onClick={() => copyText("tracing_yaml", auditSuite.tracing_policy_yaml)}
              >
                {copiedKey === "tracing_yaml" ? t.policy.copied : t.tetragon.copyTracingYaml}
              </button>
              <button
                type="button"
                className="mini-btn active"
                onClick={() =>
                  downloadFile(
                    `tetragon-tracingpolicy-${effectivePolicy.namespace}.yaml`,
                    auditSuite.tracing_policy_yaml,
                  )
                }
              >
                {t.tetragon.exportTracingYaml}
              </button>
            </div>
          </div>
          <div className="plate-body">
            <pre className="code-block">{auditSuite.tracing_policy_yaml}</pre>
          </div>
        </div>
      </section>
    </div>
  );
};
