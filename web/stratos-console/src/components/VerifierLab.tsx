import React, { useMemo, useState } from "react";
import { EBPF_PROGRAM_PRESETS, verifyEbpfProgram } from "../engines/ebpfEngine";
import type { UiDictionary } from "../i18n";

interface VerifierLabProps {
  t: UiDictionary;
}

export const VerifierLab: React.FC<VerifierLabProps> = ({ t }) => {
  const [activePresetId, setActivePresetId] = useState<string>("xdp_syn_drop_safe");
  const [programName, setProgramName] = useState<string>(EBPF_PROGRAM_PRESETS.xdp_syn_drop_safe.name);
  const [sourceCode, setSourceCode] = useState<string>(EBPF_PROGRAM_PRESETS.xdp_syn_drop_safe.code);

  const result = useMemo(
    () => verifyEbpfProgram({ program_name: programName, source_code: sourceCode }),
    [programName, sourceCode],
  );

  const selectPreset = (presetId: string) => {
    const preset = EBPF_PROGRAM_PRESETS[presetId];
    if (!preset) return;
    setActivePresetId(presetId);
    setProgramName(preset.name);
    setSourceCode(preset.code);
  };

  const stackPct = Math.min(100, (result.stack_bytes_used / result.max_stack_bytes) * 100);
  const isOverflow = result.stack_bytes_used > result.max_stack_bytes;

  return (
    <div>
      <div className="preset-strip">
        {Object.values(EBPF_PROGRAM_PRESETS).map((preset) => {
          const isActive = activePresetId === preset.id;
          const activeClass =
            preset.expected === "PASS" ? (isActive ? "active-lime" : "") : isActive ? "active-crimson" : "";
          return (
            <button
              key={preset.id}
              type="button"
              className={`seg-btn ${activeClass}`}
              onClick={() => selectPreset(preset.id)}
            >
              {preset.title}
            </button>
          );
        })}
      </div>

      <div className="verifier-grid">
        {/* Left: Live eBPF C Source Editor */}
        <div className="plate">
          <div className="plate-header">
            <span className="plate-title">
              {t.verifier.sourceTitle} // {programName}
            </span>
            <span className={`status-chip ${result.verdict === "PASS" ? "lime" : "crimson"}`}>
              {t.verifier.verdictPrefix}: {result.verdict}
            </span>
          </div>
          <div className="plate-body">
            <textarea
              className="code-editor"
              value={sourceCode}
              spellCheck={false}
              aria-label="eBPF C source code editor"
              onChange={(e) => {
                setActivePresetId("custom");
                setSourceCode(e.target.value);
              }}
            />
            <div
              className="mono"
              style={{
                marginTop: 10,
                fontSize: 11,
                color: result.verdict === "PASS" ? "#84CC16" : "#F43F5E",
              }}
            >
              {result.summary}
            </div>
          </div>
        </div>

        {/* Right: Verifier Diagnostics & Register State Trace */}
        <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
          <div className="plate">
            <div className="plate-header">
              <span className="plate-title">{t.verifier.invariantsTitle}</span>
              <span className="status-chip cyan">SEC(&quot;{result.program_section}&quot;)</span>
            </div>
            <div className="plate-body">
              <div className="control-group">
                <div className="control-row">
                  <span className="control-label">{t.verifier.maxStackDepth}</span>
                  <span className="control-val" style={{ color: isOverflow ? "#F43F5E" : "#84CC16" }}>
                    {result.stack_bytes_used} B / {result.max_stack_bytes} B
                  </span>
                </div>
                <div className="stack-meter-track">
                  <div
                    className={`stack-meter-fill ${isOverflow ? "overflow" : ""}`}
                    style={{ width: `${stackPct}%` }}
                  />
                </div>
              </div>

              <div className="control-row" style={{ marginBottom: 12 }}>
                <span className="control-label">{t.verifier.estimatedInsns}</span>
                <span className="control-val">
                  {result.estimated_insns} / {result.max_insns_limit.toLocaleString()}
                </span>
              </div>

              <div className="control-group">
                <span className="control-label mono" style={{ fontSize: 11 }}>
                  {t.verifier.helpersDetected} ({result.helpers_used.length})
                </span>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  {result.helpers_used.length === 0 ? (
                    <span className="status-chip">{t.verifier.none}</span>
                  ) : (
                    result.helpers_used.map((h) => (
                      <span key={h} className="status-chip cyan">
                        {h}()
                      </span>
                    ))
                  )}
                </div>
              </div>

              {result.violations.length > 0 && (
                <div style={{ marginTop: 14 }}>
                  <div className="mono" style={{ fontSize: 11, color: "#F43F5E", marginBottom: 8, fontWeight: 700 }}>
                    {t.verifier.diagnostics} ({result.violations.length})
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {result.violations.map((v, idx) => (
                      <div key={`${v.code}-${idx}`} className="trace-line fail">
                        <div className="trace-insn">
                          [{v.severity}] {v.code} // LINE {v.line} // {v.register_state}
                        </div>
                        <div className="trace-reg">{v.message}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="plate">
            <div className="plate-header">
              <span className="plate-title">{t.verifier.traceTitle}</span>
              <span className="mono" style={{ fontSize: 10, color: "#8C9DB5" }}>
                kernel/bpf/verifier.c
              </span>
            </div>
            <div className="plate-body">
              <div className="trace-list">
                {result.register_trace.map((step, idx) => (
                  <div key={`${step.insn_idx}-${idx}`} className={`trace-line ${step.status === "FAIL" ? "fail" : ""}`}>
                    <div className="trace-insn">
                      {step.insn_idx}: {step.bytecode}
                    </div>
                    <div className="trace-reg">; {step.register_annotation}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
