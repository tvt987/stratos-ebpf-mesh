import React, { Suspense, lazy, useEffect, useMemo, useState } from "react";
import {
  type AttackVector,
  type MeshMode,
  compareServiceMesh,
  simulateXdpDdos,
} from "./engines/datapathEngine";
import { DICTIONARIES, type Locale } from "./i18n";
import { LatencyWaterfallChart } from "./components/LatencyWaterfallChart";
import { matchStudioShortcut } from "./utils/studioMotion";

const KernelPipeline3D = lazy(() =>
  import("./components/KernelPipeline3D").then((m) => ({ default: m.KernelPipeline3D })),
);
const VerifierLab = lazy(() =>
  import("./components/VerifierLab").then((m) => ({ default: m.VerifierLab })),
);
const PolicyAndExportPanel = lazy(() =>
  import("./components/PolicyAndExportPanel").then((m) => ({ default: m.PolicyAndExportPanel })),
);
const TetragonGuardLab = lazy(() =>
  import("./components/TetragonGuardLab").then((m) => ({ default: m.TetragonGuardLab })),
);
const MaglevWireGuardLab = lazy(() =>
  import("./components/MaglevWireGuardLab").then((m) => ({ default: m.MaglevWireGuardLab })),
);

type WorkbenchTab = "pipeline" | "verifier" | "policy" | "tetragon" | "maglev";
const WORKBENCH_TABS: readonly WorkbenchTab[] = ["pipeline", "verifier", "policy", "tetragon", "maglev"];

function loadInitialLocale(): Locale {
  try {
    const saved = window.localStorage.getItem("stratos_locale");
    if (saved === "en" || saved === "vi") return saved;
  } catch {
    // ignore storage errors in restricted contexts
  }
  return "en";
}

const KernelSkeleton: React.FC<{ label: string; minHeight?: number }> = ({ label, minHeight = 495 }) => (
  <div className="kernel-skeleton" style={{ minHeight }} role="status" aria-live="polite">
    <span className="status-chip cyan">
      <span className="pulse-dot" />
      {label}
    </span>
    <div className="kernel-skeleton-bars">
      <div className="kernel-skeleton-bar" style={{ width: "100%" }} />
      <div className="kernel-skeleton-bar" style={{ width: "78%" }} />
      <div className="kernel-skeleton-bar" style={{ width: "62%" }} />
    </div>
  </div>
);

export const App: React.FC = () => {
  const [locale, setLocale] = useState<Locale>(loadInitialLocale);
  const [activeTab, setActiveTab] = useState<WorkbenchTab>("pipeline");
  const [mode, setMode] = useState<MeshMode>("ebpf_sockmap");
  const [podCount, setPodCount] = useState<number>(250);
  const [rpsPerPod, setRpsPerPod] = useState<number>(1200);
  const [mtlsEnabled, setMtlsEnabled] = useState<boolean>(true);
  const [attackPps, setAttackPps] = useState<number>(25.0);
  const [attackVector, setAttackVector] = useState<AttackVector>("syn_flood");
  const [nicSpeedGbps, setNicSpeedGbps] = useState<10 | 25 | 40 | 100>(100);
  const [floodActive, setFloodActive] = useState<boolean>(true);
  const [isScenePaused, setIsScenePaused] = useState<boolean>(false);
  const [cameraResetSeq, setCameraResetSeq] = useState<number>(0);
  const [showShortcuts, setShowShortcuts] = useState<boolean>(false);

  const t = DICTIONARIES[locale];
  const nodeCount = Math.max(2, Math.min(200, Math.ceil(podCount / 22)));

  const switchLocale = (next: Locale) => {
    setLocale(next);
    try {
      window.localStorage.setItem("stratos_locale", next);
    } catch {
      // ignore storage errors
    }
  };

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      const action = matchStudioShortcut(ev, WORKBENCH_TABS.length);
      if (!action) return;
      switch (action.type) {
        case "tab":
          setActiveTab(WORKBENCH_TABS[action.index]);
          break;
        case "togglePlay":
          ev.preventDefault();
          setIsScenePaused((prev) => !prev);
          break;
        case "resetCamera":
          setCameraResetSeq((n) => n + 1);
          break;
        case "toggleLocale":
          setLocale((prev) => {
            const next: Locale = prev === "en" ? "vi" : "en";
            try {
              window.localStorage.setItem("stratos_locale", next);
            } catch {
              // ignore storage errors
            }
            return next;
          });
          break;
        case "toggleShortcuts":
          setShowShortcuts((prev) => !prev);
          break;
        case "closeShortcuts":
          setShowShortcuts(false);
          break;
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const meshData = useMemo(
    () =>
      compareServiceMesh({
        pod_count: podCount,
        node_count: nodeCount,
        rps_per_pod: rpsPerPod,
        payload_bytes: 2048,
        mtls_enabled: mtlsEnabled,
      }),
    [podCount, nodeCount, rpsPerPod, mtlsEnabled],
  );

  const xdpData = useMemo(
    () =>
      simulateXdpDdos({
        attack_pps_millions: attackPps,
        legitimate_pps_millions: 0.85,
        attack_vector: attackVector,
        nic_speed_gbps: nicSpeedGbps,
        cpu_cores: 16,
      }),
    [attackPps, attackVector, nicSpeedGbps],
  );

  const activeDatapath = mode === "ebpf_sockmap" ? meshData.ebpf_sockmap : meshData.istio_sidecar;
  const xdpLayer = xdpData.layers.find((l) => l.layer === "xdp_native")!;
  const iptLayer = xdpData.layers.find((l) => l.layer === "iptables_raw")!;
  const activeMitigation = mode === "ebpf_sockmap" ? xdpLayer : iptLayer;

  const triggerLaunchSynFlood = () => {
    if (!floodActive) {
      setAttackPps(25.0);
      setAttackVector("syn_flood");
      setFloodActive(true);
    } else {
      setFloodActive(false);
    }
  };

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="brand-cluster">
          <div className="brand-eyebrow">{t.eyebrow}</div>
          <h1 className="brand-title">
            <span>STRATOS EBPF MESH</span>
          </h1>
          <div className="brand-sub">{t.subtitle}</div>
        </div>

        <div className="header-telemetry">
          <div className="lang-toggle" role="group" aria-label="Language switcher">
            <button
              type="button"
              className={`lang-btn ${locale === "en" ? "active" : ""}`}
              onClick={() => switchLocale("en")}
            >
              EN
            </button>
            <button
              type="button"
              className={`lang-btn ${locale === "vi" ? "active" : ""}`}
              onClick={() => switchLocale("vi")}
            >
              VI
            </button>
          </div>

          <button
            type="button"
            className={`shortcut-trigger-btn mono ${showShortcuts ? "active" : ""}`}
            aria-expanded={showShortcuts}
            aria-label={locale === "vi" ? "Phím tắt Studio (?)" : "Studio Keyboard Shortcuts (?)"}
            title={locale === "vi" ? "Phím tắt (?)" : "Keyboard Shortcuts (?)"}
            onClick={() => setShowShortcuts((prev) => !prev)}
          >
            ?
          </button>

          <span className={`status-chip ${mode === "ebpf_sockmap" ? "lime" : "violet"}`}>
            <span className="pulse-dot" />
            {mode === "ebpf_sockmap" ? t.modeChipEbpf : t.modeChipSidecar}
          </span>
          <span className={`status-chip ${floodActive ? "crimson" : "cyan"}`}>
            {floodActive ? `${t.floodActivePrefix}: ${attackPps.toFixed(1)}M PPS` : t.ingressNominal}
          </span>
          <span className="status-chip">{t.parityBadge}</span>
        </div>
      </header>

      {/* 5 Lazy-Split Workbench Tabs */}
      <nav className="tab-bar" aria-label="Workbench Modules">
        <button
          type="button"
          className={`tab-btn ${activeTab === "pipeline" ? "active" : ""}`}
          onClick={() => setActiveTab("pipeline")}
        >
          <span className="tab-top-row">
            <span className="tab-index">01 // PIPELINE</span>
            <span className="tab-tag">{t.tabs.pipelineTag}</span>
          </span>
          <span className="tab-label">{t.tabs.pipelineTitle}</span>
        </button>

        <button
          type="button"
          className={`tab-btn ${activeTab === "verifier" ? "active" : ""}`}
          onClick={() => setActiveTab("verifier")}
        >
          <span className="tab-top-row">
            <span className="tab-index">02 // VERIFIER</span>
            <span className="tab-tag">{t.tabs.verifierTag}</span>
          </span>
          <span className="tab-label">{t.tabs.verifierTitle}</span>
        </button>

        <button
          type="button"
          className={`tab-btn ${activeTab === "policy" ? "active" : ""}`}
          onClick={() => setActiveTab("policy")}
        >
          <span className="tab-top-row">
            <span className="tab-index">03 // PROFILER</span>
            <span className="tab-tag">{t.tabs.policyTag}</span>
          </span>
          <span className="tab-label">{t.tabs.policyTitle}</span>
        </button>

        <button
          type="button"
          className={`tab-btn ${activeTab === "tetragon" ? "active" : ""}`}
          onClick={() => setActiveTab("tetragon")}
        >
          <span className="tab-top-row">
            <span className="tab-index">04 // TETRAGON</span>
            <span className="tab-tag">{t.tabs.tetragonTag}</span>
          </span>
          <span className="tab-label">{t.tabs.tetragonTitle}</span>
        </button>

        <button
          type="button"
          className={`tab-btn ${activeTab === "maglev" ? "active" : ""}`}
          onClick={() => setActiveTab("maglev")}
        >
          <span className="tab-top-row">
            <span className="tab-index">05 // MAGLEV L4</span>
            <span className="tab-tag">{t.tabs.maglevTag}</span>
          </span>
          <span className="tab-label">{t.tabs.maglevTitle}</span>
        </button>
      </nav>

      {activeTab === "pipeline" && (
        <>
          {/* KPI Telemetry Strip */}
          <section className="kpi-strip" aria-label="Kernel Datapath Telemetry">
            <div className="kpi-card">
              <span className="kpi-label">{t.kpi.activeP99}</span>
              <span className={`kpi-value ${mode === "ebpf_sockmap" ? "lime" : "violet"}`}>
                {activeDatapath.p99_latency_ms.toFixed(2)} ms
              </span>
              <span className="kpi-sub">
                {t.kpi.ebpfVsSidecar}: {meshData.ebpf_sockmap.p99_latency_ms.toFixed(2)}ms vs{" "}
                {meshData.istio_sidecar.p99_latency_ms.toFixed(2)}ms ({meshData.p99_speedup_factor.toFixed(1)}x)
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">
                {t.kpi.clusterMemSaved} ({podCount} {t.kpi.podsUnit})
              </span>
              <span className="kpi-value cyan">{(meshData.memory_saved_mb / 1024).toFixed(2)} GB</span>
              <span className="kpi-sub">
                {meshData.memory_reduction_pct.toFixed(1)}% {t.kpi.memCut} (
                {meshData.ebpf_sockmap.cluster_memory_mb.toFixed(0)}MB vs{" "}
                {meshData.istio_sidecar.cluster_memory_mb.toFixed(0)}MB)
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">
                {t.kpi.pktCost} ({mode === "ebpf_sockmap" ? "XDP" : "IPTABLES"})
              </span>
              <span className={`kpi-value ${mode === "ebpf_sockmap" ? "lime" : "crimson"}`}>
                {activeMitigation.ns_per_packet.toFixed(0)} ns/pkt
              </span>
              <span className="kpi-sub">
                {activeMitigation.sk_buff_allocated ? t.kpi.skBuffChurn : t.kpi.skBuffZero}
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">{t.kpi.podCpuUnderFlood}</span>
              <span className={`kpi-value ${activeMitigation.pod_cpu_saturation_pct === 0 ? "lime" : "crimson"}`}>
                {floodActive ? `${activeMitigation.pod_cpu_saturation_pct.toFixed(1)}%` : "0.0%"}
              </span>
              <span className="kpi-sub">
                {t.kpi.legitDelivery}: {floodActive ? `${activeMitigation.legitimate_delivery_pct.toFixed(1)}%` : "100.0%"} //{" "}
                {activeMitigation.status}
              </span>
            </div>
          </section>

          {/* Main 3D Scene + Kernel Controls */}
          <section className="grid-pipeline">
            <aside className="plate">
              <div className="plate-header">
                <span className="plate-title">{t.controls.panelTitle}</span>
                <span className="mono" style={{ fontSize: 10, color: "#8C9DB5" }}>
                  16 vCPU RSS
                </span>
              </div>
              <div className="plate-body">
                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">{t.controls.serviceMeshMode}</span>
                  </div>
                  <div className="segmented">
                    <button
                      type="button"
                      className={`seg-btn ${mode === "ebpf_sockmap" ? "active-lime" : ""}`}
                      onClick={() => setMode("ebpf_sockmap")}
                    >
                      {t.controls.ciliumEbpf}
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${mode === "istio_sidecar" ? "active-violet" : ""}`}
                      onClick={() => setMode("istio_sidecar")}
                    >
                      {t.controls.istioSidecar}
                    </button>
                  </div>
                </div>

                <div className="control-group">
                  <button
                    type="button"
                    className={`action-btn ${floodActive ? "active-flood" : ""}`}
                    onClick={triggerLaunchSynFlood}
                  >
                    {floodActive
                      ? `${t.controls.haltAttackPrefix} ${attackPps.toFixed(0)}M PPS FLOOD`
                      : t.controls.launchSynFlood}
                  </button>
                </div>

                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">{t.controls.attackVector}</span>
                  </div>
                  <div className="segmented three">
                    <button
                      type="button"
                      className={`seg-btn ${attackVector === "syn_flood" ? "active-crimson" : ""}`}
                      onClick={() => setAttackVector("syn_flood")}
                    >
                      SYN-FLOOD
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${attackVector === "http2_rapid_reset" ? "active-crimson" : ""}`}
                      onClick={() => setAttackVector("http2_rapid_reset")}
                    >
                      H2 RESET
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${attackVector === "udp_amplification" ? "active-crimson" : ""}`}
                      onClick={() => setAttackVector("udp_amplification")}
                    >
                      UDP AMP
                    </button>
                  </div>
                  <div className="mono" style={{ fontSize: 10, color: "#AEBFD4" }}>
                    {xdpData.cve_reference}
                  </div>
                </div>

                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">{t.controls.ddosFloodRate}</span>
                    <span className="control-val" style={{ color: "#F43F5E" }}>
                      {attackPps.toFixed(1)}M PPS ({xdpData.ingress_bandwidth_gbps.toFixed(1)} Gbps)
                    </span>
                  </div>
                  <input
                    type="range"
                    className="crimson-slider"
                    min={1}
                    max={40}
                    step={0.5}
                    value={attackPps}
                    onChange={(e) => {
                      setAttackPps(Number(e.target.value));
                      if (!floodActive) setFloodActive(true);
                    }}
                  />
                </div>

                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">{t.controls.clusterPods}</span>
                    <span className="control-val">
                      {podCount} {t.kpi.podsUnit} / {nodeCount} {t.controls.nodesUnit}
                    </span>
                  </div>
                  <input
                    type="range"
                    min={10}
                    max={2000}
                    step={10}
                    value={podCount}
                    onChange={(e) => setPodCount(Number(e.target.value))}
                  />
                </div>

                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">{t.controls.rpcLoadPerPod}</span>
                    <span className="control-val">{rpsPerPod.toLocaleString()} RPS</span>
                  </div>
                  <input
                    type="range"
                    min={100}
                    max={15000}
                    step={100}
                    value={rpsPerPod}
                    onChange={(e) => setRpsPerPod(Number(e.target.value))}
                  />
                </div>

                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">{t.controls.nicLineRateCrypto}</span>
                  </div>
                  <div className="segmented three">
                    {([10, 25, 100] as const).map((g) => (
                      <button
                        key={g}
                        type="button"
                        className={`seg-btn ${nicSpeedGbps === g ? "active-cyan" : ""}`}
                        onClick={() => setNicSpeedGbps(g)}
                      >
                        {g}GbE
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    className={`seg-btn ${mtlsEnabled ? "active-lime" : ""}`}
                    onClick={() => setMtlsEnabled((prev) => !prev)}
                  >
                    {mtlsEnabled ? t.controls.mtlsOn : t.controls.mtlsOff}
                  </button>
                </div>
              </div>
            </aside>

            <Suspense fallback={<KernelSkeleton label={t.loadingModule} minHeight={530} />}>
              <KernelPipeline3D
                mode={mode}
                attackPpsMillions={attackPps}
                floodActive={floodActive}
                attackVector={attackVector}
                xdpResult={xdpData}
                p99Ms={activeDatapath.p99_latency_ms}
                t={t}
                isPaused={isScenePaused}
                onTogglePause={() => setIsScenePaused((prev) => !prev)}
                cameraResetSeq={cameraResetSeq}
                onResetCamera={() => setCameraResetSeq((n) => n + 1)}
                locale={locale}
              />
            </Suspense>
          </section>

          {/* Analytical Row: Waterfall/Scaling Chart + 4-Layer XDP vs iptables Collapse Table */}
          <section className="grid-two-col">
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
                            <div style={{ fontWeight: 700 }}>{layer.label}</div>
                            <div style={{ fontSize: 10, color: "#8C9DB5" }}>{layer.hook_point}</div>
                          </td>
                          <td className="nowrap" style={{ color: layer.sk_buff_allocated ? "#F43F5E" : "#84CC16" }}>
                            {layer.sk_buff_allocated ? "ALLOC" : "NONE"}
                          </td>
                          <td className="nowrap">{layer.ns_per_packet.toFixed(0)} ns</td>
                          <td className="nowrap">{layer.collapse_threshold_mpps.toFixed(2)} Mpps</td>
                          <td className="nowrap" style={{ color: layer.legitimate_delivery_pct > 95 ? "#84CC16" : "#F43F5E" }}>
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
                <div
                  className="mono"
                  style={{
                    marginTop: 10,
                    padding: "8px 10px",
                    background: "#0D121A",
                    border: "1px solid #243042",
                    fontSize: 11,
                    color: "#AEBFD4",
                  }}
                >
                  {t.matrix.wireMax} ({nicSpeedGbps}GbE @ {xdpData.packet_size_bytes}B):{" "}
                  <strong style={{ color: "#06B6D4" }}>{xdpData.wire_rate_max_mpps.toFixed(2)} Mpps</strong> //{" "}
                  {activeMitigation.kernel_verdict}
                </div>
              </div>
            </div>
          </section>
        </>
      )}

      {activeTab === "verifier" && (
        <Suspense fallback={<KernelSkeleton label={t.loadingModule} />}>
          <VerifierLab t={t} />
        </Suspense>
      )}

      {activeTab === "policy" && (
        <Suspense fallback={<KernelSkeleton label={t.loadingModule} />}>
          <PolicyAndExportPanel
            mode={mode}
            onModeChange={setMode}
            attackPpsMillions={floodActive ? attackPps : 0.0}
            t={t}
          />
        </Suspense>
      )}

      {activeTab === "tetragon" && (
        <Suspense fallback={<KernelSkeleton label={t.loadingModule} />}>
          <TetragonGuardLab t={t} />
        </Suspense>
      )}

      {activeTab === "maglev" && (
        <Suspense fallback={<KernelSkeleton label={t.loadingModule} />}>
          <MaglevWireGuardLab t={t} />
        </Suspense>
      )}

      <footer className="footer-bar">
        <span>{t.footerLeft}</span>
        <span>{t.footerRight}</span>
      </footer>

      {showShortcuts && (
        <aside
          className="studio-shortcut-pill"
          role="dialog"
          aria-label={locale === "vi" ? "Phím tắt Studio" : "Studio Keyboard Shortcuts"}
        >
          <div className="shortcut-pill-head">
            <span className="mono shortcut-pill-title">
              {locale === "vi" ? "PHÍM TẮT STUDIO" : "STUDIO SHORTCUTS"}
            </span>
            <button
              type="button"
              className="mini-btn"
              onClick={() => setShowShortcuts(false)}
              aria-label="Close shortcuts"
            >
              ESC
            </button>
          </div>
          <div className="shortcut-pill-grid mono">
            <span className="shortcut-item">
              <kbd>1-5</kbd> {locale === "vi" ? "Chuyển tab" : "Switch tabs"}
            </span>
            <span className="shortcut-item">
              <kbd>Space</kbd> {locale === "vi" ? "Chạy / Dừng 3D" : "Play / Pause 3D"}
            </span>
            <span className="shortcut-item">
              <kbd>R</kbd> {locale === "vi" ? "Đặt lại camera" : "Reset camera"}
            </span>
            <span className="shortcut-item">
              <kbd>L</kbd> {locale === "vi" ? "Đổi EN / VI" : "Toggle EN / VI"}
            </span>
            <span className="shortcut-item">
              <kbd>?</kbd> {locale === "vi" ? "Bảng phím tắt" : "Toggle legend"}
            </span>
          </div>
        </aside>
      )}
    </div>
  );
};
export default App;
