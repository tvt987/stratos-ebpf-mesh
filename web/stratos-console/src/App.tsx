import React, { useMemo, useState } from "react";
import {
  type AttackVector,
  type MeshMode,
  compareServiceMesh,
  simulateXdpDdos,
} from "./engines/ebpfEngine";
import { KernelPipeline3D } from "./components/KernelPipeline3D";
import { LatencyWaterfallChart } from "./components/LatencyWaterfallChart";
import { VerifierLab } from "./components/VerifierLab";
import { PolicyAndExportPanel } from "./components/PolicyAndExportPanel";

type WorkbenchTab = "pipeline" | "verifier" | "policy";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<WorkbenchTab>("pipeline");
  const [mode, setMode] = useState<MeshMode>("ebpf_sockmap");
  const [podCount, setPodCount] = useState<number>(250);
  const [rpsPerPod, setRpsPerPod] = useState<number>(1200);
  const [mtlsEnabled, setMtlsEnabled] = useState<boolean>(true);
  const [attackPps, setAttackPps] = useState<number>(25.0);
  const [attackVector, setAttackVector] = useState<AttackVector>("syn_flood");
  const [nicSpeedGbps, setNicSpeedGbps] = useState<10 | 25 | 40 | 100>(100);
  const [floodActive, setFloodActive] = useState<boolean>(true);

  const nodeCount = Math.max(2, Math.min(200, Math.ceil(podCount / 22)));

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
          <div className="brand-eyebrow">STRATOS // LINUX KERNEL 6.8 EBPF &amp; XDP OBSERVABILITY LAB</div>
          <h1 className="brand-title">
            <span>STRATOS EBPF MESH</span>
          </h1>
          <div className="brand-sub">
            Zero-Sidecar Sockmap Datapath, Pre-sk_buff XDP DDoS Mitigation &amp; Static Bytecode Verifier
          </div>
        </div>

        <div className="header-telemetry">
          <span className={`status-chip ${mode === "ebpf_sockmap" ? "lime" : "violet"}`}>
            <span className="pulse-dot" />
            {mode === "ebpf_sockmap" ? "CILIUM EBPF SOCKMAP" : "ISTIO ENVOY SIDECAR"}
          </span>
          <span className={`status-chip ${floodActive ? "crimson" : "cyan"}`}>
            {floodActive ? `FLOOD ACTIVE: ${attackPps.toFixed(1)}M PPS` : "INGRESS NOMINAL"}
          </span>
          <span className="status-chip">DETERMINISTIC ENGINE PARITY // v1.0</span>
        </div>
      </header>

      {/* 3 Workbench Tabs */}
      <nav className="tab-bar" aria-label="Workbench Modules">
        <button
          type="button"
          className={`tab-btn ${activeTab === "pipeline" ? "active" : ""}`}
          onClick={() => setActiveTab("pipeline")}
        >
          <span>01 // 3D KERNEL XDP PIPELINE &amp; DDOS SHIELD</span>
          <span className="tab-tag">WEBGL + XDP</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "verifier" ? "active" : ""}`}
          onClick={() => setActiveTab("verifier")}
        >
          <span>02 // LIVE EBPF VERIFIER &amp; BYTECODE SAFETY LAB</span>
          <span className="tab-tag">512B STACK / DAG</span>
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "policy" ? "active" : ""}`}
          onClick={() => setActiveTab("policy")}
        >
          <span>03 // CILIUM NETWORK POLICY &amp; FLAMEGRAPH EXPORT</span>
          <span className="tab-tag">99HZ + YAML/C</span>
        </button>
      </nav>

      {activeTab === "pipeline" && (
        <>
          {/* KPI Telemetry Strip */}
          <section className="kpi-strip" aria-label="Kernel Datapath Telemetry">
            <div className="kpi-card">
              <span className="kpi-label">ACTIVE DATAPATH P99 LATENCY</span>
              <span className={`kpi-value ${mode === "ebpf_sockmap" ? "lime" : "violet"}`}>
                {activeDatapath.p99_latency_ms.toFixed(2)} ms
              </span>
              <span className="kpi-sub">
                eBPF {meshData.ebpf_sockmap.p99_latency_ms.toFixed(2)}ms vs Sidecar {meshData.istio_sidecar.p99_latency_ms.toFixed(2)}ms ({meshData.p99_speedup_factor.toFixed(1)}x)
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">CLUSTER MEMORY SAVED ({podCount} PODS)</span>
              <span className="kpi-value cyan">{(meshData.memory_saved_mb / 1024).toFixed(2)} GB</span>
              <span className="kpi-sub">
                {meshData.memory_reduction_pct.toFixed(1)}% cut ({meshData.ebpf_sockmap.cluster_memory_mb.toFixed(0)}MB vs {meshData.istio_sidecar.cluster_memory_mb.toFixed(0)}MB)
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">PACKET PROCESSING COST ({mode === "ebpf_sockmap" ? "XDP" : "IPTABLES"})</span>
              <span className={`kpi-value ${mode === "ebpf_sockmap" ? "lime" : "crimson"}`}>
                {activeMitigation.ns_per_packet.toFixed(0)} ns/pkt
              </span>
              <span className="kpi-sub">
                sk_buff alloc: {activeMitigation.sk_buff_allocated ? "YES (SLAB CHURN)" : "ZERO (DRIVER RING)"}
              </span>
            </div>

            <div className="kpi-card">
              <span className="kpi-label">POD CPU SATURATION UNDER FLOOD</span>
              <span className={`kpi-value ${activeMitigation.pod_cpu_saturation_pct === 0 ? "lime" : "crimson"}`}>
                {floodActive ? `${activeMitigation.pod_cpu_saturation_pct.toFixed(1)}%` : "0.0%"}
              </span>
              <span className="kpi-sub">
                Legit delivery: {floodActive ? `${activeMitigation.legitimate_delivery_pct.toFixed(1)}%` : "100.0%"} // {activeMitigation.status}
              </span>
            </div>
          </section>

          {/* Main 3D Scene + Kernel Controls */}
          <section className="grid-pipeline">
            <aside className="plate">
              <div className="plate-header">
                <span className="plate-title">KERNEL DATAPATH &amp; DDOS CONTROLS</span>
                <span className="mono" style={{ fontSize: 10, color: "#64748B" }}>
                  16 vCPU RSS
                </span>
              </div>
              <div className="plate-body">
                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">SERVICE MESH MODE</span>
                  </div>
                  <div className="segmented">
                    <button
                      type="button"
                      className={`seg-btn ${mode === "ebpf_sockmap" ? "active-lime" : ""}`}
                      onClick={() => setMode("ebpf_sockmap")}
                    >
                      CILIUM EBPF
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${mode === "istio_sidecar" ? "active-violet" : ""}`}
                      onClick={() => setMode("istio_sidecar")}
                    >
                      ISTIO SIDECAR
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
                      ? `HALT ${attackPps.toFixed(0)}M PPS ATTACK FLOOD`
                      : "LAUNCH 25M PPS SYN-FLOOD"}
                  </button>
                </div>

                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">ATTACK VECTOR</span>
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
                  <div className="mono" style={{ fontSize: 10, color: "#94A3B8" }}>
                    {xdpData.cve_reference}
                  </div>
                </div>

                <div className="control-group">
                  <div className="control-row">
                    <span className="control-label">DDOS FLOOD RATE</span>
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
                    <span className="control-label">K8S CLUSTER PODS</span>
                    <span className="control-val">
                      {podCount} PODS / {nodeCount} NODES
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
                    <span className="control-label">RPC LOAD PER POD</span>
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
                    <span className="control-label">NIC LINE RATE &amp; CRYPTO</span>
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
                    MTLS CRYPTO: {mtlsEnabled ? "ENABLED (WIREGUARD / BORINGSSL)" : "PLAINTEXT"}
                  </button>
                </div>
              </div>
            </aside>

            <KernelPipeline3D
              mode={mode}
              attackPpsMillions={attackPps}
              floodActive={floodActive}
              attackVector={attackVector}
              xdpResult={xdpData}
              p99Ms={activeDatapath.p99_latency_ms}
            />
          </section>

          {/* Analytical Row: Waterfall/Scaling Chart + 4-Layer XDP vs iptables Collapse Table */}
          <section className="grid-two-col">
            <LatencyWaterfallChart meshData={meshData} />

            <div className="plate">
              <div className="plate-header">
                <span className="plate-title">KERNEL DDOS MITIGATION MATRIX // {attackPps.toFixed(1)}M PPS</span>
                <span className="status-chip lime">
                  XDP CAPACITY: {xdpData.xdp_vs_iptables_capacity_ratio.toFixed(0)}x IPTABLES
                </span>
              </div>
              <div className="plate-body" style={{ overflowX: "auto" }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>LAYER / HOOK</th>
                      <th>SK_BUFF</th>
                      <th>COST</th>
                      <th>COLLAPSE</th>
                      <th>LEGIT %</th>
                      <th>POD CPU</th>
                      <th>STATE</th>
                    </tr>
                  </thead>
                  <tbody>
                    {xdpData.layers.map((layer) => (
                      <tr key={layer.layer}>
                        <td>
                          <div style={{ fontWeight: 700 }}>{layer.label}</div>
                          <div style={{ fontSize: 10, color: "#64748B" }}>{layer.hook_point}</div>
                        </td>
                        <td style={{ color: layer.sk_buff_allocated ? "#F43F5E" : "#84CC16" }}>
                          {layer.sk_buff_allocated ? "ALLOC" : "NONE"}
                        </td>
                        <td>{layer.ns_per_packet.toFixed(0)} ns</td>
                        <td>{layer.collapse_threshold_mpps.toFixed(2)} Mpps</td>
                        <td style={{ color: layer.legitimate_delivery_pct > 95 ? "#84CC16" : "#F43F5E" }}>
                          {layer.legitimate_delivery_pct.toFixed(1)}%
                        </td>
                        <td>{layer.pod_cpu_saturation_pct.toFixed(1)}%</td>
                        <td>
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
                <div
                  className="mono"
                  style={{
                    marginTop: 10,
                    padding: "8px 10px",
                    background: "#0D121A",
                    border: "1px solid #243042",
                    fontSize: 11,
                    color: "#94A3B8",
                  }}
                >
                  WIRE MAX ({nicSpeedGbps}GbE @ {xdpData.packet_size_bytes}B):{" "}
                  <strong style={{ color: "#06B6D4" }}>{xdpData.wire_rate_max_mpps.toFixed(2)} Mpps</strong> //{" "}
                  {activeMitigation.kernel_verdict}
                </div>
              </div>
            </div>
          </section>
        </>
      )}

      {activeTab === "verifier" && <VerifierLab />}

      {activeTab === "policy" && (
        <PolicyAndExportPanel
          mode={mode}
          onModeChange={setMode}
          attackPpsMillions={floodActive ? attackPps : 0.0}
        />
      )}

      <footer className="footer-bar">
        <span>STRATOS EBPF MESH // PRINCIPAL SYSTEMS ARCHITECTURE LAB (TRUONG VAN TINH / TVT987)</span>
        <span>PYTHON 3.12 FASTAPI + TYPESCRIPT BROWSER TWIN // THREE.JS WEBGL PIPELINE</span>
      </footer>
    </div>
  );
};
export default App;
