import React, {
  Suspense,
  lazy,
  startTransition,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type AttackVector,
  type MeshMode,
  type NicSpeedGbps,
  compareServiceMesh,
  evaluateLayerCycleBudget,
  simulateXdpDdos,
} from "./engines/datapathEngine";
import { DICTIONARIES, type Locale } from "./i18n";
import { matchStudioShortcut } from "./utils/studioMotion";
import type {
  CameraPreset,
  PickableHardwareId,
  StudioLightingPreset,
} from "./components/KernelPipeline3D";
import type { DeepModuleId } from "./components/DeepWorkbench";

const KernelPipeline3D = lazy(() => import("./components/KernelPipeline3D"));
const DeepWorkbench = lazy(() => import("./components/DeepWorkbench"));
const ProjectDocsDrawer = lazy(() => import("./components/ProjectDocsDrawer"));

const DEEP_MODULES: readonly DeepModuleId[] = [
  "datapath",
  "verifier",
  "profiler",
  "tetragon",
  "maglev",
];

function loadInitialLocale(): Locale {
  try {
    const saved = window.localStorage.getItem("stratos_locale");
    if (saved === "en" || saved === "vi") return saved;
  } catch {
    // ignore storage errors in restricted contexts
  }
  return "en";
}

const StageSkeleton: React.FC<{ label: string; minHeight?: number }> = ({
  label,
  minHeight = 580,
}) => (
  <div className="kernel-skeleton" style={{ minHeight }} role="status" aria-live="polite">
    <span className="status-chip cyan">
      <span className="pulse-dot cyan" />
      {label}
    </span>
  </div>
);

export const App: React.FC = () => {
  const [locale, setLocale] = useState<Locale>(loadInitialLocale);
  const [mode, setMode] = useState<MeshMode>("ebpf_sockmap");
  const [podCount, setPodCount] = useState<number>(250);
  const [rpsPerPod, setRpsPerPod] = useState<number>(1200);
  const [mtlsEnabled, setMtlsEnabled] = useState<boolean>(true);
  const [attackPps, setAttackPps] = useState<number>(25.0);
  const [attackVector, setAttackVector] = useState<AttackVector>("syn_flood");
  const [nicSpeedGbps, setNicSpeedGbps] = useState<NicSpeedGbps>(400);
  const [floodActive, setFloodActive] = useState<boolean>(true);
  const [cameraPreset, setCameraPreset] = useState<CameraPreset>("hero");
  const [lightingPreset, setLightingPreset] = useState<StudioLightingPreset>("obsidian");
  const [isScenePaused, setIsScenePaused] = useState<boolean>(false);
  const [cameraResetSeq, setCameraResetSeq] = useState<number>(0);
  const [zoomStepSeq, setZoomStepSeq] = useState<number>(0);
  const [zoomStepDir, setZoomStepDir] = useState<number>(0);
  const [showShortcuts, setShowShortcuts] = useState<boolean>(false);
  const [docsOpen, setDocsOpen] = useState<boolean>(false);
  const [activeDeepModule, setActiveDeepModule] = useState<DeepModuleId>("datapath");
  const [labDrawerOpen, setLabDrawerOpen] = useState<boolean>(false);
  const [deepChunkArmed, setDeepChunkArmed] = useState<boolean>(false);
  const [lastEventNote, setLastEventNote] = useState<string>(
    "400GbE QSFP-DD Bench Ready · XDP_DROP Armed",
  );

  const deepSentinelRef = useRef<HTMLDivElement | null>(null);
  const t = DICTIONARIES[locale];
  const nodeCount = Math.max(2, Math.min(200, Math.ceil(podCount / 22)));

  const switchLocale = useCallback((next: Locale) => {
    startTransition(() => {
      setLocale(next);
    });
    try {
      window.localStorage.setItem("stratos_locale", next);
    } catch {
      // ignore storage errors
    }
  }, []);

  // Rule 5: Defer single workbench-deep chunk strictly until user scrolls or clicks workbench (<= 4 T=0 chunks!)
  useEffect(() => {
    if (deepChunkArmed) return;
    const node = deepSentinelRef.current;
    if (!node || typeof IntersectionObserver === "undefined") return;
    const obs = new IntersectionObserver(
      (entries) => {
        if (entries[0]?.isIntersecting && window.scrollY > 40) {
          setDeepChunkArmed(true);
          obs.disconnect();
        }
      },
      { rootMargin: "0px", threshold: 0.1 },
    );
    obs.observe(node);
    const onScroll = () => {
      if (window.scrollY > 120) {
        setDeepChunkArmed(true);
        obs.disconnect();
        window.removeEventListener("scroll", onScroll);
      }
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      obs.disconnect();
      window.removeEventListener("scroll", onScroll);
    };
  }, [deepChunkArmed]);

  const handleResetCamera = useCallback(() => {
    setCameraPreset("hero");
    setCameraResetSeq((n) => n + 1);
    setLastEventNote("Camera reset to 400GbE Hero Bench");
  }, []);

  const handleZoomStep = useCallback((dir: number) => {
    setZoomStepDir(dir);
    setZoomStepSeq((n) => n + 1);
  }, []);

  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if (docsOpen) {
        if (ev.key === "Escape") {
          setDocsOpen(false);
        }
        return;
      }
      const action = matchStudioShortcut(ev, DEEP_MODULES.length);
      if (!action) return;
      switch (action.type) {
        case "tab":
          setDeepChunkArmed(true);
          setActiveDeepModule(DEEP_MODULES[action.index]);
          setLabDrawerOpen(true);
          break;
        case "togglePlay":
          ev.preventDefault();
          setIsScenePaused((prev) => !prev);
          break;
        case "resetCamera":
          handleResetCamera();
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
          setLabDrawerOpen(false);
          setDocsOpen(false);
          break;
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleResetCamera, docsOpen]);

  const deferredPodCount = useDeferredValue(podCount);
  const deferredRpsPerPod = useDeferredValue(rpsPerPod);
  const deferredMtlsEnabled = useDeferredValue(mtlsEnabled);
  const deferredAttackPps = useDeferredValue(attackPps);
  const deferredAttackVector = useDeferredValue(attackVector);
  const deferredNicSpeedGbps = useDeferredValue(nicSpeedGbps);
  const deferredNodeCount = Math.max(2, Math.min(200, Math.ceil(deferredPodCount / 22)));

  const meshData = useMemo(
    () =>
      compareServiceMesh({
        pod_count: deferredPodCount,
        node_count: deferredNodeCount,
        rps_per_pod: deferredRpsPerPod,
        payload_bytes: 2048,
        mtls_enabled: deferredMtlsEnabled,
      }),
    [deferredPodCount, deferredNodeCount, deferredRpsPerPod, deferredMtlsEnabled],
  );

  const xdpData = useMemo(
    () =>
      simulateXdpDdos({
        attack_pps_millions: deferredAttackPps,
        legitimate_pps_millions: 0.85,
        attack_vector: deferredAttackVector,
        nic_speed_gbps: deferredNicSpeedGbps,
        cpu_cores: 16,
      }),
    [deferredAttackPps, deferredAttackVector, deferredNicSpeedGbps],
  );

  const cycleSummary = useMemo(
    () =>
      evaluateLayerCycleBudget({
        attack_vector: deferredAttackVector,
        nic_speed_gbps: deferredNicSpeedGbps,
        cpu_cores: 16,
        cpu_ghz: 3.0,
      }),
    [deferredAttackVector, deferredNicSpeedGbps],
  );

  const activeDatapath = mode === "ebpf_sockmap" ? meshData.ebpf_sockmap : meshData.istio_sidecar;
  const xdpLayer = xdpData.layers.find((l) => l.layer === "xdp_native")!;
  const iptLayer = xdpData.layers.find((l) => l.layer === "iptables_raw")!;
  const activeMitigation = mode === "ebpf_sockmap" ? xdpLayer : iptLayer;

  const triggerLaunchSynFlood = useCallback(() => {
    startTransition(() => {
      setFloodActive((prev) => {
        const next = !prev;
        if (next) {
          setAttackPps(25.0);
          setAttackVector("syn_flood");
          setLastEventNote("SYN-Flood 25.0M PPS Active on 400GbE Ingress");
        } else {
          setLastEventNote("DDoS Flood Halted — Nominal Line Traffic");
        }
        return next;
      });
    });
  }, []);

  const handlePickHardware = useCallback((id: PickableHardwareId) => {
    startTransition(() => {
      if (id === "xdp_prism") {
        setMode((prev) => {
          const next: MeshMode = prev === "ebpf_sockmap" ? "istio_sidecar" : "ebpf_sockmap";
          setLastEventNote(
            next === "ebpf_sockmap"
              ? "3D Prism Click: XDP_DROP Shield Re-Engaged (14 ns/pkt)"
              : "3D Prism Click: XDP Bypassed -> Sunken Istio Labyrinth Saturated",
          );
          return next;
        });
      } else if (id === "nic_ring") {
        setCameraPreset("xdp_cutaway");
        setLastEventNote("Inspecting Dual-Port 400GbE QSFP-DD DMA RX-Ring");
      } else if (id === "sockmap_bridge") {
        setMode("ebpf_sockmap");
        setCameraPreset("sockmap_macro");
        setLastEventNote("eBPF Sockmap Bridge Active (0.18 ms P99, 0 TCP Stack Hops)");
      } else if (id === "legacy_labyrinth") {
        setMode("istio_sidecar");
        setCameraPreset("sockmap_macro");
        setLastEventNote("Legacy iptables + Envoy Detour Active (2.41 ms P99)");
      } else if (id === "pod_terminals") {
        triggerLaunchSynFlood();
      } else if (id === "xdp_turret_console") {
        setMode("ebpf_sockmap");
        setCameraPreset("xdp_cutaway");
        setLastEventNote("XDP Optical Interceptor Turrets & eBPF Verifier Console Active");
      }
    });
  }, [triggerLaunchSynFlood]);

  const handleToggleWorkbenchDrawer = () => {
    startTransition(() => {
      setDeepChunkArmed(true);
      setLabDrawerOpen((prev) => {
        const next = !prev;
        if (next) {
          setMode("istio_sidecar");
          setCameraPreset("sockmap_macro");
          setLastEventNote("Kernel Workbench Open · Inspecting Sidecar vs eBPF Parity");
        } else {
          setMode("ebpf_sockmap");
          setCameraPreset("hero");
          setLastEventNote("Workbench Docked · Full 400GbE Hero Bench Active");
        }
        return next;
      });
    });
  };

  return (
    <div className="app-shell">
      {/* Sleek Single-Row Studio Header (Zero pre-canvas KPI bar, zero 5-tab pre-canvas wrapper!) */}
      <header className="studio-topbar">
        <div className="topbar-brand">
          <span className="brand-dot" />
          <h1 className="brand-title">STRATOS EBPF MESH</h1>
          <span className="brand-eyebrow mono">{t.eyebrow}</span>
        </div>

        <div className="topbar-telemetry">
          <span className={`status-chip ${mode === "ebpf_sockmap" ? "lime" : "violet"}`}>
            <span className={`pulse-dot ${mode === "ebpf_sockmap" ? "lime" : "violet"}`} />
            {mode === "ebpf_sockmap" ? t.modeChipEbpf : t.modeChipSidecar}
          </span>
          <span className={`status-chip ${floodActive ? "crimson" : "cyan"}`}>
            {floodActive ? `${t.floodActivePrefix} ${attackPps.toFixed(0)}M` : t.ingressNominal}
          </span>
          <span className="status-chip cyan">{t.parityBadge}</span>

          <button
            type="button"
            className={`docs-launcher-btn mono ${docsOpen ? "active" : ""}`}
            data-testid="project-docs-launcher"
            aria-haspopup="dialog"
            aria-expanded={docsOpen}
            onClick={() => setDocsOpen(true)}
          >
            <svg
              className="docs-launcher-icon"
              width="12"
              height="12"
              viewBox="0 0 16 16"
              fill="none"
              aria-hidden="true"
            >
              <path
                d="M3 2h7l3 3v9H3V2zm6.5 1v2.5H12M5 7h6M5 9.5h6M5 12h4"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="square"
              />
            </svg>
            <span>{locale === "vi" ? "TÀI LIỆU" : "DOCS & TECH"}</span>
          </button>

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
            aria-label={locale === "vi" ? "Phím tắt (?)" : "Shortcuts (?)"}
            onClick={() => setShowShortcuts((prev) => !prev)}
          >
            ?
          </button>
        </div>
      </header>

      {/* ABOVE-THE-FOLD HERO HARDWARE STAGE (Canvas >= 70% width x 632px height, y ~ 64px!) */}
      <main className="hero-layout-shell">
        <section className={`hero-stage-grid ${labDrawerOpen ? "drawer-active" : ""}`}>
          <div className="hero-canvas-column">
            <Suspense fallback={<StageSkeleton label={t.loadingModule} minHeight={620} />}>
              <KernelPipeline3D
                mode={mode}
                attackPpsMillions={deferredAttackPps}
                floodActive={floodActive}
                attackVector={deferredAttackVector}
                nicSpeedGbps={deferredNicSpeedGbps}
                xdpResult={xdpData}
                p99Ms={activeDatapath.p99_latency_ms}
                cameraPreset={cameraPreset}
                lightingPreset={lightingPreset}
                isPaused={isScenePaused}
                docsOpen={docsOpen}
                cameraResetSeq={cameraResetSeq}
                zoomStepSeq={zoomStepSeq}
                zoomStepDir={zoomStepDir}
                locale={locale}
                t={t}
                onPickHardware={handlePickHardware}
                onTogglePause={() => setIsScenePaused((prev) => !prev)}
                onZoomStep={handleZoomStep}
                onResetCamera={handleResetCamera}
                onActivityPhaseChange={(_phaseId, note) => setLastEventNote(note)}
              />
            </Suspense>
          </div>

          {/* Right Zero-Ellipsis Hardware Control Rail (356px, fits completely above fold!) */}
          <aside className="hero-control-rail" aria-label={t.controls.panelTitle}>
            <div className="rail-kpi-grid">
              <div className="rail-kpi-cell">
                <span className="rail-kpi-lbl mono">{t.kpi.activeP99}</span>
                <span className={`rail-kpi-num mono ${mode === "ebpf_sockmap" ? "lime" : "violet"}`}>
                  {activeDatapath.p99_latency_ms.toFixed(2)} ms
                </span>
                <span className="rail-kpi-sub mono">{meshData.p99_speedup_factor.toFixed(1)}x gain</span>
              </div>

              <div className="rail-kpi-cell">
                <span className="rail-kpi-lbl mono">{t.kpi.clusterMemSaved}</span>
                <span className="rail-kpi-num mono cyan">{meshData.memory_reduction_pct.toFixed(1)}%</span>
                <span className="rail-kpi-sub mono">
                  {(meshData.memory_saved_mb / 1024).toFixed(1)} GB
                </span>
              </div>

              <div className="rail-kpi-cell">
                <span className="rail-kpi-lbl mono">{t.kpi.pktCost}</span>
                <span className={`rail-kpi-num mono ${mode === "ebpf_sockmap" ? "lime" : "crimson"}`}>
                  {activeMitigation.ns_per_packet.toFixed(0)} ns
                </span>
                <span className="rail-kpi-sub mono">
                  {activeMitigation.sk_buff_allocated ? t.kpi.skBuffChurn : t.kpi.skBuffZero}
                </span>
              </div>

              <div className="rail-kpi-cell">
                <span className="rail-kpi-lbl mono">{t.kpi.podCpuUnderFlood}</span>
                <span
                  className={`rail-kpi-num mono ${
                    !floodActive || activeMitigation.pod_cpu_saturation_pct === 0 ? "lime" : "crimson"
                  }`}
                >
                  {floodActive ? `${activeMitigation.pod_cpu_saturation_pct.toFixed(1)}%` : "0.0%"}
                </span>
                <span className="rail-kpi-sub mono">{activeMitigation.status}</span>
              </div>
            </div>

            <div className="rail-section">
              <div className="rail-sec-head mono">{t.controls.serviceMeshMode}</div>
              <div className="segmented">
                <button
                  type="button"
                  className={`seg-btn ${mode === "ebpf_sockmap" ? "active-lime" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setMode("ebpf_sockmap");
                      setLastEventNote("Cilium eBPF Sockmap Fastpath Active (0.18 ms P99)");
                    });
                  }}
                >
                  {t.controls.ciliumEbpf}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${mode === "istio_sidecar" ? "active-violet" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setMode("istio_sidecar");
                      setLastEventNote("Istio Envoy Sidecar Detour Active (2.41 ms P99)");
                    });
                  }}
                >
                  {t.controls.istioSidecar}
                </button>
              </div>
            </div>

            <div className="rail-section">
              <div className="rail-sec-row mono">
                <span className="rail-sec-head">{t.controls.ddosFloodRate}</span>
                <span className="rail-val-crimson">{attackPps.toFixed(1)}M PPS</span>
              </div>
              <button
                type="button"
                className={`action-btn ${floodActive ? "active-flood" : ""}`}
                onClick={triggerLaunchSynFlood}
              >
                {floodActive
                  ? `${t.controls.haltAttackPrefix} ${attackPps.toFixed(0)}M PPS`
                  : t.controls.launchSynFlood}
              </button>
              <div className="segmented three">
                <button
                  type="button"
                  className={`seg-btn ${attackVector === "syn_flood" ? "active-crimson" : ""}`}
                  onClick={() => startTransition(() => setAttackVector("syn_flood"))}
                >
                  SYN
                </button>
                <button
                  type="button"
                  className={`seg-btn ${attackVector === "http2_rapid_reset" ? "active-crimson" : ""}`}
                  onClick={() => startTransition(() => setAttackVector("http2_rapid_reset"))}
                >
                  H2 RST
                </button>
                <button
                  type="button"
                  className={`seg-btn ${attackVector === "udp_amplification" ? "active-crimson" : ""}`}
                  onClick={() => startTransition(() => setAttackVector("udp_amplification"))}
                >
                  UDP
                </button>
              </div>
              <input
                type="range"
                className="crimson-slider"
                aria-label={t.controls.ddosFloodRate}
                min={1}
                max={40}
                step={0.5}
                value={attackPps}
                onChange={(e) => {
                  setAttackPps(Number(e.target.value));
                  if (!floodActive) startTransition(() => setFloodActive(true));
                }}
              />
            </div>

            <div className="rail-section">
              <div className="rail-sec-head mono">{t.controls.cameraViews}</div>
              <div className="segmented">
                <button
                  type="button"
                  className={`seg-btn ${cameraPreset === "hero" ? "active-cyan" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setCameraPreset("hero");
                      setLastEventNote("Camera: 400GbE Hero Bench");
                    });
                  }}
                >
                  {t.scene.camHero}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${cameraPreset === "xdp_cutaway" ? "active-lime" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setCameraPreset("xdp_cutaway");
                      setLastEventNote("Camera: XDP_DROP Deflector Cutaway");
                    });
                  }}
                >
                  {t.scene.camXdpCutaway}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${cameraPreset === "sockmap_macro" ? "active-copper" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setCameraPreset("sockmap_macro");
                      setLastEventNote("Camera: Copper Sockmap vs Istio Trench");
                    });
                  }}
                >
                  {t.scene.camSockmapMacro}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${cameraPreset === "top_down" ? "active-cyan" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setCameraPreset("top_down");
                      setLastEventNote("Camera: Top-Down Copper PCB Topology");
                    });
                  }}
                >
                  {t.scene.camTopDown}
                </button>
              </div>
            </div>

            <div className="rail-section">
              <div className="rail-sec-head mono">{t.controls.lightingModes}</div>
              <div className="segmented three">
                <button
                  type="button"
                  className={`seg-btn ${lightingPreset === "obsidian" ? "active-cyan" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setLightingPreset("obsidian");
                      setLastEventNote("Lighting: Obsidian Silicon Lab");
                    });
                  }}
                >
                  {t.scene.lightObsidian}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${lightingPreset === "noon" ? "active-lime" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setLightingPreset("noon");
                      setLastEventNote("Lighting: Cleanroom Inspection Noon");
                    });
                  }}
                >
                  {t.scene.lightNoon}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${lightingPreset === "dusk" ? "active-crimson" : ""}`}
                  onClick={() => {
                    startTransition(() => {
                      setLightingPreset("dusk");
                      setLastEventNote("Lighting: Thermal Alert Dusk");
                    });
                  }}
                >
                  {t.scene.lightDusk}
                </button>
              </div>
            </div>

            <div className="rail-section">
              <div className="rail-sec-row mono">
                <span className="rail-sec-head">{t.controls.clusterPods}</span>
                <span className="rail-val-primary">
                  {podCount} {t.kpi.podsUnit} / {nodeCount} {t.controls.nodesUnit}
                </span>
              </div>
              <input
                type="range"
                aria-label={t.controls.clusterPods}
                min={10}
                max={2000}
                step={10}
                value={podCount}
                onChange={(e) => setPodCount(Number(e.target.value))}
              />

              <div className="segmented four">
                {([10, 25, 100, 400] as const).map((g) => (
                  <button
                    key={g}
                    type="button"
                    className={`seg-btn ${nicSpeedGbps === g ? "active-cyan" : ""}`}
                    onClick={() => startTransition(() => setNicSpeedGbps(g))}
                  >
                    {g}G
                  </button>
                ))}
              </div>

              <div className="segmented">
                <button
                  type="button"
                  className={`seg-btn ${mtlsEnabled ? "active-lime" : ""}`}
                  onClick={() => startTransition(() => setMtlsEnabled((prev) => !prev))}
                >
                  {mtlsEnabled ? t.controls.mtlsOn : t.controls.mtlsOff}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${labDrawerOpen ? "active-copper" : "active-cyan"}`}
                  onClick={handleToggleWorkbenchDrawer}
                >
                  {labDrawerOpen ? t.controls.closeWorkbench : t.controls.openWorkbench}
                </button>
              </div>
            </div>

            <div className="rail-status-note mono" data-testid="rail-status-note">
              {lastEventNote}
            </div>
          </aside>
        </section>

        {/* Docked In-Viewport Deep Lab Drawer (Visible cleanly below canvas when toggled!) */}
        {labDrawerOpen && deepChunkArmed && (
          <section className="docked-drawer-panel" aria-label="Active Kernel Workbench Drawer">
            <Suspense fallback={<StageSkeleton label={t.loadingModule} minHeight={240} />}>
              <DeepWorkbench
                activeModule={activeDeepModule}
                onSelectModule={setActiveDeepModule}
                mode={mode}
                onModeChange={setMode}
                attackPps={attackPps}
                floodActive={floodActive}
                attackVector={attackVector}
                nicSpeedGbps={nicSpeedGbps}
                meshData={meshData}
                xdpData={xdpData}
                compactDrawer
                onCloseDrawer={() => setLabDrawerOpen(false)}
                t={t}
              />
            </Suspense>
          </section>
        )}

        {/* Below-the-Fold Hardware Telemetry Strip & Deferred Deep Kernel Workbench */}
        <section className="below-fold-band" aria-label="Kernel Architecture Invariants">
          <div className="spec-ribbon">
            <div className="spec-pill">
              <span className="spec-k mono">NIC LINE RATE</span>
              <span className="spec-v mono cyan">
                {nicSpeedGbps}GbE · {cycleSummary.wire_rate_max_mpps.toFixed(1)} Mpps
              </span>
            </div>
            <div className="spec-pill">
              <span className="spec-k mono">XDP VS IPTABLES CYCLES</span>
              <span className="spec-v mono lime">
                {cycleSummary.layers[0].cpu_cycles_per_packet.toFixed(0)} vs{" "}
                {cycleSummary.layers[2].cpu_cycles_per_packet.toFixed(0)} cyc (
                {cycleSummary.xdp_vs_iptables_cycle_ratio.toFixed(1)}x)
              </span>
            </div>
            <div className="spec-pill">
              <span className="spec-k mono">SOCKMAP VS SIDECAR P99</span>
              <span className="spec-v mono copper">
                {meshData.ebpf_sockmap.p99_latency_ms.toFixed(2)} ms vs{" "}
                {meshData.istio_sidecar.p99_latency_ms.toFixed(2)} ms
              </span>
            </div>
            <div className="spec-pill">
              <span className="spec-k mono">RPC / POD LOAD</span>
              <span className="spec-v mono">{rpsPerPod.toLocaleString()} RPS</span>
            </div>
          </div>

          <div className="wb-section-head">
            <div>
              <div className="brand-eyebrow mono">{t.workbench.sectionEyebrow}</div>
              <h2 className="wb-section-title">{t.workbench.sectionTitle}</h2>
            </div>
            <div className="wb-rpc-inline">
              <label className="mono wb-rpc-lbl" htmlFor="rpc-slider">
                {t.controls.rpcLoadPerPod}: {rpsPerPod.toLocaleString()}
              </label>
              <input
                id="rpc-slider"
                type="range"
                min={100}
                max={15000}
                step={100}
                value={rpsPerPod}
                onChange={(e) => setRpsPerPod(Number(e.target.value))}
              />
            </div>
          </div>

          {/* Sentinel placed strictly below initial 900px fold so workbench-deep stays deferred at T=0 */}
          <div ref={deepSentinelRef} className="deep-workbench-host">
            {deepChunkArmed ? (
              <Suspense fallback={<StageSkeleton label={t.loadingModule} minHeight={520} />}>
                <DeepWorkbench
                  activeModule={activeDeepModule}
                  onSelectModule={setActiveDeepModule}
                  mode={mode}
                  onModeChange={setMode}
                  attackPps={attackPps}
                  floodActive={floodActive}
                  attackVector={attackVector}
                  nicSpeedGbps={nicSpeedGbps}
                  meshData={meshData}
                  xdpData={xdpData}
                  t={t}
                />
              </Suspense>
            ) : (
              <div className="workbench-deferred-card">
                <p className="mono">{t.workbench.scrollPrompt}</p>
                <div className="workbench-deferred-btns">
                  {DEEP_MODULES.map((mod) => (
                    <button
                      key={mod}
                      type="button"
                      className="mini-btn"
                      onClick={() => {
                        setActiveDeepModule(mod);
                        setDeepChunkArmed(true);
                      }}
                    >
                      {mod.toUpperCase()}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>
      </main>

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
              <kbd>1-5</kbd> {locale === "vi" ? "Mở Lab Kernel" : "Open Kernel Labs"}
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
              <kbd>Ctrl+Wheel</kbd> {locale === "vi" ? "Phóng to 3D" : "Zoom 3D Bench"}
            </span>
          </div>
        </aside>
      )}
      {docsOpen && (
        <Suspense fallback={null}>
          <ProjectDocsDrawer
            open={docsOpen}
            onClose={() => setDocsOpen(false)}
            locale={locale}
          />
        </Suspense>
      )}
    </div>
  );
};

export default App;
