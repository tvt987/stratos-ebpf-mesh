import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import type {
  AttackVector,
  MeshMode,
  NicSpeedGbps,
  XdpDdosResponse,
} from "../engines/datapathEngine";
import type { Locale, UiDictionary } from "../i18n";
import {
  ClinicalDaylightPMREM,
  ObsidianLabPMREM,
  ThermalAlertPMREM,
} from "../graphics/proceduralPmrem";
import {
  applyWorldBoxUvs,
  createBrushedMetalPbr,
  createCopperPcbPbr,
  createForgedCarbonPbr,
  createOpticalBreadboardPbr,
} from "../graphics/proceduralPbrFoundry";
import {
  createAirlockGateShockwaveMaterial,
  createBpfRingBufMaterial,
  createChamberBackdropMaterial,
  createPacketStreamBusMaterial,
  createSectionCutawayMaterial,
} from "../graphics/ebpfShaders";
import {
  StudioStageRuntime,
  dampFactor,
  type RenderTier,
} from "../graphics/studioStageRuntime";
import {
  HoverCalloutManager,
  type CalloutAnchor,
  type ProjectedCalloutPin,
} from "../graphics/spatialToolsOverlay";
import { createLivingKernelWorld } from "../graphics/livingKernelActors";
import {
  KERNEL_ACTIVITY_PHASES,
  computeKernelChoreographyFrame,
  createKernelDirectorState,
  getKernelPhaseSpec,
  selectKernelPhase,
  stepKernelDirector,
  toggleKernelAutoCycle,
  type KernelActivityPhaseId,
  type KernelDirectorState,
} from "../engines/kernelActivityDirector";
import {
  createEbpfAudioFoley,
  type EbpfAudioFoleyController,
} from "../engines/ebpfAudioFoley";
import {
  GUIDED_TOUR_STOPS,
  cancelGuidedTour,
  createGuidedTourState,
  evaluateGuidedTourPoseInto,
  getGuidedTourStop,
  jumpGuidedTourStop,
  startGuidedTour,
  stepGuidedTour,
  type GuidedTourState,
} from "../engines/ebpfGuidedTour";

export type CameraPreset = "hero" | "xdp_cutaway" | "sockmap_macro" | "top_down";
export type StudioLightingPreset = "obsidian" | "noon" | "dusk";
export type PickableHardwareId =
  | "nic_ring"
  | "xdp_prism"
  | "sockmap_bridge"
  | "legacy_labyrinth"
  | "pod_terminals"
  | "xdp_turret_console";

export interface KernelPipeline3DProps {
  mode: MeshMode;
  attackPpsMillions: number;
  floodActive: boolean;
  attackVector: AttackVector;
  nicSpeedGbps: NicSpeedGbps;
  xdpResult: XdpDdosResponse;
  p99Ms: number;
  cameraPreset: CameraPreset;
  lightingPreset: StudioLightingPreset;
  isPaused: boolean;
  docsOpen?: boolean;
  cameraResetSeq: number;
  zoomStepSeq: number;
  zoomStepDir: number;
  locale: Locale;
  t: UiDictionary;
  onPickHardware: (id: PickableHardwareId) => void;
  onTogglePause: () => void;
  onZoomStep: (dir: number) => void;
  onResetCamera: () => void;
  onFpsReport?: (fps: number, cpuMs: number, tier: RenderTier) => void;
  onActivityPhaseChange?: (phaseId: KernelActivityPhaseId, statusNote: string) => void;
}

const CAMERA_POSES: Record<
  CameraPreset,
  { pos: readonly [number, number, number]; look: readonly [number, number, number] }
> = {
  hero: { pos: [-0.2, 9.1, 21.8], look: [-0.15, 0.45, 0.0] },
  xdp_cutaway: { pos: [-8.0, 4.3, 8.6], look: [-4.6, 0.9, 0.1] },
  sockmap_macro: { pos: [2.2, 4.1, 9.6], look: [1.6, 0.55, 0.0] },
  top_down: { pos: [0.0, 22.8, 4.8], look: [0.0, 0.0, 0.0] },
};

interface PacketUnit {
  isAttack: boolean;
  progress: number;
  speed: number;
  laneZ: number;
  phase: number;
  deflected: boolean;
  deflectTime: number;
  pos: THREE.Vector3;
  vel: THREE.Vector3;
}

function buildRoundedRectShape(w: number, h: number, r: number): THREE.Shape {
  const hw = w * 0.5;
  const hh = h * 0.5;
  const s = new THREE.Shape();
  s.moveTo(-hw + r, -hh);
  s.lineTo(hw - r, -hh);
  s.quadraticCurveTo(hw, -hh, hw, -hh + r);
  s.lineTo(hw, hh - r);
  s.quadraticCurveTo(hw, hh, hw - r, hh);
  s.lineTo(-hw + r, hh);
  s.quadraticCurveTo(-hw, hh, -hw, hh - r);
  s.lineTo(-hw, -hh + r);
  s.quadraticCurveTo(-hw, -hh, -hw + r, -hh);
  return s;
}

function buildOctagonShape(radius: number): THREE.Shape {
  const s = new THREE.Shape();
  for (let i = 0; i < 8; i += 1) {
    const a = (i / 8) * Math.PI * 2 + Math.PI / 8;
    const x = Math.cos(a) * radius;
    const y = Math.sin(a) * radius;
    if (i === 0) s.moveTo(x, y);
    else s.lineTo(x, y);
  }
  s.closePath();
  return s;
}

function createContactShadowTexture(): THREE.DataTexture {
  const size = 128;
  const data = new Uint8Array(size * size * 4);
  for (let y = 0; y < size; y += 1) {
    const ny = (y / (size - 1)) * 2 - 1;
    for (let x = 0; x < size; x += 1) {
      const nx = (x / (size - 1)) * 2 - 1;
      const d = Math.hypot(nx * 0.88, ny * 1.15);
      const alpha = Math.max(0, 1 - d) ** 2.2 * 0.72;
      const idx = (y * size + x) * 4;
      data[idx] = 2;
      data[idx + 1] = 4;
      data[idx + 2] = 8;
      data[idx + 3] = Math.round(alpha * 255);
    }
  }
  const tex = new THREE.DataTexture(data, size, size, THREE.RGBAFormat, THREE.UnsignedByteType);
  tex.needsUpdate = true;
  return tex;
}

function buildDynamicAnchors(
  mode: MeshMode,
  attackPps: number,
  floodActive: boolean,
  nicSpeedGbps: NicSpeedGbps,
  xdpResult: XdpDdosResponse,
  p99Ms: number,
): Record<PickableHardwareId, CalloutAnchor> {
  const isEbpf = mode === "ebpf_sockmap";
  const xdpLayer = xdpResult.layers.find((l) => l.layer === "xdp_native");
  const iptLayer = xdpResult.layers.find((l) => l.layer === "iptables_raw");
  const podCpu = isEbpf
    ? (xdpLayer?.pod_cpu_saturation_pct ?? 0).toFixed(1)
    : (iptLayer?.pod_cpu_saturation_pct ?? 99).toFixed(1);

  return {
    nic_ring: {
      id: "nic_ring",
      worldPos: [-9.6, 2.3, 0],
      title: `${nicSpeedGbps}GbE QSFP-DD NIC`,
      subtitle: `DMA rx_ring | ${xdpResult.wire_rate_max_mpps.toFixed(1)} Mpps wire max`,
      badge: "DMA RING",
      accent: "cyan",
    },
    xdp_prism: {
      id: "xdp_prism",
      worldPos: [-4.2, 2.55, 0],
      title: isEbpf ? "XDP_DROP Deflector Prism" : "XDP Hook Bypassed",
      subtitle: isEbpf
        ? floodActive
          ? `Dropping ${attackPps.toFixed(1)}M PPS @ 14 ns/pkt (0 sk_buff)`
          : "Pre-sk_buff driver shield armed (14 ns/pkt)"
        : "Click to re-engage XDP_DROP before netfilter",
      badge: isEbpf ? "XDP ARMED" : "BYPASSED",
      accent: isEbpf ? "lime" : "crimson",
    },
    sockmap_bridge: {
      id: "sockmap_bridge",
      worldPos: [1.8, 2.95, 0],
      title: "eBPF Sockmap Fastpath",
      subtitle: isEbpf
        ? `sk_msg zero-copy bridge | P99 ${p99Ms.toFixed(2)} ms`
        : "Standby — click to bypass legacy sidecar",
      badge: isEbpf ? "O(1) ACTIVE" : "STANDBY",
      accent: isEbpf ? "copper" : "cyan",
    },
    legacy_labyrinth: {
      id: "legacy_labyrinth",
      worldPos: [1.8, 0.3, 1.8],
      title: "Legacy iptables + Envoy",
      subtitle: isEbpf
        ? "Sunken slowpath bypassed (0 TCP traversals)"
        : `6 copies / 8 ctx-sw | P99 ${p99Ms.toFixed(2)} ms`,
      badge: isEbpf ? "BYPASSED" : "CONGESTED",
      accent: isEbpf ? "violet" : "crimson",
    },
    pod_terminals: {
      id: "pod_terminals",
      worldPos: [8.9, 2.35, 0],
      title: "K8s Pod Socket Rack",
      subtitle: floodActive
        ? `Pod CPU Tax ${podCpu}% | ${isEbpf ? "100% legit" : iptLayer?.status ?? "COLLAPSED"}`
        : `Nominal RPC | P99 ${p99Ms.toFixed(2)} ms`,
      badge: isEbpf ? "PROTECTED" : "SATURATED",
      accent: isEbpf ? "lime" : "crimson",
    },
    xdp_turret_console: {
      id: "xdp_turret_console",
      worldPos: [-5.65, 1.55, 4.35],
      title: "XDP Optical Turrets & Verifier Console",
      subtitle: isEbpf
        ? "Dual articulated optical interceptors + BPF DAG console"
        : "Optical turrets in standby — click to re-arm XDP",
      badge: isEbpf ? "AUTO XDP" : "STANDBY",
      accent: "cyan",
    },
  };
}

export const KernelPipeline3D: React.FC<KernelPipeline3DProps> = ({
  mode,
  attackPpsMillions,
  floodActive,
  attackVector,
  nicSpeedGbps,
  xdpResult,
  p99Ms,
  cameraPreset,
  lightingPreset,
  isPaused,
  docsOpen = false,
  cameraResetSeq,
  zoomStepSeq,
  zoomStepDir,
  locale,
  t,
  onPickHardware,
  onTogglePause,
  onZoomStep,
  onResetCamera,
  onFpsReport,
  onActivityPhaseChange,
}) => {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const fpsBadgeRef = useRef<HTMLSpanElement | null>(null);
  const dropCounterRef = useRef<HTMLSpanElement | null>(null);
  const syncSceneRef = useRef<(() => void) | null>(null);
  const snapCameraRef = useRef<((preset: CameraPreset) => void) | null>(null);
  const applyZoomRef = useRef<((dir: number) => void) | null>(null);
  const resetOrbitRef = useRef<(() => void) | null>(null);
  const toggleTourRef = useRef<(() => void) | null>(null);
  const stepTourRef = useRef<((delta: -1 | 1) => void) | null>(null);
  const cancelTourRef = useRef<(() => void) | null>(null);
  const runtimeRef = useRef<StudioStageRuntime | null>(null);
  const audioFoleyRef = useRef<EbpfAudioFoleyController | null>(null);
  const prevModeRef = useRef<MeshMode>(mode);

  const [hoveredPin, setHoveredPin] = useState<ProjectedCalloutPin | null>(null);
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);
  const [activePhase, setActivePhase] = useState<KernelActivityPhaseId>("ebpf_verify");
  const [autoCycle, setAutoCycle] = useState<boolean>(true);
  const [tourActive, setTourActive] = useState<boolean>(false);
  const [tourStopIndex, setTourStopIndex] = useState<number>(0);
  const [soundEnabled, setSoundEnabled] = useState<boolean>(false);

  const directorStateRef = useRef<KernelDirectorState>(
    createKernelDirectorState("ebpf_verify", true),
  );
  const tourStateRef = useRef<GuidedTourState>(createGuidedTourState());
  const localeRef = useRef<Locale>(locale);
  const onActivityPhaseChangeRef = useRef(onActivityPhaseChange);
  localeRef.current = locale;
  onActivityPhaseChangeRef.current = onActivityPhaseChange;

  const handleSelectPhase = (phaseId: KernelActivityPhaseId) => {
    cancelTourRef.current?.();
    const nextState = selectKernelPhase(directorStateRef.current, phaseId);
    directorStateRef.current = nextState;
    setActivePhase(nextState.activePhase);
    setAutoCycle(nextState.autoCycle);
    audioFoleyRef.current?.triggerPhaseTransition(phaseId);
    const spec = getKernelPhaseSpec(phaseId);
    const statusText = locale === "vi" ? spec.statusVi : spec.statusEn;
    onActivityPhaseChange?.(phaseId, statusText);
    if (livePropsRef.current.isPaused) {
      runtimeRef.current?.renderImmediate();
    }
  };

  const handleToggleAutoCycle = () => {
    const nextState = toggleKernelAutoCycle(directorStateRef.current);
    directorStateRef.current = nextState;
    setAutoCycle(nextState.autoCycle);
  };

  const handleToggleTour = () => {
    toggleTourRef.current?.();
  };

  const handleToggleSound = () => {
    const next = audioFoleyRef.current?.toggle() ?? false;
    setSoundEnabled(next);
    if (next) {
      audioFoleyRef.current?.updatePipelineLoad({
        floodActive: livePropsRef.current.floodActive,
        isEbpfMode: livePropsRef.current.mode === "ebpf_sockmap",
        attackPpsMillions: livePropsRef.current.attackPpsMillions,
        activePhase: directorStateRef.current.activePhase,
      });
    }
  };

  const hoveredIdRef = useRef<PickableHardwareId | null>(null);
  const anchorsRef = useRef<Record<PickableHardwareId, CalloutAnchor>>(
    buildDynamicAnchors(mode, attackPpsMillions, floodActive, nicSpeedGbps, xdpResult, p99Ms),
  );
  const livePropsRef = useRef({
    mode,
    attackPpsMillions,
    floodActive,
    attackVector,
    nicSpeedGbps,
    cameraPreset,
    lightingPreset,
    isPaused,
    p99Ms,
  });

  useEffect(() => {
    livePropsRef.current = {
      mode,
      attackPpsMillions,
      floodActive,
      attackVector,
      nicSpeedGbps,
      cameraPreset,
      lightingPreset,
      isPaused,
      p99Ms,
    };
    anchorsRef.current = buildDynamicAnchors(
      mode,
      attackPpsMillions,
      floodActive,
      nicSpeedGbps,
      xdpResult,
      p99Ms,
    );
    runtimeRef.current?.setPaused(isPaused);
    audioFoleyRef.current?.setScenePaused(isPaused);
    audioFoleyRef.current?.updatePipelineLoad({
      floodActive,
      isEbpfMode: mode === "ebpf_sockmap",
      attackPpsMillions,
      activePhase: directorStateRef.current.activePhase,
    });
    if (prevModeRef.current !== mode) {
      prevModeRef.current = mode;
      if (mode === "ebpf_sockmap") {
        audioFoleyRef.current?.triggerSockmapGlide(1.25);
      } else {
        audioFoleyRef.current?.triggerXdpDropTick(0.8, false);
      }
    }
    syncSceneRef.current?.();
  }, [
    mode,
    attackPpsMillions,
    floodActive,
    attackVector,
    nicSpeedGbps,
    xdpResult,
    p99Ms,
    cameraPreset,
    lightingPreset,
    isPaused,
  ]);

  useEffect(() => {
    audioFoleyRef.current?.setDocsOpen(docsOpen);
  }, [docsOpen]);

  useEffect(() => {
    snapCameraRef.current?.(cameraPreset);
  }, [cameraPreset]);

  useEffect(() => {
    if (cameraResetSeq > 0) {
      resetOrbitRef.current?.();
    }
  }, [cameraResetSeq]);

  useEffect(() => {
    if (zoomStepSeq > 0 && zoomStepDir !== 0) {
      applyZoomRef.current?.(zoomStepDir);
    }
  }, [zoomStepSeq, zoomStepDir]);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, 16 / 10, 0.2, 160);
    camera.position.set(...CAMERA_POSES.hero.pos);
    const currentLook = new THREE.Vector3(...CAMERA_POSES.hero.look);
    camera.lookAt(currentLook);

    let runtime: StudioStageRuntime;
    try {
      runtime = new StudioStageRuntime({
        container,
        scene,
        camera,
        hasRaycast: true,
        swiftshaderMinFrameIntervalMs: 145,
        swiftshaderMaxDpr: 1.0,
        onFrameMetrics: (clampedFps, cpuMs, tier) => {
          const suffix = tier === "balanced-swiftshader" ? "SW" : "GPU";
          const label = `${clampedFps} FPS · ${cpuMs.toFixed(1)}ms | ${suffix}`;
          if (fpsBadgeRef.current && fpsBadgeRef.current.textContent !== label) {
            fpsBadgeRef.current.textContent = label;
          }
          onFpsReport?.(clampedFps, cpuMs, tier);
        },
      });
    } catch {
      setWebglUnavailable(true);
      return;
    }
    runtimeRef.current = runtime;

    // Wave 19G: Opt-in procedural Web Audio controller (muted by default -> 0 AudioContext until click!)
    const audioFoley = createEbpfAudioFoley();
    audioFoleyRef.current = audioFoley;

    // Wave 19G: Lazy discrete-GPU-only bloom (0 bytes fetched on SwiftShader & integrated GPUs)
    void runtime.enableLazyDiscreteBloom({ strength: 0.2, radius: 0.32, threshold: 0.9 });

    const isSw = runtime.renderTier === "balanced-swiftshader";
    const texSize: 256 | 512 = isSw ? 256 : 512;
    const registry = runtime.registry;

    // 1. Pre-baked PMREM IBL rigs (dirty-checked, zero per-frame cubemap rebuilds)
    const obsidianPmrem = new ObsidianLabPMREM(runtime.renderer);
    const noonPmrem = new ClinicalDaylightPMREM(runtime.renderer);
    const duskPmrem = new ThermalAlertPMREM(runtime.renderer);
    registry.trackMany([obsidianPmrem, noonPmrem, duskPmrem]);

    // 2. Lighting Rig: ZERO PointLights! Directional Key (shadow caster) + Rim + Hemisphere
    const keyLight = new THREE.DirectionalLight(0xe8f4ff, 2.65);
    keyLight.position.set(10, 18, 13);
    keyLight.castShadow = true;
    const shadowSize = Math.min(1024, runtime.tierProfile.shadowMapSize);
    keyLight.shadow.mapSize.set(shadowSize, shadowSize);
    keyLight.shadow.camera.near = 2;
    keyLight.shadow.camera.far = 48;
    keyLight.shadow.camera.left = -16;
    keyLight.shadow.camera.right = 16;
    keyLight.shadow.camera.top = 12;
    keyLight.shadow.camera.bottom = -12;
    keyLight.shadow.bias = -0.0005;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0xf59e0b, 1.35);
    rimLight.position.set(-14, 9, -12);
    scene.add(rimLight);

    const hemiLight = new THREE.HemisphereLight(0x8bbde0, 0x182232, 0.9);
    scene.add(hemiLight);

    // 3. Seven Procedural PBR Texture Stacks (29 unique GPU textures, normalStrength <= 0.65)
    const copperPcbPbr = createCopperPcbPbr({
      size: texSize,
      solderMask: "obsidian",
      repeatX: 3,
      repeatY: 2,
      normalStrength: 0.6,
      registry,
    });
    const titaniumPbr = createBrushedMetalPbr({
      size: texSize,
      preset: "brushed-titanium",
      repeatX: 2,
      repeatY: 2,
      normalStrength: 0.55,
      registry,
    });
    const obsidianMetalPbr = createBrushedMetalPbr({
      size: texSize,
      preset: "anodized-obsidian",
      repeatX: 2,
      repeatY: 2,
      normalStrength: 0.55,
      registry,
    });
    const copperBronzePbr = createBrushedMetalPbr({
      size: texSize,
      preset: "fluted-bronze",
      flutedRibs: 16,
      repeatX: 2,
      repeatY: 1,
      normalStrength: 0.6,
      registry,
    });
    const goldPbr = createBrushedMetalPbr({
      size: texSize,
      preset: "champagne-gold",
      repeatX: 2,
      repeatY: 2,
      normalStrength: 0.5,
      registry,
    });
    const carbonPbr = createForgedCarbonPbr({
      size: texSize,
      pattern: "twill",
      repeatX: 2,
      repeatY: 2,
      normalStrength: 0.55,
      registry,
    });
    const breadboardPbr = createOpticalBreadboardPbr({
      size: texSize,
      holesPerTile: 8,
      repeatX: 5,
      repeatY: 2.5,
      normalStrength: 0.58,
      registry,
    });

    const normalScaleCap = new THREE.Vector2(0.24, 0.24);

    const pcbMat = new THREE.MeshStandardMaterial({
      map: copperPcbPbr.map,
      normalMap: copperPcbPbr.normalMap,
      normalScale: normalScaleCap,
      roughnessMap: copperPcbPbr.roughnessMap,
      metalnessMap: copperPcbPbr.metalnessMap,
      emissive: new THREE.Color(0x84cc16),
      emissiveMap: copperPcbPbr.emissiveMap,
      emissiveIntensity: 0.42,
      roughness: 0.42,
      metalness: 0.55,
    });

    const titaniumMat = new THREE.MeshStandardMaterial({
      map: titaniumPbr.map,
      normalMap: titaniumPbr.normalMap,
      normalScale: normalScaleCap,
      roughnessMap: titaniumPbr.roughnessMap,
      metalnessMap: titaniumPbr.metalnessMap,
      roughness: 0.28,
      metalness: 0.88,
    });

    const obsidianMat = new THREE.MeshStandardMaterial({
      map: obsidianMetalPbr.map,
      normalMap: obsidianMetalPbr.normalMap,
      normalScale: normalScaleCap,
      roughnessMap: obsidianMetalPbr.roughnessMap,
      metalnessMap: obsidianMetalPbr.metalnessMap,
      roughness: 0.36,
      metalness: 0.78,
    });

    const copperMat = new THREE.MeshStandardMaterial({
      map: copperBronzePbr.map,
      normalMap: copperBronzePbr.normalMap,
      normalScale: normalScaleCap,
      roughnessMap: copperBronzePbr.roughnessMap,
      metalnessMap: copperBronzePbr.metalnessMap,
      roughness: 0.24,
      metalness: 0.92,
    });

    const goldMat = new THREE.MeshStandardMaterial({
      map: goldPbr.map,
      normalMap: goldPbr.normalMap,
      normalScale: normalScaleCap,
      roughnessMap: goldPbr.roughnessMap,
      metalnessMap: goldPbr.metalnessMap,
      roughness: 0.2,
      metalness: 0.95,
    });

    const carbonMat = new THREE.MeshStandardMaterial({
      map: carbonPbr.map,
      normalMap: carbonPbr.normalMap,
      normalScale: normalScaleCap,
      roughnessMap: carbonPbr.roughnessMap,
      metalnessMap: carbonPbr.metalnessMap,
      roughness: 0.34,
      metalness: 0.48,
    });

    const breadboardMat = new THREE.MeshStandardMaterial({
      map: breadboardPbr.map,
      normalMap: breadboardPbr.normalMap,
      normalScale: normalScaleCap,
      roughnessMap: breadboardPbr.roughnessMap,
      metalnessMap: breadboardPbr.metalnessMap,
      roughness: 0.4,
      metalness: 0.72,
    });

    // 4. Five Custom GLSL Shaders
    const chamberMat = createChamberBackdropMaterial();
    const xdpPrismShaderMat = createAirlockGateShockwaveMaterial();
    const sockmapBeamMat = createPacketStreamBusMaterial({ speed: 1.8, direction: 1.0, mode: 0.0, intensity: 1.15 });
    const nicFiberBeamMat = createPacketStreamBusMaterial({ speed: 2.1, direction: 1.0, mode: 0.0, intensity: 1.05 });
    const sidecarSpiralBeamMat = createPacketStreamBusMaterial({ speed: 0.85, direction: 1.0, mode: 2.0, intensity: 0.9 });
    const cutawayTrenchMat = createSectionCutawayMaterial({
      baseColorHex: "#151d2b",
      pocheColorHex: "#0b111a",
      rimColorHex: "#d9822b",
      cutHeight: 0.55,
      cutEnabled: false,
    });
    const bpfRingBufMat = createBpfRingBufMaterial();
    const nicRingBufMat = createBpfRingBufMaterial();

    // 5. Architectural Silicon Lab Backdrop Dome & Contact-Grounded Benchtop
    const chamberDome = new THREE.Mesh(new THREE.SphereGeometry(68, 32, 20), chamberMat);
    scene.add(chamberDome);

    const benchSurfaceMat = new THREE.MeshStandardMaterial({
      color: 0x0b1019,
      roughness: 0.72,
      metalness: 0.24,
    });
    const benchSurface = new THREE.Mesh(new THREE.PlaneGeometry(88, 56), benchSurfaceMat);
    benchSurface.rotation.x = -Math.PI / 2;
    benchSurface.position.y = -2.28;
    benchSurface.receiveShadow = true;
    scene.add(benchSurface);

    const backWall = new THREE.Mesh(new THREE.BoxGeometry(36, 11, 0.4), obsidianMat);
    backWall.position.set(0, 3.0, -9.8);
    backWall.receiveShadow = true;
    scene.add(backWall);

    const ribGeo = new THREE.BoxGeometry(0.18, 9.8, 0.25);
    const ribInst = new THREE.InstancedMesh(ribGeo, carbonMat, 24);
    const tmpObj = new THREE.Object3D();
    for (let i = 0; i < 24; i += 1) {
      tmpObj.position.set(-15.5 + i * 1.35, 3.0, -9.52);
      tmpObj.rotation.set(0, 0, 0);
      tmpObj.scale.set(1, 1, 1);
      tmpObj.updateMatrix();
      ribInst.setMatrixAt(i, tmpObj.matrix);
    }
    ribInst.instanceMatrix.needsUpdate = true;
    scene.add(ribInst);

    const contactShadowTex = registry.track(createContactShadowTexture());
    const contactShadow = new THREE.Mesh(
      new THREE.PlaneGeometry(29.0, 14.5),
      new THREE.MeshBasicMaterial({
        map: contactShadowTex,
        transparent: true,
        depthWrite: false,
      }),
    );
    contactShadow.rotation.x = -Math.PI / 2;
    contactShadow.position.y = -2.26;
    scene.add(contactShadow);

    const clickableTargets: THREE.Object3D[] = [];
    const tagPickable = (obj: THREE.Object3D, id: PickableHardwareId) => {
      obj.userData.hardwareId = id;
      clickableTargets.push(obj);
    };

    // 6. Machined Optical Breadboard Plinth + 4 Lathe Isolation Feet
    const plinthShape = buildRoundedRectShape(24.6, 11.0, 0.65);
    const plinthGeo = new THREE.ExtrudeGeometry(plinthShape, {
      depth: 0.68,
      bevelEnabled: true,
      bevelThickness: 0.12,
      bevelSize: 0.12,
      bevelSegments: 3,
    });
    plinthGeo.rotateX(Math.PI / 2);
    applyWorldBoxUvs(plinthGeo, 3.2);
    const plinthMesh = new THREE.Mesh(plinthGeo, breadboardMat);
    plinthMesh.position.set(0, -1.12, 0);
    plinthMesh.castShadow = true;
    plinthMesh.receiveShadow = true;
    scene.add(plinthMesh);

    const footProfile = [
      new THREE.Vector2(0.0, 0.0),
      new THREE.Vector2(0.76, 0.0),
      new THREE.Vector2(0.72, 0.18),
      new THREE.Vector2(0.54, 0.28),
      new THREE.Vector2(0.58, 0.56),
      new THREE.Vector2(0.46, 0.72),
      new THREE.Vector2(0.62, 0.92),
      new THREE.Vector2(0.0, 0.92),
    ];
    const footGeo = new THREE.LatheGeometry(footProfile, 48);
    const feetInst = new THREE.InstancedMesh(footGeo, titaniumMat, 4);
    const footPositions: Array<[number, number]> = [
      [-10.6, -4.2],
      [10.6, -4.2],
      [-10.6, 4.2],
      [10.6, 4.2],
    ];
    footPositions.forEach(([fx, fz], idx) => {
      tmpObj.position.set(fx, -2.26, fz);
      tmpObj.rotation.set(0, 0, 0);
      tmpObj.scale.set(1, 1, 1);
      tmpObj.updateMatrix();
      feetInst.setMatrixAt(idx, tmpObj.matrix);
    });
    feetInst.instanceMatrix.needsUpdate = true;
    feetInst.castShadow = true;
    scene.add(feetInst);

    // 7. Multilayer 400GbE Copper PCB Deck (Cutaway Recessed Cavity for Sunken Legacy Labyrinth)
    const addPcbSlab = (w: number, h: number, d: number, x: number, y: number, z: number) => {
      const g = new THREE.BoxGeometry(w, h, d);
      applyWorldBoxUvs(g, 5.4);
      const m = new THREE.Mesh(g, pcbMat);
      m.position.set(x, y, z);
      m.castShadow = true;
      m.receiveShadow = true;
      scene.add(m);
      return m;
    };
    addPcbSlab(9.6, 0.34, 9.6, -6.8, -0.92, 0.0);
    addPcbSlab(5.8, 0.34, 9.6, 8.7, -0.92, 0.0);
    addPcbSlab(7.8, 0.34, 2.25, 1.9, -0.92, -3.675);
    addPcbSlab(7.8, 0.34, 2.25, 1.9, -0.92, 3.675);

    const trimRailGeoLong = new THREE.BoxGeometry(23.4, 0.14, 0.18);
    const trimFront = new THREE.Mesh(trimRailGeoLong, copperMat);
    trimFront.position.set(0, -0.78, 4.86);
    scene.add(trimFront);
    const trimBack = new THREE.Mesh(trimRailGeoLong, copperMat);
    trimBack.position.set(0, -0.78, -4.86);
    scene.add(trimBack);

    const trenchFloor = new THREE.Mesh(new THREE.BoxGeometry(7.8, 0.16, 5.1), cutawayTrenchMat);
    trenchFloor.position.set(1.9, -1.32, 0);
    trenchFloor.receiveShadow = true;
    tagPickable(trenchFloor, "legacy_labyrinth");
    scene.add(trenchFloor);

    const trenchWallBack = new THREE.Mesh(new THREE.BoxGeometry(7.8, 0.56, 0.16), cutawayTrenchMat);
    trenchWallBack.position.set(1.9, -1.04, -2.55);
    scene.add(trenchWallBack);

    const trenchWallFront = new THREE.Mesh(new THREE.BoxGeometry(7.8, 0.56, 0.16), cutawayTrenchMat);
    trenchWallFront.position.set(1.9, -1.04, 2.55);
    scene.add(trenchWallFront);

    const trenchWallLeft = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.56, 5.1), cutawayTrenchMat);
    trenchWallLeft.position.set(-2.0, -1.04, 0);
    scene.add(trenchWallLeft);

    const trenchWallRight = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.56, 5.1), cutawayTrenchMat);
    trenchWallRight.position.set(5.8, -1.04, 0);
    scene.add(trenchWallRight);

    const boltGeo = new THREE.CylinderGeometry(0.16, 0.16, 0.16, 6);
    const boltInst = new THREE.InstancedMesh(boltGeo, goldMat, 16);
    for (let i = 0; i < 8; i += 1) {
      const bx = -10.8 + i * 3.08;
      tmpObj.position.set(bx, -0.7, -4.45);
      tmpObj.rotation.set(0, 0.3, 0);
      tmpObj.scale.set(1, 1, 1);
      tmpObj.updateMatrix();
      boltInst.setMatrixAt(i * 2, tmpObj.matrix);

      tmpObj.position.set(bx, -0.7, 4.45);
      tmpObj.updateMatrix();
      boltInst.setMatrixAt(i * 2 + 1, tmpObj.matrix);
    }
    boltInst.instanceMatrix.needsUpdate = true;
    scene.add(boltInst);

    const smdGeo = new THREE.BoxGeometry(0.26, 0.14, 0.14);
    const smdInst = new THREE.InstancedMesh(smdGeo, copperMat, 48);
    for (let i = 0; i < 24; i += 1) {
      const sx = -10.5 + (i % 12) * 1.9;
      const sz = i < 12 ? -3.45 : 3.45;
      tmpObj.position.set(sx, -0.68, sz);
      tmpObj.rotation.set(0, 0, 0);
      tmpObj.scale.set(1, 1, 1);
      tmpObj.updateMatrix();
      smdInst.setMatrixAt(i * 2, tmpObj.matrix);

      tmpObj.position.set(sx + 0.45, -0.68, sz + (i < 12 ? -0.45 : 0.45));
      tmpObj.updateMatrix();
      smdInst.setMatrixAt(i * 2 + 1, tmpObj.matrix);
    }
    smdInst.instanceMatrix.needsUpdate = true;
    scene.add(smdInst);

    // STAGE 1 (X = -9.4): Dual-Port 400GbE QSFP-DD Fiber Switch NIC Cage + DMA RX-Ring
    const nicGroup = new THREE.Group();
    nicGroup.position.set(-9.4, -0.74, 0);
    scene.add(nicGroup);

    const nicBaseShape = buildRoundedRectShape(3.9, 6.2, 0.32);
    const nicBaseGeo = new THREE.ExtrudeGeometry(nicBaseShape, {
      depth: 1.55,
      bevelEnabled: true,
      bevelThickness: 0.1,
      bevelSize: 0.1,
      bevelSegments: 3,
    });
    nicBaseGeo.rotateX(Math.PI / 2);
    applyWorldBoxUvs(nicBaseGeo, 2.2);
    const nicChassis = new THREE.Mesh(nicBaseGeo, obsidianMat);
    nicChassis.position.set(0, 1.55, 0);
    nicChassis.castShadow = true;
    nicChassis.receiveShadow = true;
    tagPickable(nicChassis, "nic_ring");
    nicGroup.add(nicChassis);

    const heatsinkPlate = new THREE.Mesh(new THREE.BoxGeometry(3.5, 0.18, 5.5), titaniumMat);
    heatsinkPlate.position.set(0, 1.72, 0);
    heatsinkPlate.castShadow = true;
    tagPickable(heatsinkPlate, "nic_ring");
    nicGroup.add(heatsinkPlate);

    const finGeo = new THREE.BoxGeometry(3.25, 0.52, 0.09);
    const finInst = new THREE.InstancedMesh(finGeo, titaniumMat, 18);
    for (let i = 0; i < 18; i += 1) {
      tmpObj.position.set(0, 2.04, -2.55 + i * 0.3);
      tmpObj.rotation.set(0, 0, 0);
      tmpObj.scale.set(1, 1, 1);
      tmpObj.updateMatrix();
      finInst.setMatrixAt(i, tmpObj.matrix);
    }
    finInst.instanceMatrix.needsUpdate = true;
    finInst.castShadow = true;
    nicGroup.add(finInst);

    for (const zSign of [-1, 1]) {
      const hpCurve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(-1.3, 1.78, zSign * 2.15),
        new THREE.Vector3(0.0, 2.38, zSign * 1.9),
        new THREE.Vector3(1.5, 1.78, zSign * 1.45),
        new THREE.Vector3(2.2, 0.35, zSign * 1.35),
      ]);
      const hpMesh = new THREE.Mesh(new THREE.TubeGeometry(hpCurve, 44, 0.1, 16, false), copperMat);
      hpMesh.castShadow = true;
      nicGroup.add(hpMesh);
    }

    const cageGeo = new THREE.BoxGeometry(1.15, 0.72, 1.55);
    const latchGeo = new THREE.BoxGeometry(0.28, 0.16, 1.25);
    for (const zPos of [-1.45, 1.45]) {
      const cage = new THREE.Mesh(cageGeo, titaniumMat);
      cage.position.set(-2.15, 0.92, zPos);
      cage.castShadow = true;
      tagPickable(cage, "nic_ring");
      nicGroup.add(cage);

      const latch = new THREE.Mesh(latchGeo, goldMat);
      latch.position.set(-2.78, 0.72, zPos);
      nicGroup.add(latch);

      for (const laneOffset of [-0.32, 0.32]) {
        const fiberCurve = new THREE.CatmullRomCurve3([
          new THREE.Vector3(-5.2, 0.42, zPos + laneOffset * 1.5),
          new THREE.Vector3(-3.8, 0.78, zPos + laneOffset * 1.2),
          new THREE.Vector3(-2.65, 0.92, zPos + laneOffset),
        ]);
        const fiber = new THREE.Mesh(
          new THREE.TubeGeometry(fiberCurve, 44, 0.085, 14, false),
          nicFiberBeamMat,
        );
        nicGroup.add(fiber);
      }
    }

    const dmaRingProfile = [
      new THREE.Vector2(1.02, -0.22),
      new THREE.Vector2(1.38, -0.22),
      new THREE.Vector2(1.44, -0.1),
      new THREE.Vector2(1.44, 0.1),
      new THREE.Vector2(1.38, 0.22),
      new THREE.Vector2(1.02, 0.22),
      new THREE.Vector2(0.96, 0.12),
      new THREE.Vector2(0.96, -0.12),
      new THREE.Vector2(1.02, -0.22),
    ];
    const dmaRingGeo = new THREE.LatheGeometry(dmaRingProfile, 64);
    dmaRingGeo.rotateZ(Math.PI / 2);
    const dmaRingCollar = new THREE.Mesh(dmaRingGeo, copperMat);
    dmaRingCollar.position.set(2.25, 1.35, 0);
    dmaRingCollar.castShadow = true;
    tagPickable(dmaRingCollar, "nic_ring");
    nicGroup.add(dmaRingCollar);

    const dmaHoloDisc = new THREE.Mesh(new THREE.PlaneGeometry(2.15, 2.15), nicRingBufMat);
    dmaHoloDisc.rotation.y = Math.PI / 2;
    dmaHoloDisc.position.set(2.42, 1.35, 0);
    nicGroup.add(dmaHoloDisc);

    // STAGE 2 (X = -4.35): Angled Emerald XDP_DROP Deflector Prism
    const xdpGroup = new THREE.Group();
    xdpGroup.position.set(-4.35, -0.74, 0);
    xdpGroup.rotation.y = 0.36;
    scene.add(xdpGroup);

    const xdpFlange = new THREE.Mesh(new THREE.BoxGeometry(0.95, 0.28, 5.9), titaniumMat);
    xdpFlange.position.set(0, 0.14, 0);
    xdpFlange.castShadow = true;
    xdpFlange.receiveShadow = true;
    tagPickable(xdpFlange, "xdp_prism");
    xdpGroup.add(xdpFlange);

    for (const zSign of [-1, 1]) {
      const stanchion = new THREE.Mesh(new THREE.BoxGeometry(0.54, 3.1, 0.54), carbonMat);
      stanchion.position.set(0, 1.72, zSign * 2.55);
      stanchion.castShadow = true;
      tagPickable(stanchion, "xdp_prism");
      xdpGroup.add(stanchion);

      const clampCap = new THREE.Mesh(new THREE.BoxGeometry(0.68, 0.24, 0.68), copperMat);
      clampCap.position.set(0, 3.3, zSign * 2.55);
      xdpGroup.add(clampCap);
    }

    const xdpTopBeam = new THREE.Mesh(new THREE.BoxGeometry(0.46, 0.32, 5.65), titaniumMat);
    xdpTopBeam.position.set(0, 3.3, 0);
    xdpTopBeam.castShadow = true;
    tagPickable(xdpTopBeam, "xdp_prism");
    xdpGroup.add(xdpTopBeam);

    const prismShape = buildOctagonShape(2.15);
    const prismGeo = new THREE.ExtrudeGeometry(prismShape, {
      depth: 0.28,
      bevelEnabled: true,
      bevelThickness: 0.08,
      bevelSize: 0.08,
      bevelSegments: 2,
    });
    prismGeo.center();
    prismGeo.rotateY(Math.PI / 2);
    const xdpPrismMesh = new THREE.Mesh(prismGeo, xdpPrismShaderMat);
    xdpPrismMesh.position.set(0, 1.85, 0);
    xdpPrismMesh.scale.set(1.0, 0.82, 1.08);
    tagPickable(xdpPrismMesh, "xdp_prism");
    xdpGroup.add(xdpPrismMesh);

    const dropBasin = new THREE.Mesh(new THREE.BoxGeometry(1.4, 0.24, 5.4), obsidianMat);
    dropBasin.position.set(-1.15, 0.1, 0);
    dropBasin.receiveShadow = true;
    xdpGroup.add(dropBasin);

    const dropFinGeo = new THREE.BoxGeometry(1.18, 0.28, 0.09);
    const dropFinInst = new THREE.InstancedMesh(dropFinGeo, copperMat, 12);
    for (let i = 0; i < 12; i += 1) {
      tmpObj.position.set(-1.15, 0.28, -2.2 + i * 0.4);
      tmpObj.rotation.set(0, 0, 0);
      tmpObj.scale.set(1, 1, 1);
      tmpObj.updateMatrix();
      dropFinInst.setMatrixAt(i, tmpObj.matrix);
    }
    dropFinInst.instanceMatrix.needsUpdate = true;
    xdpGroup.add(dropFinInst);

    // STAGE 3A: Elevated Machined Copper eBPF Sockmap Bridge + BPF Map Silicon Die
    const sockmapGroup = new THREE.Group();
    scene.add(sockmapGroup);

    const pierPositions: Array<[number, number]> = [
      [-1.85, -2.85],
      [-1.85, 2.85],
      [5.75, -2.85],
      [5.75, 2.85],
    ];
    for (const [px, pz] of pierPositions) {
      const pier = new THREE.Mesh(new THREE.BoxGeometry(0.62, 2.35, 0.62), titaniumMat);
      pier.position.set(px, 0.42, pz);
      pier.castShadow = true;
      tagPickable(pier, "sockmap_bridge");
      sockmapGroup.add(pier);

      const flange = new THREE.Mesh(new THREE.BoxGeometry(0.88, 0.2, 0.88), copperMat);
      flange.position.set(px, -0.66, pz);
      sockmapGroup.add(flange);
    }

    for (const zPos of [-1.85, 1.85]) {
      const rail = new THREE.Mesh(new THREE.BoxGeometry(8.6, 0.26, 0.34), copperMat);
      rail.position.set(1.95, 1.56, zPos);
      rail.castShadow = true;
      tagPickable(rail, "sockmap_bridge");
      sockmapGroup.add(rail);
    }
    const bridgeDeck = new THREE.Mesh(new THREE.BoxGeometry(8.2, 0.14, 3.3), carbonMat);
    bridgeDeck.position.set(1.95, 1.46, 0);
    bridgeDeck.castShadow = true;
    bridgeDeck.receiveShadow = true;
    tagPickable(bridgeDeck, "sockmap_bridge");
    sockmapGroup.add(bridgeDeck);

    for (const zLane of [-1.15, 0, 1.15]) {
      const busCurve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(-7.0, 0.62, zLane),
        new THREE.Vector3(-3.0, 1.42, zLane),
        new THREE.Vector3(1.95, 1.72, zLane),
        new THREE.Vector3(6.2, 1.48, zLane),
        new THREE.Vector3(7.55, 0.95, zLane),
      ]);
      const conduit = new THREE.Mesh(
        new THREE.TubeGeometry(busCurve, 84, 0.125, 18, false),
        sockmapBeamMat,
      );
      tagPickable(conduit, "sockmap_bridge");
      sockmapGroup.add(conduit);
    }

    const bpfDieGroup = new THREE.Group();
    bpfDieGroup.position.set(1.95, 1.58, 0);
    sockmapGroup.add(bpfDieGroup);

    const dieSubstrate = new THREE.Mesh(new THREE.BoxGeometry(2.4, 0.24, 2.4), obsidianMat);
    dieSubstrate.position.y = 0.12;
    dieSubstrate.castShadow = true;
    tagPickable(dieSubstrate, "sockmap_bridge");
    bpfDieGroup.add(dieSubstrate);

    const dieSpreader = new THREE.Mesh(new THREE.BoxGeometry(1.75, 0.18, 1.75), goldMat);
    dieSpreader.position.y = 0.32;
    dieSpreader.castShadow = true;
    tagPickable(dieSpreader, "sockmap_bridge");
    bpfDieGroup.add(dieSpreader);

    const bpfHoloDisc = new THREE.Mesh(new THREE.PlaneGeometry(2.35, 2.35), bpfRingBufMat);
    bpfHoloDisc.rotation.x = -Math.PI / 2;
    bpfHoloDisc.position.y = 0.56;
    bpfDieGroup.add(bpfHoloDisc);

    // STAGE 3B: Sunken Legacy iptables & Istio Sidecar Spiral Labyrinth
    const legacyGroup = new THREE.Group();
    scene.add(legacyGroup);

    const baffleMat = new THREE.MeshStandardMaterial({
      color: 0x3b245e,
      emissive: 0x7c3aed,
      emissiveIntensity: 0.22,
      roughness: 0.35,
      metalness: 0.58,
    });
    const baffleGeo = new THREE.BoxGeometry(0.18, 0.92, 2.25);
    const baffleInst = new THREE.InstancedMesh(baffleGeo, baffleMat, 6);
    for (let i = 0; i < 6; i += 1) {
      const bx = -1.15 + i * 0.72;
      const bz = i % 2 === 0 ? -0.95 : 0.95;
      tmpObj.position.set(bx, -0.78, bz);
      tmpObj.rotation.set(0, 0, 0);
      tmpObj.scale.set(1, 1, 1);
      tmpObj.updateMatrix();
      baffleInst.setMatrixAt(i, tmpObj.matrix);
    }
    baffleInst.instanceMatrix.needsUpdate = true;
    tagPickable(baffleInst, "legacy_labyrinth");
    legacyGroup.add(baffleInst);

    const envoyProfile = [
      new THREE.Vector2(0.0, 0.0),
      new THREE.Vector2(0.62, 0.0),
      new THREE.Vector2(0.68, 0.14),
      new THREE.Vector2(0.56, 0.28),
      new THREE.Vector2(0.68, 0.42),
      new THREE.Vector2(0.56, 0.56),
      new THREE.Vector2(0.68, 0.7),
      new THREE.Vector2(0.58, 0.94),
      new THREE.Vector2(0.46, 1.05),
      new THREE.Vector2(0.0, 1.05),
    ];
    const envoyGeo = new THREE.LatheGeometry(envoyProfile, 64);
    const envoyMat = new THREE.MeshStandardMaterial({
      color: 0x261a3b,
      emissive: 0x8b5cf6,
      emissiveIntensity: 0.24,
      roughness: 0.3,
      metalness: 0.72,
    });
    const envoyCanisters: THREE.Mesh[] = [];
    for (const zSide of [-1.25, 1.25]) {
      const can = new THREE.Mesh(envoyGeo, envoyMat);
      can.position.set(4.15, -1.24, zSide);
      can.castShadow = true;
      tagPickable(can, "legacy_labyrinth");
      legacyGroup.add(can);
      envoyCanisters.push(can);
    }

    const spiralPts: THREE.Vector3[] = [];
    for (let i = 0; i <= 48; i += 1) {
      const u = i / 48;
      const x = -1.75 + u * 7.3;
      const turns = u * Math.PI * 5.0;
      const z = Math.sin(turns) * 1.48;
      const y = -0.68 + Math.cos(turns) * 0.28 + Math.sin(u * Math.PI) * 0.34;
      spiralPts.push(new THREE.Vector3(x, y, z));
    }
    const spiralCurve = new THREE.CatmullRomCurve3(spiralPts);
    const spiralMesh = new THREE.Mesh(
      new THREE.TubeGeometry(spiralCurve, 128, 0.1, 18, false),
      sidecarSpiralBeamMat,
    );
    tagPickable(spiralMesh, "legacy_labyrinth");
    legacyGroup.add(spiralMesh);

    // STAGE 4 (X = +8.85): Brushed-Steel K8s Pod Socket Terminal Rack (2x3)
    const podGroup = new THREE.Group();
    podGroup.position.set(8.85, -0.74, 0);
    scene.add(podGroup);

    const rackManifold = new THREE.Mesh(new THREE.BoxGeometry(4.4, 0.34, 8.2), titaniumMat);
    rackManifold.position.set(0, 0.17, 0);
    rackManifold.castShadow = true;
    rackManifold.receiveShadow = true;
    tagPickable(rackManifold, "pod_terminals");
    podGroup.add(rackManifold);

    const busbarSpine = new THREE.Mesh(new THREE.BoxGeometry(0.28, 2.65, 7.6), copperMat);
    busbarSpine.position.set(-1.75, 1.48, 0);
    busbarSpine.castShadow = true;
    podGroup.add(busbarSpine);

    const podShape = buildRoundedRectShape(1.52, 1.95, 0.18);
    const podChassisGeo = new THREE.ExtrudeGeometry(podShape, {
      depth: 1.05,
      bevelEnabled: true,
      bevelThickness: 0.08,
      bevelSize: 0.08,
      bevelSegments: 4,
    });
    podChassisGeo.rotateX(Math.PI / 2);
    applyWorldBoxUvs(podChassisGeo, 1.8);

    const podLedMat = new THREE.MeshStandardMaterial({
      color: 0x84cc16,
      emissive: 0x84cc16,
      emissiveIntensity: 1.35,
      roughness: 0.2,
      metalness: 0.1,
    });
    const podCapGeo = new THREE.BoxGeometry(1.24, 0.12, 1.62);
    const podLedGeo = new THREE.BoxGeometry(1.58, 0.14, 0.24);
    const podChassisInst = new THREE.InstancedMesh(podChassisGeo, carbonMat, 6);
    const podCapInst = new THREE.InstancedMesh(podCapGeo, titaniumMat, 6);
    const podLedInst = new THREE.InstancedMesh(podLedGeo, podLedMat, 6);

    let podIdx = 0;
    for (let row = 0; row < 2; row += 1) {
      for (let col = -1; col <= 1; col += 1) {
        const px = -0.55 + row * 1.65;
        const py = 1.42 + row * 0.92;
        const pz = col * 2.45;

        tmpObj.position.set(px, py, pz);
        tmpObj.rotation.set(0, 0, 0);
        tmpObj.scale.set(1, 1, 1);
        tmpObj.updateMatrix();
        podChassisInst.setMatrixAt(podIdx, tmpObj.matrix);

        tmpObj.position.set(px, py + 0.12, pz);
        tmpObj.updateMatrix();
        podCapInst.setMatrixAt(podIdx, tmpObj.matrix);

        tmpObj.position.set(px, py - 0.12, pz + 0.96);
        tmpObj.updateMatrix();
        podLedInst.setMatrixAt(podIdx, tmpObj.matrix);
        podIdx += 1;
      }
    }
    podChassisInst.instanceMatrix.needsUpdate = true;
    podCapInst.instanceMatrix.needsUpdate = true;
    podLedInst.instanceMatrix.needsUpdate = true;
    podChassisInst.castShadow = true;
    podChassisInst.receiveShadow = true;
    tagPickable(podChassisInst, "pod_terminals");
    tagPickable(podLedInst, "pod_terminals");
    podGroup.add(podChassisInst);
    podGroup.add(podCapInst);
    podGroup.add(podLedInst);

    const louverGeo = new THREE.BoxGeometry(0.08, 0.16, 1.35);
    const louverInst = new THREE.InstancedMesh(louverGeo, goldMat, 36);
    let lIdx = 0;
    for (let row = 0; row < 2; row += 1) {
      for (let col = -1; col <= 1; col += 1) {
        const px = -0.55 + row * 1.65;
        const py = 1.58 + row * 0.92;
        const pz = col * 2.45;
        for (let k = 0; k < 6; k += 1) {
          tmpObj.position.set(px - 0.5 + k * 0.2, py, pz);
          tmpObj.rotation.set(0, 0, 0);
          tmpObj.scale.set(1, 1, 1);
          tmpObj.updateMatrix();
          louverInst.setMatrixAt(lIdx++, tmpObj.matrix);
        }
      }
    }
    louverInst.instanceMatrix.needsUpdate = true;
    podGroup.add(louverInst);

    // 8. Instanced Optical Packet Streams (2 InstancedMeshes -> 2 DrawCalls)
    const LEGIT_COUNT = 72;
    const ATTACK_COUNT = 110;
    const legitGeo = new THREE.OctahedronGeometry(0.16, 1);
    const legitMat = new THREE.MeshStandardMaterial({
      color: 0xa3e635,
      emissive: 0x84cc16,
      emissiveIntensity: 1.45,
      roughness: 0.18,
      metalness: 0.25,
    });
    const legitInst = new THREE.InstancedMesh(legitGeo, legitMat, LEGIT_COUNT);
    scene.add(legitInst);

    const attackGeo = new THREE.OctahedronGeometry(0.18, 0);
    const attackMat = new THREE.MeshStandardMaterial({
      color: 0xf43f5e,
      emissive: 0xe11d48,
      emissiveIntensity: 1.65,
      roughness: 0.22,
      metalness: 0.2,
    });
    const attackInst = new THREE.InstancedMesh(attackGeo, attackMat, ATTACK_COUNT);
    scene.add(attackInst);

    const lanes = [-1.15, 0.0, 1.15];
    const legitPackets: PacketUnit[] = Array.from({ length: LEGIT_COUNT }, (_, i) => ({
      isAttack: false,
      progress: i / LEGIT_COUNT,
      speed: 0.26 + (i % 5) * 0.025,
      laneZ: lanes[i % 3],
      phase: i * 0.67,
      deflected: false,
      deflectTime: 0,
      pos: new THREE.Vector3(),
      vel: new THREE.Vector3(),
    }));

    const attackPackets: PacketUnit[] = Array.from({ length: ATTACK_COUNT }, (_, i) => ({
      isAttack: true,
      progress: i / ATTACK_COUNT,
      speed: 0.36 + (i % 7) * 0.032,
      laneZ: Math.sin(i * 1.93) * 1.95,
      phase: i * 1.17,
      deflected: false,
      deflectTime: 0,
      pos: new THREE.Vector3(),
      vel: new THREE.Vector3(),
    }));

    // 8B. Wave 21C Living World: Dual XDP Optical Turrets, Overhead Verifier Scanner, AF_XDP DMA Shuttles & Console
    const livingWorld = createLivingKernelWorld({ isSwiftShader: isSw });
    scene.add(livingWorld.root);
    for (const mesh of livingWorld.pickableTurretConsoleMeshes) {
      tagPickable(mesh, "xdp_turret_console");
    }

    // 9. Lighting Sync (Dirty-Checked PMREM + Shadows)
    let appliedLighting: StudioLightingPreset | null = null;
    const applyLightingPreset = (preset: StudioLightingPreset) => {
      if (appliedLighting === preset) return;
      appliedLighting = preset;

      if (preset === "noon") {
        noonPmrem.applyToScene(scene, 1.25);
        runtime.renderer.toneMappingExposure = 1.18;
        keyLight.color.setHex(0xffffff);
        keyLight.intensity = 3.35;
        keyLight.position.set(12, 22, 14);
        rimLight.color.setHex(0xbfe2ff);
        rimLight.intensity = 1.45;
        hemiLight.color.setHex(0xeef6ff);
        hemiLight.groundColor.setHex(0x7c8a9b);
        hemiLight.intensity = 1.38;
        benchSurfaceMat.color.setHex(0x4f5f73);
        (chamberMat.uniforms.uZenith.value as THREE.Color).set("#9ab3cf");
        (chamberMat.uniforms.uHorizon.value as THREE.Color).set("#d5e2ef");
        (chamberMat.uniforms.uFloor.value as THREE.Color).set("#5a6a7d");
        (chamberMat.uniforms.uAccentBand.value as THREE.Color).set("#ffffff");
        chamberMat.uniforms.uBandStrength.value = 0.55;
        cutawayTrenchMat.uniforms.uAmbientBoost.value = 0.72;
      } else if (preset === "dusk") {
        duskPmrem.applyToScene(scene, 1.08);
        runtime.renderer.toneMappingExposure = 1.1;
        keyLight.color.setHex(0xffcdb8);
        keyLight.intensity = 2.45;
        keyLight.position.set(11, 16, 12);
        rimLight.color.setHex(0xfb7185);
        rimLight.intensity = 1.85;
        hemiLight.color.setHex(0xd6748c);
        hemiLight.groundColor.setHex(0x1e1019);
        hemiLight.intensity = 0.8;
        benchSurfaceMat.color.setHex(0x160a10);
        (chamberMat.uniforms.uZenith.value as THREE.Color).set("#180710");
        (chamberMat.uniforms.uHorizon.value as THREE.Color).set("#3b1524");
        (chamberMat.uniforms.uFloor.value as THREE.Color).set("#14090e");
        (chamberMat.uniforms.uAccentBand.value as THREE.Color).set("#f43f5e");
        chamberMat.uniforms.uBandStrength.value = 0.92;
        cutawayTrenchMat.uniforms.uAmbientBoost.value = 0.25;
      } else {
        obsidianPmrem.applyToScene(scene, 1.08);
        runtime.renderer.toneMappingExposure = 1.12;
        keyLight.color.setHex(0xe6f4ff);
        keyLight.intensity = 2.65;
        keyLight.position.set(10, 18, 13);
        rimLight.color.setHex(0xf59e0b);
        rimLight.intensity = 1.38;
        hemiLight.color.setHex(0x8bbde0);
        hemiLight.groundColor.setHex(0x162030);
        hemiLight.intensity = 0.9;
        benchSurfaceMat.color.setHex(0x0b111b);
        (chamberMat.uniforms.uZenith.value as THREE.Color).set("#070c14");
        (chamberMat.uniforms.uHorizon.value as THREE.Color).set("#162338");
        (chamberMat.uniforms.uFloor.value as THREE.Color).set("#090f18");
        (chamberMat.uniforms.uAccentBand.value as THREE.Color).set("#2f8564");
        chamberMat.uniforms.uBandStrength.value = 0.78;
        cutawayTrenchMat.uniforms.uAmbientBoost.value = 0.25;
      }
      runtime.invalidateShadows();
    };

    applyLightingPreset(livePropsRef.current.lightingPreset);

    // 10. Orbit, Modifier-Only Wheel Zoom (Rule 12!) & Raycast Hover/Click
    let isDragging = false;
    let dragDistance = 0;
    let prevX = 0;
    let prevY = 0;
    let orbitYaw = 0;
    let orbitPitch = 0;
    let zoomScale = 1.0;
    let lastHoverTimeMs = 0;

    const calloutMgr = new HoverCalloutManager();
    const pointerNdc = new THREE.Vector2();
    const hoverRaycaster = new THREE.Raycaster();

    const updateHoveredPinProjection = () => {
      const hid = hoveredIdRef.current;
      if (!hid) {
        setHoveredPin((prev) => (prev !== null ? null : prev));
        return;
      }
      const rect = runtime.renderer.domElement.getBoundingClientRect();
      const pin = calloutMgr.projectSingleHover(
        anchorsRef.current[hid],
        camera,
        rect.width || 960,
        rect.height || 620,
      );
      setHoveredPin(pin);
    };

    const pickAtClient = (clientX: number, clientY: number): PickableHardwareId | null => {
      const rect = runtime.renderer.domElement.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return null;
      pointerNdc.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      pointerNdc.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      hoverRaycaster.setFromCamera(pointerNdc, camera);
      const hits = hoverRaycaster.intersectObjects(clickableTargets, false);
      if (hits.length > 0 && typeof hits[0].object.userData?.hardwareId === "string") {
        return hits[0].object.userData.hardwareId as PickableHardwareId;
      }
      return null;
    };

    const cancelActiveTour = () => {
      if (!tourStateRef.current.active) return;
      tourStateRef.current = cancelGuidedTour(tourStateRef.current);
      setTourActive(false);
    };
    cancelTourRef.current = cancelActiveTour;

    const syncTourStopEffects = (stopIndex: number) => {
      const stop = getGuidedTourStop(stopIndex);
      setTourStopIndex(stop.index);
      cutawayTrenchMat.uniforms.uCutEnabled.value = stop.cutawayEnabled ? 1.0 : 0.0;
      const nextDir = selectKernelPhase(directorStateRef.current, stop.linkedPhase, false);
      directorStateRef.current = nextDir;
      setActivePhase(nextDir.activePhase);
      setAutoCycle(nextDir.autoCycle);
      audioFoley.triggerPhaseTransition(stop.linkedPhase);
      audioFoley.triggerTourStopCue(stop.index);
      const loc = localeRef.current;
      const title = loc === "vi" ? stop.titleVi : stop.titleEn;
      onActivityPhaseChangeRef.current?.(
        stop.linkedPhase,
        `${stop.stepCode}/${GUIDED_TOUR_STOPS.length} ${title}`,
      );
      runtime.invalidateShadows();
    };

    const onPointerDown = (ev: PointerEvent) => {
      isDragging = true;
      dragDistance = 0;
      prevX = ev.clientX;
      prevY = ev.clientY;
    };

    const onPointerMove = (ev: PointerEvent) => {
      if (isDragging) {
        const dx = ev.clientX - prevX;
        const dy = ev.clientY - prevY;
        dragDistance += Math.abs(dx) + Math.abs(dy);
        if (dragDistance > 4 && tourStateRef.current.active) {
          cancelActiveTour();
        }
        orbitYaw = Math.max(-1.05, Math.min(1.05, orbitYaw - dx * 0.0045));
        orbitPitch = Math.max(-0.42, Math.min(0.55, orbitPitch + dy * 0.0036));
        prevX = ev.clientX;
        prevY = ev.clientY;
        return;
      }
      const now = performance.now();
      if (now - lastHoverTimeMs < 65) return;
      lastHoverTimeMs = now;
      const hit = pickAtClient(ev.clientX, ev.clientY);
      if (hit !== hoveredIdRef.current) {
        hoveredIdRef.current = hit;
        runtime.renderer.domElement.style.cursor = hit ? "pointer" : "grab";
        updateHoveredPinProjection();
      }
    };

    const onPointerUp = (ev: PointerEvent) => {
      if (isDragging && dragDistance < 6) {
        const hit = pickAtClient(ev.clientX, ev.clientY);
        if (hit) {
          onPickHardware(hit);
        }
      }
      isDragging = false;
    };

    const onPointerLeave = () => {
      if (hoveredIdRef.current !== null) {
        hoveredIdRef.current = null;
        setHoveredPin(null);
      }
    };

    // RULE 12: Bare wheel scrolls page natively (ZERO preventDefault).
    // Zoom camera ONLY when Ctrl/Meta/Alt modifier is held.
    const onWheel = (ev: WheelEvent) => {
      if (ev.ctrlKey || ev.metaKey || ev.altKey) {
        ev.preventDefault();
        if (tourStateRef.current.active) {
          cancelActiveTour();
        }
        zoomScale = Math.max(0.62, Math.min(1.42, zoomScale + ev.deltaY * 0.0007));
      }
    };

    const domEl = runtime.renderer.domElement;
    domEl.addEventListener("pointerdown", onPointerDown);
    domEl.addEventListener("pointerleave", onPointerLeave);
    domEl.addEventListener("wheel", onWheel, { passive: false });
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);

    const computeCameraGoal = (
      preset: CameraPreset,
      outPos: THREE.Vector3,
      outLook: THREE.Vector3,
    ) => {
      const cfg = CAMERA_POSES[preset];
      outPos.set(cfg.pos[0], cfg.pos[1], cfg.pos[2]).multiplyScalar(zoomScale);
      const cy = Math.cos(orbitYaw);
      const sy = Math.sin(orbitYaw);
      const rx = outPos.x * cy - outPos.z * sy;
      const rz = outPos.x * sy + outPos.z * cy;
      outPos.set(rx, Math.max(1.8, outPos.y + orbitPitch * 8.0), rz);
      outLook.set(cfg.look[0], cfg.look[1], cfg.look[2]);
    };

    snapCameraRef.current = (preset: CameraPreset) => {
      cancelActiveTour();
      orbitYaw = 0;
      orbitPitch = 0;
      const gp = runtime.scratch.vec3A;
      const gl = runtime.scratch.vec3B;
      computeCameraGoal(preset, gp, gl);
      camera.position.lerp(gp, isSw ? 0.85 : 0.35);
      currentLook.lerp(gl, isSw ? 0.85 : 0.35);
      camera.lookAt(currentLook);
      cutawayTrenchMat.uniforms.uCutEnabled.value =
        preset === "xdp_cutaway" || preset === "sockmap_macro" ? 1.0 : 0.0;
      runtime.invalidateShadows();
    };

    applyZoomRef.current = (dir: number) => {
      cancelActiveTour();
      zoomScale = Math.max(0.62, Math.min(1.42, zoomScale + dir * 0.14));
      if (livePropsRef.current.isPaused) {
        runtime.renderImmediate();
      }
    };

    resetOrbitRef.current = () => {
      cancelActiveTour();
      orbitYaw = 0;
      orbitPitch = 0;
      zoomScale = 1.0;
      const gp = runtime.scratch.vec3A;
      const gl = runtime.scratch.vec3B;
      computeCameraGoal("hero", gp, gl);
      camera.position.copy(gp);
      currentLook.copy(gl);
      camera.lookAt(currentLook);
      cutawayTrenchMat.uniforms.uCutEnabled.value = 0.0;
      runtime.invalidateShadows();
      if (livePropsRef.current.isPaused) {
        runtime.renderImmediate();
      }
    };

    let lastTourWallMs = performance.now();

    toggleTourRef.current = () => {
      if (tourStateRef.current.active) {
        cancelActiveTour();
        return;
      }
      orbitYaw = 0;
      orbitPitch = 0;
      zoomScale = 1.0;
      lastTourWallMs = performance.now();
      tourStateRef.current = startGuidedTour(
        [camera.position.x, camera.position.y, camera.position.z],
        [currentLook.x, currentLook.y, currentLook.z],
        0,
      );
      setTourActive(true);
      syncTourStopEffects(0);
      if (livePropsRef.current.isPaused) {
        runtime.renderImmediate();
      }
    };

    stepTourRef.current = (delta: -1 | 1) => {
      lastTourWallMs = performance.now();
      const nextIdx =
        (tourStateRef.current.stopIndex + delta + GUIDED_TOUR_STOPS.length) %
        GUIDED_TOUR_STOPS.length;
      tourStateRef.current = jumpGuidedTourStop(
        tourStateRef.current,
        nextIdx,
        [camera.position.x, camera.position.y, camera.position.z],
        [currentLook.x, currentLook.y, currentLook.z],
      );
      setTourActive(true);
      syncTourStopEffects(nextIdx);
      if (livePropsRef.current.isPaused) {
        runtime.renderImmediate();
      }
    };

    syncSceneRef.current = () => {
      applyLightingPreset(livePropsRef.current.lightingPreset);
      if (hoveredIdRef.current) {
        updateHoveredPinProjection();
      }
      if (livePropsRef.current.isPaused) {
        runtime.renderImmediate();
      }
    };

    // 11. Zero-Allocation Frame Loop
    const instDummy = new THREE.Object3D();
    const goalPos = new THREE.Vector3();
    const goalLook = new THREE.Vector3();
    let packetsDroppedAccum = 0;
    let sockmapFoleyTimerSec = 0;

    runtime.start((dt, elapsedSec) => {
      const st = livePropsRef.current;
      const isEbpf = st.mode === "ebpf_sockmap";
      applyLightingPreset(st.lightingPreset);

      // Step Wave 18 Living World Activity Director (Zero per-frame React setState!)
      const prevPhase = directorStateRef.current.activePhase;
      const nextDirector = stepKernelDirector(directorStateRef.current, dt);
      directorStateRef.current = nextDirector;
      if (nextDirector.activePhase !== prevPhase) {
        setActivePhase(nextDirector.activePhase);
        audioFoley.triggerPhaseTransition(nextDirector.activePhase);
        audioFoley.updatePipelineLoad({
          floodActive: st.floodActive,
          isEbpfMode: isEbpf,
          attackPpsMillions: st.attackPpsMillions,
          activePhase: nextDirector.activePhase,
        });
      }
      const choreo = computeKernelChoreographyFrame(nextDirector, elapsedSec, {
        floodActive: st.floodActive,
        isEbpfMode: isEbpf,
      });
      livingWorld.update(dt, elapsedSec, choreo, isEbpf, st.floodActive);

      // Step Wave 19G 4-Stop Guided Cinematic Camera Tour (C2 smoothstep spherical glide)
      const nowWallMs = performance.now();
      const tourMaxDt = isSw ? 1.0 : 0.12;
      const tourWallDt = Math.max(0.008, Math.min(tourMaxDt, (nowWallMs - lastTourWallMs) * 0.001));
      lastTourWallMs = nowWallMs;

      if (tourStateRef.current.active) {
        const tourStep = stepGuidedTour(tourStateRef.current, tourWallDt, tourMaxDt);
        tourStateRef.current = tourStep.state;
        if (tourStep.stopChanged) {
          syncTourStopEffects(tourStep.state.stopIndex);
        }
        evaluateGuidedTourPoseInto(tourStateRef.current, goalPos, goalLook);
        camera.position.copy(goalPos);
        currentLook.copy(goalLook);
        camera.lookAt(currentLook);
      } else {
        computeCameraGoal(st.cameraPreset, goalPos, goalLook);
        const camAlpha = dampFactor(isSw ? 12.0 : 6.5, Math.max(dt, 0.016));
        camera.position.lerp(goalPos, camAlpha);
        currentLook.lerp(goalLook, camAlpha);
        camera.lookAt(currentLook);
      }

      const isDropPhase = choreo.activePhase === "xdp_40m_drop";
      const isBypassPhase = choreo.activePhase === "af_xdp_bypass";
      const effectiveFlood = st.floodActive || isDropPhase;
      const effectiveAttackPps = isDropPhase
        ? Math.max(st.attackPpsMillions, 40.0)
        : st.attackPpsMillions;

      if (isEbpf && isBypassPhase) {
        sockmapFoleyTimerSec += dt;
        if (sockmapFoleyTimerSec >= 1.85) {
          sockmapFoleyTimerSec = 0;
          audioFoley.triggerSockmapGlide(choreo.afXdpRailSpeed * 0.6);
        }
      } else {
        sockmapFoleyTimerSec = 0;
      }

      xdpPrismShaderMat.uniforms.uTime.value = elapsedSec;
      xdpPrismShaderMat.uniforms.uActive.value = isEbpf ? 1.0 : 0.14;
      xdpPrismShaderMat.uniforms.uFloodIntensity.value = effectiveFlood
        ? 0.45 + (effectiveAttackPps / 40.0) * 0.95 + choreo.xdpShieldPower * 0.25
        : 0.12 + choreo.xdpShieldPower * 0.35;
      xdpPrismMesh.position.y = isEbpf ? 1.85 : 0.72;
      xdpPrismMesh.scale.y = isEbpf ? 0.82 : 0.24;

      sockmapBeamMat.uniforms.uTime.value = elapsedSec;
      sockmapBeamMat.uniforms.uMode.value = isEbpf ? 0.0 : 1.0;
      sockmapBeamMat.uniforms.uSpeed.value = isEbpf ? 1.8 + choreo.afXdpRailSpeed * 0.65 : 0.45;
      sockmapBeamMat.uniforms.uIntensity.value = isEbpf
        ? 1.1 + choreo.afXdpRailGlow * 0.45
        : 0.22;

      nicFiberBeamMat.uniforms.uTime.value = elapsedSec;
      nicFiberBeamMat.uniforms.uMode.value = effectiveFlood ? 3.0 : 0.0;
      nicFiberBeamMat.uniforms.uSpeed.value = effectiveFlood ? 2.6 : 1.4;
      nicFiberBeamMat.uniforms.uIntensity.value = effectiveFlood ? 1.25 : 0.95;

      sidecarSpiralBeamMat.uniforms.uTime.value = elapsedSec;
      sidecarSpiralBeamMat.uniforms.uMode.value = !isEbpf && effectiveFlood ? 3.0 : 2.0;
      sidecarSpiralBeamMat.uniforms.uSpeed.value = isEbpf ? 0.25 : 1.15;
      sidecarSpiralBeamMat.uniforms.uIntensity.value = isEbpf ? 0.18 : 1.2;

      bpfRingBufMat.uniforms.uTime.value = elapsedSec;
      bpfRingBufMat.uniforms.uIsEbpf.value = isEbpf ? 1.0 : 0.0;
      bpfRingBufMat.uniforms.uLoadFactor.value = Math.max(
        effectiveFlood ? 0.95 : 0.35,
        choreo.verifierBeamIntensity * 0.95,
      );

      nicRingBufMat.uniforms.uTime.value = elapsedSec * 1.4;
      nicRingBufMat.uniforms.uIsEbpf.value = isEbpf ? 1.0 : 0.2;
      nicRingBufMat.uniforms.uLoadFactor.value = effectiveFlood ? 0.92 : 0.3;

      dmaRingCollar.rotation.x += dt * (effectiveFlood ? 2.6 : 1.0);
      baffleMat.emissiveIntensity = isEbpf ? 0.08 : effectiveFlood ? 0.85 : 0.45;
      envoyMat.emissiveIntensity = isEbpf ? 0.08 : effectiveFlood ? 0.95 : 0.5;
      envoyCanisters[0].position.y = -1.24 + (isEbpf ? 0 : Math.sin(elapsedSec * 4.2) * 0.06);
      envoyCanisters[1].position.y = -1.24 + (isEbpf ? 0 : Math.cos(elapsedSec * 4.2) * 0.06);

      if (!isEbpf && effectiveFlood) {
        podLedMat.color.setHex(0xf43f5e);
        podLedMat.emissive.setHex(0xe11d48);
        podLedMat.emissiveIntensity = 1.2 + 0.75 * Math.sin(elapsedSec * 9.0);
      } else if (isEbpf) {
        podLedMat.color.setHex(isBypassPhase ? 0x22d3ee : 0x84cc16);
        podLedMat.emissive.setHex(isBypassPhase ? 0x06b6d4 : 0x84cc16);
        podLedMat.emissiveIntensity = 1.1 + 0.35 * Math.sin(elapsedSec * 2.5);
      } else {
        podLedMat.color.setHex(0xa855f7);
        podLedMat.emissive.setHex(0x9333ea);
        podLedMat.emissiveIntensity = 0.95;
      }

      const legitSpeedScale = isEbpf
        ? 1.15 + choreo.afXdpRailSpeed * 0.42
        : effectiveFlood
          ? 0.28
          : 0.52;
      for (let i = 0; i < LEGIT_COUNT; i += 1) {
        const p = legitPackets[i];
        p.progress += dt * p.speed * legitSpeedScale;
        if (p.progress > 1.0) p.progress -= 1.0;

        const x = -7.0 + p.progress * 14.8;
        let y = 0.72;
        let z = p.laneZ;
        if (isEbpf) {
          const bridgeT = Math.max(0, Math.min(1, (x + 5.0) / 11.8));
          y = 0.72 + Math.sin(bridgeT * Math.PI) * 1.12;
        } else if (x > -1.75 && x < 5.55) {
          const u = (x + 1.75) / 7.3;
          const turns = u * Math.PI * 5.0;
          z = Math.sin(turns) * 1.48;
          y = -0.64 + Math.cos(turns) * 0.28 + Math.sin(u * Math.PI) * 0.34;
        }
        instDummy.position.set(x, y, z);
        instDummy.rotation.set(0, elapsedSec * 3.0 + p.phase, 0);
        instDummy.scale.set(1.35, 0.72, 0.72);
        instDummy.updateMatrix();
        legitInst.setMatrixAt(i, instDummy.matrix);
      }
      legitInst.instanceMatrix.needsUpdate = true;

      const activeAttacks = effectiveFlood
        ? Math.min(ATTACK_COUNT, Math.max(24, Math.round((effectiveAttackPps / 40.0) * ATTACK_COUNT)))
        : 0;
      const floodSpeedMult = 1.0 + (effectiveAttackPps / 40.0) * 0.95;

      for (let i = 0; i < ATTACK_COUNT; i += 1) {
        const p = attackPackets[i];
        if (i >= activeAttacks) {
          instDummy.position.set(0, -40, 0);
          instDummy.scale.setScalar(0.001);
          instDummy.updateMatrix();
          attackInst.setMatrixAt(i, instDummy.matrix);
          continue;
        }

        if (p.deflected) {
          p.deflectTime += dt;
          p.pos.addScaledVector(p.vel, dt);
          p.vel.y -= 13.5 * dt;
          const s = Math.max(0.02, 1.0 - p.deflectTime * 2.1);
          instDummy.position.copy(p.pos);
          instDummy.rotation.set(elapsedSec * 9 + p.phase, elapsedSec * 7, 0);
          instDummy.scale.setScalar(s);
          instDummy.updateMatrix();
          attackInst.setMatrixAt(i, instDummy.matrix);
          if (p.deflectTime > 0.48) {
            p.deflected = false;
            p.progress = 0;
          }
          continue;
        }

        p.progress += dt * p.speed * floodSpeedMult;
        if (isEbpf && p.progress >= 0.21) {
          p.deflected = true;
          p.deflectTime = 0;
          const impactZ = p.laneZ * 0.85;
          const impactX = -4.55 - impactZ * 0.34;
          p.pos.set(impactX, 0.95 + Math.sin(p.phase) * 0.72, impactZ);
          p.vel.set(
            -3.2 - Math.abs(Math.sin(p.phase)) * 2.8,
            1.2 + Math.cos(p.phase) * 2.2,
            2.2 + Math.sin(p.phase * 1.7) * 2.6,
          );
          instDummy.position.copy(p.pos);
          instDummy.scale.setScalar(1.1);
          instDummy.updateMatrix();
          attackInst.setMatrixAt(i, instDummy.matrix);
          audioFoley.triggerXdpDropTick(Math.min(1, effectiveAttackPps / 40.0), true);
          continue;
        }

        if (p.progress > 1.0) p.progress -= 1.0;
        const x = -7.6 + p.progress * 15.8;
        let y = 0.85 + Math.sin(p.progress * 11 + p.phase) * 0.32;
        let z = p.laneZ;
        if (!isEbpf && x > -1.75 && x < 5.55) {
          const u = (x + 1.75) / 7.3;
          const turns = u * Math.PI * 5.0;
          z = Math.sin(turns) * 1.6;
          y = -0.58 + Math.cos(turns) * 0.34 + Math.sin(u * Math.PI) * 0.38;
        }
        instDummy.position.set(x, y, z);
        instDummy.rotation.set(elapsedSec * 6 + p.phase, elapsedSec * 5, 0);
        instDummy.scale.setScalar(1.0);
        instDummy.updateMatrix();
        attackInst.setMatrixAt(i, instDummy.matrix);
      }
      attackInst.instanceMatrix.needsUpdate = true;

      if (effectiveFlood && isEbpf) {
        packetsDroppedAccum += effectiveAttackPps * dt;
      }
      if (dropCounterRef.current) {
        const txt = effectiveFlood
          ? isEbpf
            ? `XDP_DROP ${effectiveAttackPps.toFixed(1)}M/s · ${packetsDroppedAccum.toFixed(0)}M`
            : `IPTABLES OVERLOAD · ${effectiveAttackPps.toFixed(1)}M/s`
          : `LINE STEADY · ${st.nicSpeedGbps}GbE`;
        if (dropCounterRef.current.textContent !== txt) {
          dropCounterRef.current.textContent = txt;
        }
      }
    });

    return () => {
      syncSceneRef.current = null;
      snapCameraRef.current = null;
      applyZoomRef.current = null;
      resetOrbitRef.current = null;
      toggleTourRef.current = null;
      stepTourRef.current = null;
      cancelTourRef.current = null;
      runtimeRef.current = null;
      audioFoleyRef.current = null;
      domEl.removeEventListener("pointerdown", onPointerDown);
      domEl.removeEventListener("pointerleave", onPointerLeave);
      domEl.removeEventListener("wheel", onWheel);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      audioFoley.dispose();
      livingWorld.dispose();
      runtime.dispose();
    };
  }, []);

  const lightingTag =
    lightingPreset === "noon"
      ? t.scene.lightNoon
      : lightingPreset === "dusk"
        ? t.scene.lightDusk
        : t.scene.lightObsidian;
  const activeTourStop = getGuidedTourStop(tourStopIndex);
  const tourButtonText = tourActive
    ? `${t.living.tourActivePrefix} ${activeTourStop.stepCode}/${GUIDED_TOUR_STOPS.length}`
    : t.living.tourIdle;
  const soundButtonText = soundEnabled ? t.living.soundOn : t.living.soundOff;

  return (
    <div className="hero-stage-frame">
      <div
        ref={hostRef}
        className="hero-canvas-host"
        aria-label="Interactive 3D 400GbE NIC-to-Kernel Copper PCB XDP and eBPF Sockmap Cutaway"
      >
        {webglUnavailable && (
          <div className="webgl-fallback mono">
            WEBGL2 CONTEXT UNAVAILABLE // DETERMINISTIC ENGINE ACTIVE
          </div>
        )}
      </div>

      {/* Unified Non-Overlapping Top HUD Strip (Zero Collisions at 390px Mobile & 1440px Desktop) */}
      <div className="stage-overlay-top">
        <div className="stage-overlay-tl">
          <span className="hud-pill hud-pill-brand mono">
            <span className={`pulse-dot ${mode === "ebpf_sockmap" ? "lime" : "violet"}`} />
            {nicSpeedGbps}GbE QSFP-DD // {mode === "ebpf_sockmap" ? "XDP + SOCKMAP" : "ISTIO SIDECAR"}
          </span>
          <span
            ref={fpsBadgeRef}
            className="hud-pill hud-pill-fps mono"
            data-testid="hud-fps-pill"
          >
            60 FPS · 2.4ms | SW
          </span>
          <span className="hud-pill hud-pill-light mono" data-testid="hud-lighting-pill">
            {lightingTag}
          </span>
        </div>

        {/* Minimal Top-Right Viewport Utility Controls (Tour, Sound, +/- Zoom, Pause, Reset) */}
        <div className="stage-overlay-tr">
          <button
            type="button"
            className={`stage-icon-btn stage-pill-btn mono ${tourActive ? "active-cyan" : ""}`}
            data-testid="stage-tour-btn"
            aria-pressed={tourActive}
            aria-label={t.living.tourAria}
            onClick={handleToggleTour}
          >
            <svg width="11" height="11" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="1.5" />
              <path d="M6.5 6.5L11 5L9.5 9.5L5 11L6.5 6.5Z" stroke="currentColor" strokeWidth="1.3" />
            </svg>
            <span>{tourButtonText}</span>
          </button>
          <button
            type="button"
            className={`stage-icon-btn stage-pill-btn mono ${soundEnabled ? "active" : ""}`}
            data-testid="stage-sound-btn"
            aria-pressed={soundEnabled}
            aria-label={t.living.soundAria}
            onClick={handleToggleSound}
          >
            {soundEnabled ? (
              <svg width="11" height="11" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M2.5 6H5.5L9 3V13L5.5 10H2.5V6Z"
                  stroke="currentColor"
                  strokeWidth="1.4"
                  strokeLinejoin="round"
                />
                <path d="M11.5 5.5C12.7 6.7 12.7 9.3 11.5 10.5" stroke="currentColor" strokeWidth="1.4" />
                <path d="M13.5 3.8C15.4 5.9 15.4 10.1 13.5 12.2" stroke="currentColor" strokeWidth="1.3" />
              </svg>
            ) : (
              <svg width="11" height="11" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M2.5 6H5.5L9 3V13L5.5 10H2.5V6Z"
                  stroke="currentColor"
                  strokeWidth="1.4"
                  strokeLinejoin="round"
                />
                <path d="M11.5 6L14.5 10M14.5 6L11.5 10" stroke="currentColor" strokeWidth="1.4" />
              </svg>
            )}
            <span>{soundButtonText}</span>
          </button>
          <button
            type="button"
            className="stage-icon-btn mono"
            onClick={() => onZoomStep(-1)}
            aria-label={locale === "vi" ? "Phóng to 3D" : "Zoom in 3D"}
            title="Ctrl+Scroll / +"
          >
            +
          </button>
          <button
            type="button"
            className="stage-icon-btn mono"
            onClick={() => onZoomStep(1)}
            aria-label={locale === "vi" ? "Thu nhỏ 3D" : "Zoom out 3D"}
            title="Ctrl+Scroll / -"
          >
            -
          </button>
          <button
            type="button"
            className={`stage-icon-btn mono ${isPaused ? "active" : ""}`}
            onClick={onTogglePause}
            aria-pressed={isPaused}
          >
            {isPaused ? (locale === "vi" ? "CHẠY" : "PLAY") : locale === "vi" ? "DỪNG" : "PAUSE"}
          </button>
          <button
            type="button"
            className="stage-icon-btn mono"
            onClick={onResetCamera}
          >
            {locale === "vi" ? "ĐẶT LẠI" : "RESET"}
          </button>
        </div>
      </div>

      {/* Hover-Only Precision Callout Pin (Rule 7 dynamic subtitles, zero label soup!) */}
      {hoveredPin && (
        <div
          className={`hover-callout-pin accent-${hoveredPin.accent}`}
          style={{ left: `${hoveredPin.cardX}px`, top: `${hoveredPin.cardY}px` }}
          role="status"
        >
          <div className="hover-callout-head">
            <span className="hover-callout-title">{hoveredPin.title}</span>
            <span className="hover-callout-badge mono">{hoveredPin.badge}</span>
          </div>
          <div className="hover-callout-sub mono">{hoveredPin.subtitle}</div>
        </div>
      )}

      {/* Slim Non-Blocking Bottom HUD Stack: Telemetry/Tour Row + Wave 18 Living Pipeline Director Bar */}
      <div className="stage-overlay-bottom">
        {tourActive ? (
          <div className="tour-active-strip mono" role="status" data-testid="stage-tour-strip">
            <div className="tour-strip-info">
              <span className="tour-step-badge">
                <span className="pulse-dot cyan" />
                {activeTourStop.stepCode}/{GUIDED_TOUR_STOPS.length}
              </span>
              <span className="tour-stop-title">
                {locale === "vi" ? activeTourStop.titleVi : activeTourStop.titleEn}
              </span>
              <span className="tour-stop-caption">
                {locale === "vi" ? activeTourStop.captionVi : activeTourStop.captionEn}
              </span>
            </div>
            <div className="tour-strip-actions">
              <button
                type="button"
                className="tour-mini-btn mono"
                onClick={() => stepTourRef.current?.(-1)}
              >
                {t.living.tourPrev}
              </button>
              <button
                type="button"
                className="tour-mini-btn mono"
                onClick={() => stepTourRef.current?.(1)}
              >
                {t.living.tourNext}
              </button>
              <button
                type="button"
                className="tour-mini-btn exit mono"
                onClick={handleToggleTour}
              >
                {t.living.tourStop}
              </button>
            </div>
          </div>
        ) : (
          <div className="stage-bottom-telemetry-row">
            <div className="hud-pill mono stage-drop-pill">
              <span className={`pulse-dot ${floodActive ? (mode === "ebpf_sockmap" ? "lime" : "crimson") : "cyan"}`} />
              <span ref={dropCounterRef}>
                {floodActive
                  ? mode === "ebpf_sockmap"
                    ? `XDP_DROP ${attackPpsMillions.toFixed(1)}M/s`
                    : `IPTABLES OVERLOAD · ${attackPpsMillions.toFixed(1)}M/s`
                  : `LINE STEADY · ${nicSpeedGbps}GbE`}
              </span>
            </div>

            <div className="stage-micro-legend mono">
              <span className="legend-dot-item">
                <i className="swatch-lime" />
                {t.scene.legendXdp}
              </span>
              <span className="legend-dot-item">
                <i className="swatch-copper" />
                {t.scene.legendCopper}
              </span>
              <span className="legend-dot-item">
                <i className="swatch-crimson" />
                {t.scene.legendAttack}
              </span>
              <span className="legend-dot-item">
                <i className="swatch-violet" />
                {t.scene.legendSidecar}
              </span>
              <span className="legend-hint-sep">{t.scene.ctrlZoomHint}</span>
            </div>
          </div>
        )}

        <div
          className="living-pipeline-bar"
          role="toolbar"
          aria-label={locale === "vi" ? "Điều phối hoạt cảnh Kernel eBPF" : "eBPF Kernel Living Pipeline Bar"}
        >
          <span className="living-bar-tag mono">
            <span className={`pulse-dot accent-${getKernelPhaseSpec(activePhase).accent}`} />
            {t.living.barLabel}
          </span>

          <div className="living-phase-group">
            {KERNEL_ACTIVITY_PHASES.map((phase) => {
              const isSelected = activePhase === phase.id;
              const label = locale === "vi" ? phase.labelVi : phase.labelEn;
              return (
                <button
                  key={phase.id}
                  type="button"
                  className={`living-phase-btn mono accent-${phase.accent} ${isSelected ? "active" : ""}`}
                  aria-pressed={isSelected}
                  onClick={() => handleSelectPhase(phase.id)}
                  title={locale === "vi" ? phase.statusVi : phase.statusEn}
                >
                  <span className="living-step-code">{phase.stepCode}</span>
                  <span>{label}</span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            className={`living-auto-btn mono ${autoCycle ? "active" : ""}`}
            aria-pressed={autoCycle}
            onClick={handleToggleAutoCycle}
          >
            {autoCycle ? t.living.autoOn : t.living.autoOff}
          </button>

          <span className={`living-phase-telemetry mono accent-${getKernelPhaseSpec(activePhase).accent}`}>
            {locale === "vi"
              ? getKernelPhaseSpec(activePhase).telemetryTagVi
              : getKernelPhaseSpec(activePhase).telemetryTagEn}
          </span>
        </div>
      </div>

      <span className="sr-only" aria-live="polite">
        {`${cameraPreset} ${lightingPreset} ${attackVector} ${activePhase} ${p99Ms.toFixed(2)}ms`}
      </span>
    </div>
  );
};

export default KernelPipeline3D;
