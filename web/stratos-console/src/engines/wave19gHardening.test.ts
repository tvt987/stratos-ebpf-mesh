import { describe, expect, it, vi } from "vitest";
import viteConfigSrc from "../../vite.config.ts?raw";
import appSrc from "../App.tsx?raw";
import deepWorkbenchSrc from "../components/DeepWorkbench.tsx?raw";
import kernel3dSrc from "../components/KernelPipeline3D.tsx?raw";
import stageRuntimeSrc from "../graphics/studioStageRuntime.ts?raw";
import stylesSrc from "../styles/stratos.css?raw";
import audioFoleySrc from "./ebpfAudioFoley.ts?raw";
import guidedTourSrc from "./ebpfGuidedTour.ts?raw";
import {
  detectRenderTier,
  isIntegratedGpuRenderer,
  shouldUseDiscreteBloom,
} from "../graphics/studioStageRuntime";
import {
  GUIDED_TOUR_STOPS,
  cancelGuidedTour,
  createGuidedTourState,
  evaluateGuidedTourPoseInto,
  getGuidedTourStop,
  jumpGuidedTourStop,
  shortestAngleDelta,
  smootherstepC2,
  startGuidedTour,
  stepGuidedTour,
} from "./ebpfGuidedTour";
import {
  createEbpfAudioFoley,
  type AudioContextLike,
} from "./ebpfAudioFoley";

const UI_EMOJI_RE = /[\u{1F300}-\u{1FAFF}\u2600-\u27BF]|\p{Extended_Pictographic}/u;

function createMockAudioContext() {
  let state: AudioContextState = "running";
  const calls = {
    createGain: 0,
    createOscillator: 0,
    createBiquadFilter: 0,
    createBuffer: 0,
    createBufferSource: 0,
    oscStarted: 0,
    oscStopped: 0,
    sourceStopped: 0,
    suspend: 0,
    resume: 0,
    close: 0,
  };

  const makeParam = () => ({
    value: 0,
    setValueAtTime: vi.fn(),
    linearRampToValueAtTime: vi.fn(),
    exponentialRampToValueAtTime: vi.fn(),
    setTargetAtTime: vi.fn(),
    cancelScheduledValues: vi.fn(),
  });

  const ctx: AudioContextLike = {
    get state() {
      return state;
    },
    currentTime: 1.5,
    sampleRate: 44100,
    destination: {} as AudioNode,
    createGain() {
      calls.createGain += 1;
      return {
        gain: makeParam(),
        connect: vi.fn(),
        disconnect: vi.fn(),
      } as unknown as GainNode;
    },
    createOscillator() {
      calls.createOscillator += 1;
      return {
        type: "sine",
        frequency: makeParam(),
        connect: vi.fn(),
        disconnect: vi.fn(),
        start: vi.fn(() => {
          calls.oscStarted += 1;
        }),
        stop: vi.fn(() => {
          calls.oscStopped += 1;
        }),
      } as unknown as OscillatorNode;
    },
    createBiquadFilter() {
      calls.createBiquadFilter += 1;
      return {
        type: "bandpass",
        frequency: makeParam(),
        Q: makeParam(),
        connect: vi.fn(),
        disconnect: vi.fn(),
      } as unknown as BiquadFilterNode;
    },
    createBuffer(_channels: number, length: number) {
      calls.createBuffer += 1;
      const arr = new Float32Array(length);
      return {
        getChannelData: () => arr,
      } as unknown as AudioBuffer;
    },
    createBufferSource() {
      calls.createBufferSource += 1;
      return {
        buffer: null,
        loop: false,
        connect: vi.fn(),
        disconnect: vi.fn(),
        start: vi.fn(),
        stop: vi.fn(() => {
          calls.sourceStopped += 1;
        }),
      } as unknown as AudioBufferSourceNode;
    },
    suspend() {
      calls.suspend += 1;
      state = "suspended";
      return Promise.resolve();
    },
    resume() {
      calls.resume += 1;
      state = "running";
      return Promise.resolve();
    },
    close() {
      calls.close += 1;
      state = "closed";
      return Promise.resolve();
    },
  };

  return { ctx, calls };
}

describe("Wave 19G Zero-Lag Bundle, Shadow/Bloom, React INP, Guided Tour & Web Audio Foley", () => {
  describe("1. Lean T=0 Bundle & ModulePreload Hygiene", () => {
    it("excludes lazy docs, workbench-deep, and postprocessing chunks in modulePreload.resolveDependencies", () => {
      expect(viteConfigSrc).toContain("resolveDependencies");
      expect(viteConfigSrc).toContain("ProjectDocsDrawer");
      expect(viteConfigSrc).toContain("workbench-deep");
      expect(viteConfigSrc).toContain("postprocessing");
      expect(viteConfigSrc).toContain("three-postprocessing");
    });

    it("pins vite/preload-helper into lightweight react chunk and isolates datapathEngine in core-engine", () => {
      expect(viteConfigSrc).toContain('n.includes("vite/preload-helper")');
      expect(viteConfigSrc).toContain('return "core-engine"');
      expect(viteConfigSrc).toContain('n.includes("/src/engines/datapathEngine")');
    });
  });

  describe("2. Shadow Downscaling & Lazy Discrete-Only Bloom", () => {
    it("clamps shadow maps to <= 1024 on discrete GPU and 512 BasicShadowMap on SwiftShader", () => {
      const swProfile = detectRenderTier(null);
      expect(swProfile.tier).toBe("balanced-swiftshader");
      expect(swProfile.shadowMapSize).toBe(512);

      const mockDiscreteGl = {
        RENDERER: 0x1f01,
        VENDOR: 0x1f00,
        getExtension: () => ({
          UNMASKED_RENDERER_WEBGL: 0x9246,
          UNMASKED_VENDOR_WEBGL: 0x9245,
        }),
        getParameter: (param: number) =>
          param === 0x9246 ? "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11)" : "Google Inc. (NVIDIA)",
      } as unknown as WebGL2RenderingContext;

      const gpuProfile = detectRenderTier(mockDiscreteGl);
      expect(gpuProfile.tier).toBe("high-gpu");
      expect(gpuProfile.shadowMapSize).toBeLessThanOrEqual(1024);

      expect(stageRuntimeSrc).toContain("THREE.BasicShadowMap");
      expect(stageRuntimeSrc).not.toMatch(/shadowMapSize:\s*2048/);
      expect(kernel3dSrc).not.toMatch(/shadowSize\s*=\s*isSw\s*\?\s*512\s*:\s*2048/);
    });

    it("bypasses postprocessing bloom on SwiftShader and integrated GPUs and uses lazy dynamic import()", () => {
      expect(isIntegratedGpuRenderer("ANGLE (Intel, Intel(R) UHD Graphics 770)")).toBe(true);
      expect(isIntegratedGpuRenderer("ANGLE (NVIDIA, NVIDIA GeForce RTX 4080)")).toBe(false);

      expect(shouldUseDiscreteBloom("balanced-swiftshader", "Google SwiftShader")).toBe(false);
      expect(shouldUseDiscreteBloom("high-gpu", "ANGLE (Intel, Intel(R) Iris Xe Graphics)")).toBe(false);
      expect(shouldUseDiscreteBloom("high-gpu", "ANGLE (AMD, Radeon(TM) Vega 8 Graphics)")).toBe(false);
      expect(shouldUseDiscreteBloom("high-gpu", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070)")).toBe(true);

      // Zero static postprocessing imports; strictly lazy dynamic import()
      expect(stageRuntimeSrc).not.toMatch(/^import\s+.*EffectComposer/m);
      expect(stageRuntimeSrc).not.toMatch(/^import\s+.*UnrealBloomPass/m);
      expect(stageRuntimeSrc).not.toMatch(/^import\s+.*OutputPass/m);
      expect(stageRuntimeSrc).toContain('import("three/examples/jsm/postprocessing/EffectComposer.js")');
      expect(stageRuntimeSrc).toContain('import("three/examples/jsm/postprocessing/UnrealBloomPass.js")');
      expect(stageRuntimeSrc).toContain('import("three/examples/jsm/postprocessing/OutputPass.js")');
    });
  });

  describe("3. React INP Hardening & Strict Policy Invariants", () => {
    it("uses useDeferredValue and startTransition in App.tsx and DeepWorkbench.tsx", () => {
      expect(appSrc).toContain("useDeferredValue");
      expect(appSrc).toContain("startTransition");
      expect(deepWorkbenchSrc).toContain("useDeferredValue");
      expect(deepWorkbenchSrc).toContain("startTransition");
    });

    it("enforces zero emojis, zero backdrop-filter, zero PointLight, and zero external audio URLs", () => {
      for (const src of [kernel3dSrc, appSrc, stylesSrc, audioFoleySrc, guidedTourSrc]) {
        expect(UI_EMOJI_RE.test(src)).toBe(false);
      }
      expect(stylesSrc).not.toMatch(/backdrop-filter/i);
      expect(kernel3dSrc).not.toMatch(/new\s+THREE\.PointLight\b/);
      expect(audioFoleySrc).not.toMatch(/https?:\/\/|\.(mp3|wav|ogg|m4a)\b/i);
    });
  });

  describe("4. 4-Stop Guided Cinematic Camera Tour Math", () => {
    it("defines 4 domain-authentic non-human bilingual camera stops linked to choreography phases", () => {
      expect(GUIDED_TOUR_STOPS).toHaveLength(4);
      expect(GUIDED_TOUR_STOPS.map((s) => s.id)).toEqual([
        "xdp_turret_console",
        "nic_xdp_gate",
        "verifier_sockmap",
        "pipeline_overview",
      ]);
      expect(GUIDED_TOUR_STOPS[0].titleEn).toContain("XDP Optical Interceptor Turret");
      for (const stop of GUIDED_TOUR_STOPS) {
        expect(stop.titleEn.length).toBeGreaterThan(10);
        expect(stop.titleVi.length).toBeGreaterThan(10);
        expect(`${stop.titleEn} ${stop.captionEn} ${stop.titleVi} ${stop.captionVi}`).not.toMatch(
          /Engineer|Kỹ Sư/i,
        );
        expect(stop.glideDurationSec).toBeGreaterThan(0.5);
        expect(stop.dwellDurationSec).toBeGreaterThan(2.0);
      }
    });

    it("computes C2 quintic smoothstep with zero endpoint velocity/acceleration and symmetric midpoint", () => {
      expect(smootherstepC2(-0.5)).toBe(0);
      expect(smootherstepC2(0)).toBe(0);
      expect(smootherstepC2(0.5)).toBeCloseTo(0.5, 6);
      expect(smootherstepC2(1)).toBe(1);
      expect(smootherstepC2(1.8)).toBe(1);

      // Symmetry: f(t) + f(1 - t) === 1
      for (const t of [0.1, 0.25, 0.37, 0.72]) {
        expect(smootherstepC2(t) + smootherstepC2(1 - t)).toBeCloseTo(1, 6);
      }

      // Near-zero derivative at t=0 and t=1
      const eps = 1e-4;
      expect(Math.abs((smootherstepC2(eps) - smootherstepC2(0)) / eps)).toBeLessThan(1e-6);
      expect(Math.abs((smootherstepC2(1) - smootherstepC2(1 - eps)) / eps)).toBeLessThan(1e-6);

      // Shortest-angle unwrap across +-PI seam
      const d = shortestAngleDelta(3.0, -3.0);
      expect(d).toBeGreaterThan(0);
      expect(d).toBeCloseTo(2 * Math.PI - 6.0, 5);
    });

    it("glides smoothly in spherical space, advances across all 4 stops, and cancels cleanly", () => {
      const idle = createGuidedTourState();
      expect(idle.active).toBe(false);

      const startPos: readonly [number, number, number] = [-0.2, 9.1, 21.8];
      const startLook: readonly [number, number, number] = [-0.15, 0.45, 0.0];
      let state = startGuidedTour(startPos, startLook, 0);
      expect(state.active).toBe(true);
      expect(state.stopIndex).toBe(0);
      expect(state.motionPhase).toBe("glide");

      const outPos = { x: 0, y: 0, z: 0 };
      const outLook = { x: 0, y: 0, z: 0 };

      // At t=0, camera matches start pose cleanly
      evaluateGuidedTourPoseInto(state, outPos, outLook);
      expect(outLook.x).toBeCloseTo(startLook[0], 4);
      expect(outPos.z).toBeCloseTo(startPos[2], 2);

      // Step through glide into dwell at stop 0
      const stop0 = getGuidedTourStop(0);
      let arrived = false;
      for (let i = 0; i < 40; i += 1) {
        const res = stepGuidedTour(state, 0.05);
        state = res.state;
        if (res.arrivedAtStop) arrived = true;
        evaluateGuidedTourPoseInto(state, outPos, outLook);
        expect(outPos.y).toBeGreaterThanOrEqual(1.2);
      }
      expect(arrived).toBe(true);
      expect(state.motionPhase).toBe("dwell");
      expect(outLook.x).toBeCloseTo(stop0.look[0], 4);

      // Advance through all 4 stops and verify loop wrap
      const visitedStops = new Set<number>([state.stopIndex]);
      for (let i = 0; i < 650; i += 1) {
        const res = stepGuidedTour(state, 0.05);
        state = res.state;
        visitedStops.add(state.stopIndex);
      }
      expect(visitedStops.size).toBe(4);
      expect(state.completedLoops).toBeGreaterThanOrEqual(1);

      // Manual jump & cancel
      const jumped = jumpGuidedTourStop(state, 2, [0, 5, 12], [0, 1, 0]);
      expect(jumped.stopIndex).toBe(2);
      expect(jumped.motionPhase).toBe("glide");

      const cancelled = cancelGuidedTour(jumped);
      expect(cancelled.active).toBe(false);
      expect(cancelled.motionPhase).toBe("idle");
    });
  });

  describe("5. Opt-In Procedural Web Audio Kernel eBPF Foley", () => {
    it("starts muted with zero AudioContext created until user clicks opt-in", () => {
      const factorySpy = vi.fn(() => createMockAudioContext().ctx);
      const foley = createEbpfAudioFoley({
        audioContextFactory: factorySpy,
        attachGlobalListeners: false,
      });

      const initial = foley.getState();
      expect(initial.enabled).toBe(false);
      expect(initial.contextCreated).toBe(false);
      expect(initial.silenced).toBe(true);
      expect(factorySpy).not.toHaveBeenCalled();

      // Triggers while muted remain silent no-ops and do not construct AudioContext
      foley.triggerXdpDropTick(0.9, true);
      foley.triggerSockmapGlide(1.2);
      foley.triggerPhaseTransition("ebpf_verify");
      expect(factorySpy).not.toHaveBeenCalled();

      foley.dispose();
    });

    it("falls back cleanly as a safe no-op when AudioContext is absent", () => {
      const foley = createEbpfAudioFoley({
        audioContextFactory: () => null,
        attachGlobalListeners: false,
      });

      expect(foley.toggle()).toBe(false);
      const st = foley.getState();
      expect(st.enabled).toBe(false);
      expect(st.supported).toBe(false);
      expect(st.contextCreated).toBe(false);

      expect(() => {
        foley.triggerXdpDropTick(1.0, true);
        foley.triggerSockmapGlide(1.5);
        foley.triggerPhaseTransition("sub_us_lock");
        foley.triggerTourStopCue(2);
        foley.dispose();
      }).not.toThrow();
    });

    it("lazily constructs AudioContext on enable, plays kernel foley, auto-silences on pause/docs/hidden, and disposes cleanly", () => {
      const mock = createMockAudioContext();
      const factorySpy = vi.fn(() => mock.ctx);
      const foley = createEbpfAudioFoley({
        audioContextFactory: factorySpy,
        attachGlobalListeners: false,
      });

      expect(foley.setEnabled(true)).toBe(true);
      expect(factorySpy).toHaveBeenCalledTimes(1);
      expect(foley.getState().enabled).toBe(true);
      expect(foley.getState().contextCreated).toBe(true);
      expect(foley.getState().silenced).toBe(false);

      // Cleanroom rack airflow bed built (1 noise buffer + 1 buffer source + 1 hum osc)
      expect(mock.calls.createBuffer).toBe(1);
      expect(mock.calls.createBufferSource).toBe(1);

      const oscBefore = mock.calls.oscStarted;
      foley.updatePipelineLoad({
        floodActive: true,
        isEbpfMode: true,
        attackPpsMillions: 40,
        activePhase: "xdp_40m_drop",
      });
      foley.triggerXdpDropTick(0.95, true);
      foley.triggerSockmapGlide(1.4);
      foley.triggerPhaseTransition("ebpf_verify");
      foley.triggerTourStopCue(1);
      expect(mock.calls.oscStarted).toBeGreaterThan(oscBefore);

      // Auto-silence on Docs Drawer open
      foley.setDocsOpen(true);
      expect(foley.getState().silenced).toBe(true);
      expect(foley.getState().pauseReasons).toContain("docs-drawer-open");
      expect(mock.calls.suspend).toBeGreaterThanOrEqual(1);

      // Triggers while silenced do not spawn oscillators
      const oscDuringSilence = mock.calls.oscStarted;
      foley.triggerTourStopCue(2);
      expect(mock.calls.oscStarted).toBe(oscDuringSilence);

      // Resume when Docs closes
      foley.setDocsOpen(false);
      expect(foley.getState().silenced).toBe(false);
      expect(mock.calls.resume).toBeGreaterThanOrEqual(1);

      // Auto-silence on tvt:pause-bg-webgl modal pause & document.hidden
      foley.setModalPaused(true);
      expect(foley.getState().silenced).toBe(true);
      expect(foley.getState().pauseReasons).toContain("modal-webgl-pause");
      foley.setModalPaused(false);
      foley.setDocumentHidden(true);
      expect(foley.getState().silenced).toBe(true);
      expect(foley.getState().pauseReasons).toContain("document-hidden");

      // Clean dispose closes AudioContext and stops sources
      foley.dispose();
      expect(foley.getState().disposed).toBe(true);
      expect(foley.getState().enabled).toBe(false);
      expect(mock.calls.sourceStopped).toBe(1);
      expect(mock.calls.close).toBe(1);
      expect(foley.setEnabled(true)).toBe(false);
    });
  });
});
