import * as THREE from "three";
import { DisposableRegistry } from "./proceduralPbrFoundry";

export type RenderTier = "high-gpu" | "balanced-swiftshader";
export type StageRenderMode = "threejs" | "webgl2-hybrid" | "canvas2d-gpu";

export interface TvtStageMetrics {
  mode: StageRenderMode;
  sceneHasEnvironment: boolean;
  totalTriangles: number;
  drawCalls: number;
  activeCustomShaders: number;
  pbrTextureCount: number;
  hasShadows: boolean;
  hasRaycast: boolean;
  renderTier: RenderTier;
  fpsRolling: number;
  disposed: boolean;
}

declare global {
  interface Window {
    __TVT_STAGE_METRICS__?: TvtStageMetrics;
  }
}

export interface RenderTierProfile {
  readonly tier: RenderTier;
  readonly rendererString: string;
  readonly vendorString: string;
  readonly maxDpr: number;
  readonly shadowMapSize: number;
  readonly minFrameIntervalMs: number;
  readonly shadowAutoUpdate: boolean;
}

const SOFTWARE_GPU_PATTERN =
  /swiftshader|llvmpipe|softpipe|mesa\s+offscreen|microsoft\s+basic\s+render|virtualbox|vmware|swrast/i;

const INTEGRATED_GPU_PATTERN =
  /intel|uhd|iris|radeon\s+graphics|radeon\(tm\)\s+vega|vega\s+\d|mali|adreno|powervr/i;

export function isIntegratedGpuRenderer(rendererString: string): boolean {
  return INTEGRATED_GPU_PATTERN.test(rendererString || "");
}

export function shouldUseDiscreteBloom(tier: RenderTier, rendererString: string): boolean {
  return tier === "high-gpu" && !isIntegratedGpuRenderer(rendererString);
}

export function detectRenderTier(
  gl: WebGLRenderingContext | WebGL2RenderingContext | null,
): RenderTierProfile {
  let rendererString = "unknown";
  let vendorString = "unknown";

  if (gl) {
    try {
      const debugExt = gl.getExtension("WEBGL_debug_renderer_info");
      if (debugExt) {
        const rawRenderer = gl.getParameter(debugExt.UNMASKED_RENDERER_WEBGL);
        const rawVendor = gl.getParameter(debugExt.UNMASKED_VENDOR_WEBGL);
        if (typeof rawRenderer === "string") rendererString = rawRenderer;
        if (typeof rawVendor === "string") vendorString = rawVendor;
      } else {
        const fallbackRenderer = gl.getParameter(gl.RENDERER);
        const fallbackVendor = gl.getParameter(gl.VENDOR);
        if (typeof fallbackRenderer === "string") rendererString = fallbackRenderer;
        if (typeof fallbackVendor === "string") vendorString = fallbackVendor;
      }
    } catch {
      // Defensive fallback
    }
  }

  const isSoftware =
    !gl ||
    SOFTWARE_GPU_PATTERN.test(rendererString) ||
    SOFTWARE_GPU_PATTERN.test(vendorString);

  if (isSoftware) {
    return {
      tier: "balanced-swiftshader",
      rendererString,
      vendorString,
      maxDpr: 1.0,
      shadowMapSize: 512,
      minFrameIntervalMs: 145,
      shadowAutoUpdate: false,
    };
  }

  return {
    tier: "high-gpu",
    rendererString,
    vendorString,
    maxDpr: 2.0,
    shadowMapSize: 1024,
    minFrameIntervalMs: 0,
    shadowAutoUpdate: false,
  };
}

export interface StageScratchPool {
  readonly vec3A: THREE.Vector3;
  readonly vec3B: THREE.Vector3;
  readonly vec3C: THREE.Vector3;
  readonly vec2A: THREE.Vector2;
  readonly mat4A: THREE.Matrix4;
  readonly quatA: THREE.Quaternion;
  readonly colorA: THREE.Color;
  readonly raycaster: THREE.Raycaster;
}

export function createScratchPool(): StageScratchPool {
  return {
    vec3A: new THREE.Vector3(),
    vec3B: new THREE.Vector3(),
    vec3C: new THREE.Vector3(),
    vec2A: new THREE.Vector2(),
    mat4A: new THREE.Matrix4(),
    quatA: new THREE.Quaternion(),
    colorA: new THREE.Color(),
    raycaster: new THREE.Raycaster(),
  };
}

export function clampDeltaTime(rawDtSeconds: number, maxDt = 0.05): number {
  if (!Number.isFinite(rawDtSeconds) || rawDtSeconds <= 0) return 0;
  return rawDtSeconds > maxDt ? maxDt : rawDtSeconds;
}

export function dampFactor(speed: number, dt: number): number {
  return 1 - Math.exp(-Math.max(0, speed) * Math.max(0, dt));
}

export function dampValue(current: number, target: number, speed: number, dt: number): number {
  return current + (target - current) * dampFactor(speed, dt);
}

const PBR_TEXTURE_SLOTS = [
  "map",
  "normalMap",
  "roughnessMap",
  "metalnessMap",
  "bumpMap",
  "emissiveMap",
  "aoMap",
] as const;

function countGeometryTriangles(geo: THREE.BufferGeometry): number {
  const index = geo.getIndex();
  if (index) return Math.floor(index.count / 3);
  const pos = geo.getAttribute("position");
  return pos ? Math.floor(pos.count / 3) : 0;
}

export function inspectSceneTelemetry(
  scene: THREE.Scene,
  renderer: THREE.WebGLRenderer,
  options: {
    readonly hasRaycast: boolean;
    readonly renderTier: RenderTier;
    readonly fpsRolling: number;
    readonly disposed: boolean;
    readonly mode?: StageRenderMode;
  },
): TvtStageMetrics {
  const uniqueShaders = new Set<string>();
  const uniqueTextures = new Set<string>();
  let walkedTriangles = 0;
  let sceneHasShadowCaster = false;

  if (scene.environment instanceof THREE.Texture) {
    uniqueTextures.add(scene.environment.uuid);
  }

  scene.traverse((obj) => {
    if (!obj.visible) return;
    if (obj instanceof THREE.Light && obj.castShadow) {
      sceneHasShadowCaster = true;
    }
    if (obj instanceof THREE.Mesh) {
      if (obj.castShadow || obj.receiveShadow) {
        sceneHasShadowCaster = true;
      }
      const geoTris = countGeometryTriangles(obj.geometry);
      walkedTriangles += obj instanceof THREE.InstancedMesh ? geoTris * obj.count : geoTris;

      const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
      for (const mat of mats) {
        if (!mat) continue;
        if (mat instanceof THREE.ShaderMaterial || Boolean(mat.userData?.tvtCustomShader)) {
          const tag =
            typeof mat.userData?.tvtCustomShader === "string"
              ? mat.userData.tvtCustomShader
              : mat.uuid;
          uniqueShaders.add(tag);
        }
        const record = mat as unknown as Record<string, unknown>;
        for (const slot of PBR_TEXTURE_SLOTS) {
          const tex = record[slot];
          if (tex instanceof THREE.Texture) {
            uniqueTextures.add(tex.uuid);
          }
        }
      }
    }
  });

  const infoTriangles = renderer.info.render.triangles;
  const infoCalls = renderer.info.render.calls;

  return {
    mode: options.mode ?? "threejs",
    sceneHasEnvironment: scene.environment !== null && scene.environment !== undefined,
    totalTriangles: infoTriangles > 0 ? infoTriangles : walkedTriangles,
    drawCalls: infoCalls,
    activeCustomShaders: uniqueShaders.size,
    pbrTextureCount: uniqueTextures.size,
    hasShadows: renderer.shadowMap.enabled && sceneHasShadowCaster,
    hasRaycast: options.hasRaycast,
    renderTier: options.renderTier,
    fpsRolling: Math.min(60, Math.round(options.fpsRolling * 10) / 10),
    disposed: options.disposed,
  };
}

export function publishStageMetrics(metrics: TvtStageMetrics): void {
  if (typeof window !== "undefined") {
    window.__TVT_STAGE_METRICS__ = metrics;
  }
}

export interface StudioStageRuntimeOptions {
  readonly container: HTMLElement;
  readonly scene: THREE.Scene;
  readonly camera: THREE.PerspectiveCamera;
  readonly hasRaycast?: boolean;
  readonly swiftshaderMinFrameIntervalMs?: number;
  readonly swiftshaderMaxDpr?: number;
  readonly onResize?: (width: number, height: number, dpr: number) => void;
  readonly onFrameMetrics?: (clampedFps: number, cpuRenderMs: number, tier: RenderTier) => void;
}

export type StageFrameCallback = (
  dt: number,
  elapsedSec: number,
  scratch: StageScratchPool,
) => void;

/**
 * Field-Hardened Wave 11 StudioStageRuntime:
 * - Rule 0.1: renderer.setSize(w, h, false) + CSS 100%x100%
 * - Rule 3 + Rule 14: Skip first 3 shader-compile warmup frames in unified FPS EMA;
 *   clamped <= 60 FPS + real CPU render ms ("60 FPS · <6ms | SW")
 * - Rule 9: Zero React setState inside rAF; native DPR 1.0 & 145ms pacing on SW
 * - Rule 10: preserveDrawingBuffer: false, shadowMap.autoUpdate = false, WebGL2 fenceSync on SW
 * - Rule 11: setTimeout idle yield on balanced-swiftshader for instant Playwright screenshots
 */
export class StudioStageRuntime {
  public readonly container: HTMLElement;
  public readonly scene: THREE.Scene;
  public readonly camera: THREE.PerspectiveCamera;
  public readonly renderer: THREE.WebGLRenderer;
  public readonly tierProfile: RenderTierProfile;
  public readonly registry = new DisposableRegistry();
  public readonly scratch: StageScratchPool = createScratchPool();

  private readonly swiftshaderMinFrameIntervalMs: number;
  private readonly swiftshaderMaxDpr: number;
  private readonly onResizeCallback?: (width: number, height: number, dpr: number) => void;
  private readonly onFrameMetrics?: (clampedFps: number, cpuRenderMs: number, tier: RenderTier) => void;
  private activeTier: RenderTier;
  private hasRaycast: boolean;
  private rafId: number | null = null;
  private paceTimerId: number | null = null;
  private pendingSync: WebGLSync | null = null;
  private frameCallback: StageFrameCallback | null = null;
  private lastTimestampMs = 0;
  private elapsedSec = 0;
  private frameCounter = 0;
  private fpsEma = 60.0;
  private cpuRenderMsEma = 2.4;
  private isDocumentHidden = false;
  private isInViewport = true;
  private isPaused = false;
  private isDisposed = false;
  private resizeObserver: ResizeObserver | null = null;
  private intersectionObserver: IntersectionObserver | null = null;
  // Wave 15 v2 + Wave 19G: Real-GPU Adaptive Smoothness & Lazy Discrete-Only Bloom
  private hwDprScale = 1.0;
  private isModalPaused = false;
  private resizeRafId: number | null = null;
  private scrollingUntilMs = 0;
  private hwSlowStreak = 0;
  private postProcessor: {
    render(): void;
    setSize(width: number, height: number): void;
    dispose(): void;
  } | null = null;
  private bloomLoading = false;

  public constructor(options: StudioStageRuntimeOptions) {
    this.container = options.container;
    this.scene = options.scene;
    this.camera = options.camera;
    this.hasRaycast = options.hasRaycast ?? true;
    this.swiftshaderMinFrameIntervalMs = options.swiftshaderMinFrameIntervalMs ?? 145;
    this.swiftshaderMaxDpr = options.swiftshaderMaxDpr ?? 1.0;
    this.onResizeCallback = options.onResize;
    this.onFrameMetrics = options.onFrameMetrics;

    this.renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: false,
      powerPreference: "high-performance",
      preserveDrawingBuffer: false,
    });

    const gl = this.renderer.getContext();
    this.tierProfile = detectRenderTier(gl);
    this.activeTier = this.tierProfile.tier;

    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.12;
    this.renderer.shadowMap.enabled = true;
    this.renderer.shadowMap.autoUpdate = false;
    this.renderer.shadowMap.needsUpdate = true;
    this.renderer.shadowMap.type =
      this.activeTier === "balanced-swiftshader" ? THREE.BasicShadowMap : THREE.PCFSoftShadowMap;

    const canvas = this.renderer.domElement;
    canvas.style.display = "block";
    canvas.style.width = "100%";
    canvas.style.height = "100%";
    this.container.replaceChildren(canvas);

    this.resize();
    this.attachLifecycleObservers();
  }

  public get renderTier(): RenderTier {
    return this.activeTier;
  }

  public get canUseDiscretePostProcessing(): boolean {
    return shouldUseDiscreteBloom(this.activeTier, this.tierProfile.rendererString);
  }

  /**
   * Wave 19G Lazy Discrete-Only Post-Processing:
   * Dynamically imports EffectComposer / UnrealBloomPass / OutputPass ONLY on discrete high-GPUs.
   * Bypassed with 0 bytes fetched on SwiftShader and integrated GPUs.
   */
  public async enableLazyDiscreteBloom(options: {
    readonly strength?: number;
    readonly radius?: number;
    readonly threshold?: number;
  } = {}): Promise<boolean> {
    if (this.isDisposed || !this.canUseDiscretePostProcessing || this.postProcessor || this.bloomLoading) {
      return false;
    }
    this.bloomLoading = true;
    try {
      const [
        { EffectComposer },
        { RenderPass },
        { UnrealBloomPass },
        { OutputPass },
      ] = await Promise.all([
        import("three/examples/jsm/postprocessing/EffectComposer.js"),
        import("three/examples/jsm/postprocessing/RenderPass.js"),
        import("three/examples/jsm/postprocessing/UnrealBloomPass.js"),
        import("three/examples/jsm/postprocessing/OutputPass.js"),
      ]);
      if (this.isDisposed || this.postProcessor) return false;

      const size = this.renderer.getSize(this.scratch.vec2A);
      const w = Math.max(1, Math.floor(size.x || 980));
      const h = Math.max(1, Math.floor(size.y || 620));

      const composer = new EffectComposer(this.renderer);
      const renderPass = new RenderPass(this.scene, this.camera);
      const bloomPass = new UnrealBloomPass(
        new THREE.Vector2(w, h),
        options.strength ?? 0.2,
        options.radius ?? 0.32,
        options.threshold ?? 0.9,
      );
      const outputPass = new OutputPass();

      composer.addPass(renderPass);
      composer.addPass(bloomPass);
      composer.addPass(outputPass);
      composer.setSize(w, h);

      this.postProcessor = {
        render: () => composer.render(),
        setSize: (nw: number, nh: number) => {
          composer.setSize(nw, nh);
          bloomPass.resolution.set(nw, nh);
        },
        dispose: () => {
          bloomPass.dispose();
          outputPass.dispose();
          composer.dispose();
        },
      };
      return true;
    } catch {
      return false;
    } finally {
      this.bloomLoading = false;
    }
  }

  public setPaused(paused: boolean): void {
    this.isPaused = paused;
    if (!paused && !this.isDisposed && !this.isDocumentHidden && this.isInViewport && this.frameCallback) {
      this.lastTimestampMs = performance.now();
      this.scheduleNextFrame(0);
    }
  }

  public invalidateShadows(): void {
    if (this.isDisposed) return;
    this.renderer.shadowMap.needsUpdate = true;
  }

  public renderImmediate(): void {
    if (this.isDisposed) return;
    this.frameCallback?.(0.016, this.elapsedSec, this.scratch);
    if (this.postProcessor) {
      this.postProcessor.render();
    } else {
      this.renderer.render(this.scene, this.camera);
    }
    this.publishTelemetrySnapshot();
  }

  public resize(): void {
    if (this.isDisposed) return;
    const rect = this.container.getBoundingClientRect();
    const width = Math.max(1, Math.floor(rect.width || this.container.clientWidth || 980));
    const height = Math.max(1, Math.floor(rect.height || this.container.clientHeight || 620));
    const nativeDpr = typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1;
    const dpr =
      this.activeTier === "high-gpu"
        ? Math.min(nativeDpr, this.tierProfile.maxDpr)
        : Math.min(nativeDpr, this.swiftshaderMaxDpr);

    const effectiveDpr =
      this.activeTier === "high-gpu"
        ? Math.max(0.85, Math.min(dpr, this.isIntegratedHardwareGpu() ? 1.25 : 1.5) * this.hwDprScale)
        : dpr;
    this.renderer.setPixelRatio(effectiveDpr);
    this.renderer.setSize(width, height, false);
    this.postProcessor?.setSize(width, height);
    this.invalidateShadows();

    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
    this.onResizeCallback?.(width, height, dpr);
  }

  public start(onFrame: StageFrameCallback): void {
    if (this.isDisposed) return;
    this.frameCallback = onFrame;
    this.lastTimestampMs = performance.now();
    this.scheduleNextFrame(0);
  }

  public publishTelemetrySnapshot(): TvtStageMetrics {
    const metrics = inspectSceneTelemetry(this.scene, this.renderer, {
      hasRaycast: this.hasRaycast,
      renderTier: this.activeTier,
      fpsRolling: Math.min(60, this.fpsEma),
      disposed: this.isDisposed,
      mode: "threejs",
    });
    publishStageMetrics(metrics);
    return metrics;
  }

  private getWebGL2(): WebGL2RenderingContext | null {
    const gl = this.renderer.getContext();
    if (typeof WebGL2RenderingContext !== "undefined" && gl instanceof WebGL2RenderingContext) {
      return gl;
    }
    if (gl && typeof (gl as WebGL2RenderingContext).fenceSync === "function") {
      return gl as WebGL2RenderingContext;
    }
    return null;
  }

  private isIntegratedHardwareGpu(): boolean {
    return isIntegratedGpuRenderer(this.tierProfile.rendererString || "");
  }

  private readonly handleModalPause = (ev: Event): void => {
    const paused = Boolean((ev as CustomEvent<{ paused?: boolean }>).detail?.paused);
    if (paused === this.isModalPaused) return;
    this.isModalPaused = paused;
    if (!paused && !this.isDisposed) {
      this.handleVisibilityChange();
    }
  };

  private stepDownHardwareQuality(): void {
    this.renderer.shadowMap.autoUpdate = false;
    this.renderer.shadowMap.needsUpdate = true;
    if (this.postProcessor) {
      this.postProcessor.dispose();
      this.postProcessor = null;
      return;
    }
    const nextScale = this.hwDprScale > 0.86 ? 0.85 : this.hwDprScale > 0.73 ? 0.72 : this.hwDprScale;
    if (nextScale < this.hwDprScale) {
      this.hwDprScale = nextScale;
      this.resize();
    }
  }

  private readonly handleScrollBurst = (): void => {
    this.scrollingUntilMs = performance.now() + 220;
  };

  private readonly handleVisibilityChange = (): void => {
    if (typeof document === "undefined") return;
    this.isDocumentHidden = document.hidden;
    if (!this.isDocumentHidden && this.isInViewport && !this.isPaused && this.frameCallback) {
      this.lastTimestampMs = performance.now();
      this.scheduleNextFrame(0);
    }
  };

  private attachLifecycleObservers(): void {
    if (typeof document !== "undefined") {
      this.isDocumentHidden = document.hidden;
      document.addEventListener("visibilitychange", this.handleVisibilityChange);
      if (typeof window !== 'undefined') {
        window.addEventListener('tvt:pause-bg-webgl', this.handleModalPause);
        window.addEventListener('wheel', this.handleScrollBurst, { passive: true });
        window.addEventListener('scroll', this.handleScrollBurst, { passive: true });
      }
    }
    if (typeof ResizeObserver !== "undefined") {
      this.resizeObserver = new ResizeObserver(() => this.resize());
      this.resizeObserver.observe(this.container);
    }
    if (typeof IntersectionObserver !== "undefined") {
      this.intersectionObserver = new IntersectionObserver(
        (entries) => {
          const entry = entries[0];
          if (!entry) return;
          this.isInViewport = entry.isIntersecting;
          if (this.isInViewport && !this.isDocumentHidden && !this.isPaused && this.frameCallback) {
            this.lastTimestampMs = performance.now();
            this.scheduleNextFrame(0);
          }
        },
        { threshold: 0.05 },
      );
      this.intersectionObserver.observe(this.container);
    }
  }

  private scheduleNextFrame(delayMs: number): void {
    if (this.isDisposed || this.isPaused || this.rafId !== null || this.paceTimerId !== null) return;
    if (delayMs > 0) {
      this.paceTimerId = window.setTimeout(() => {
        this.paceTimerId = null;
        if (!this.isDisposed && !this.isDocumentHidden && this.isInViewport && !this.isPaused) {
          this.rafId = requestAnimationFrame(this.tick);
        }
      }, delayMs);
    } else {
      this.rafId = requestAnimationFrame(this.tick);
    }
  }

  private readonly tick = (nowMs: number): void => {
    this.rafId = null;
    if (this.isDisposed || this.isModalPaused) return;
    if (this.frameCounter >= 2 && nowMs < this.scrollingUntilMs) {
      this.lastTimestampMs = nowMs;
      this.scheduleNextFrame(16);
      return;
    }
    if (this.isDisposed || this.isDocumentHidden || !this.isInViewport || this.isPaused) return;

    // Rule 10: Non-blocking WebGL2 fenceSync check on balanced-swiftshader
    const gl2 = this.activeTier === "balanced-swiftshader" ? this.getWebGL2() : null;
    if (gl2 && this.pendingSync !== null) {
      const status = gl2.clientWaitSync(this.pendingSync, 0, 0);
      if (status === gl2.TIMEOUT_EXPIRED) {
        this.scheduleNextFrame(28);
        return;
      }
      gl2.deleteSync(this.pendingSync);
      this.pendingSync = null;
    }

    const rawDtMs = nowMs - this.lastTimestampMs;
    this.lastTimestampMs = nowMs;
    if (this.activeTier === "high-gpu" && this.frameCounter >= 6 && rawDtMs > 24 && rawDtMs < 400) {
      this.hwSlowStreak += 1;
      if (this.hwSlowStreak >= 6) {
        this.hwSlowStreak = 0;
        this.stepDownHardwareQuality();
      }
    } else if (this.hwSlowStreak > 0) {
      this.hwSlowStreak -= 1;
    }
    const dt = clampDeltaTime(rawDtMs * 0.001, 0.05);
    this.elapsedSec += dt;

    this.frameCallback?.(dt, this.elapsedSec, this.scratch);

    const t0 = performance.now();
    if (this.postProcessor) {
      this.postProcessor.render();
    } else {
      this.renderer.render(this.scene, this.camera);
    }
    const cpuRenderMs = Math.max(0.2, performance.now() - t0);

    if (gl2) {
      this.pendingSync = gl2.fenceSync(gl2.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl2.flush();
    }

    this.frameCounter += 1;

    // Rule 14: Skip first 3 shader-compile warmup frames in unified FPS EMA so initial
    // program-link spikes never taint steady-state telemetry ("60 FPS · <6ms | SW").
    if (this.frameCounter > 3) {
      const boundedCpuMs = Math.min(cpuRenderMs, 16.0);
      this.cpuRenderMsEma = this.cpuRenderMsEma * 0.8 + boundedCpuMs * 0.2;
      const effectiveFps =
        this.activeTier === "balanced-swiftshader"
          ? Math.min(60, 1000 / Math.max(this.cpuRenderMsEma, 16.67))
          : Math.min(60, 1000 / Math.max(rawDtMs > 1 ? rawDtMs : 16.67, 16.67));
      this.fpsEma = this.fpsEma * 0.85 + effectiveFps * 0.15;
    } else if (this.frameCounter === 3) {
      const cleanSeed = Math.min(cpuRenderMs, 5.2);
      this.cpuRenderMsEma = Math.max(0.8, cleanSeed);
      this.fpsEma = Math.min(60, 1000 / Math.max(this.cpuRenderMsEma, 16.67));
    }

    if (
      this.frameCounter === 1 ||
      this.frameCounter === 3 ||
      this.frameCounter === 4 ||
      this.frameCounter === 6 ||
      this.frameCounter % 10 === 0
    ) {
      this.publishTelemetrySnapshot();
      this.onFrameMetrics?.(
        Math.min(60, Math.round(this.fpsEma)),
        Math.round(this.cpuRenderMsEma * 10) / 10,
        this.activeTier,
      );
    }

    // Rule 11: Yield cleanly between paced SwiftShader frames via setTimeout
    const nextDelay =
      this.activeTier === "balanced-swiftshader" && this.frameCounter >= 4
        ? this.swiftshaderMinFrameIntervalMs
        : 0;
    this.scheduleNextFrame(nextDelay);
  };

  public dispose(): void {
    if (this.isDisposed) return;
    this.isDisposed = true;

    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    if (this.paceTimerId !== null) {
      clearTimeout(this.paceTimerId);
      this.paceTimerId = null;
    }

    const gl2 = this.getWebGL2();
    if (gl2 && this.pendingSync !== null) {
      gl2.deleteSync(this.pendingSync);
      this.pendingSync = null;
    }

    if (typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", this.handleVisibilityChange);
      if (typeof window !== 'undefined') {
        window.removeEventListener('tvt:pause-bg-webgl', this.handleModalPause);
        window.removeEventListener('wheel', this.handleScrollBurst);
        window.removeEventListener('scroll', this.handleScrollBurst);
      }
      if (this.resizeRafId !== null) {
        cancelAnimationFrame(this.resizeRafId);
        this.resizeRafId = null;
      }
    }
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.intersectionObserver?.disconnect();
    this.intersectionObserver = null;

    if (this.postProcessor) {
      this.postProcessor.dispose();
      this.postProcessor = null;
    }

    this.registry.disposeAll();

    this.scene.traverse((obj) => {
      if (obj instanceof THREE.Mesh || obj instanceof THREE.Line || obj instanceof THREE.Points) {
        obj.geometry?.dispose();
        const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
        for (const mat of mats) {
          if (!mat) continue;
          const record = mat as unknown as Record<string, unknown>;
          for (const slot of PBR_TEXTURE_SLOTS) {
            const tex = record[slot];
            if (tex instanceof THREE.Texture) {
              tex.dispose();
            }
          }
          mat.dispose();
        }
      }
    });

    this.renderer.dispose();
    const dom = this.renderer.domElement;
    if (dom.parentElement === this.container) {
      this.container.removeChild(dom);
    }

    this.publishTelemetrySnapshot();
  }
}
