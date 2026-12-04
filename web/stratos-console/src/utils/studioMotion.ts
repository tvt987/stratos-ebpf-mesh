export type StudioShortcutAction =
  | { type: "tab"; index: number }
  | { type: "togglePlay" }
  | { type: "resetCamera" }
  | { type: "toggleLocale" }
  | { type: "toggleShortcuts" }
  | { type: "closeShortcuts" };

export interface ShortcutKeyEventLike {
  key: string;
  code?: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  target?: EventTarget | null;
}

export function clampFrameDelta(nowMs: number, lastMs: number, maxDtSeconds = 0.05): number {
  if (lastMs <= 0 || nowMs <= lastMs) return 0;
  return Math.min((nowMs - lastMs) / 1000, maxDtSeconds);
}

export function expDampAlpha(stiffness: number, dtSeconds: number): number {
  if (dtSeconds <= 0 || stiffness <= 0) return 0;
  return 1 - Math.exp(-stiffness * dtSeconds);
}

export interface FpsSample {
  fps: number;
  frameMs: number;
  label: string;
}

export class FpsTelemetryAccumulator {
  private frames = 0;
  private windowStartMs = 0;
  private readonly intervalMs: number;

  constructor(intervalMs = 500) {
    this.intervalMs = Math.max(100, intervalMs);
  }

  reset(nowMs = 0): void {
    this.frames = 0;
    this.windowStartMs = nowMs;
  }

  recordFrame(nowMs: number): FpsSample | null {
    if (this.windowStartMs <= 0) {
      this.windowStartMs = nowMs;
      this.frames = 0;
      return null;
    }
    this.frames += 1;
    const elapsed = nowMs - this.windowStartMs;
    if (elapsed < this.intervalMs) {
      return null;
    }
    const fps = Math.round((this.frames * 1000) / elapsed);
    const frameMs = elapsed / this.frames;
    this.frames = 0;
    this.windowStartMs = nowMs;
    return {
      fps,
      frameMs,
      label: `${fps} FPS | ${frameMs.toFixed(1)} ms`,
    };
  }
}

export function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function isEditableEventTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as {
    tagName?: string;
    isContentEditable?: boolean;
    getAttribute?: (name: string) => string | null;
    closest?: (selector: string) => unknown;
  };
  const tag = typeof el.tagName === "string" ? el.tagName.toUpperCase() : "";
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return true;
  }
  if (el.isContentEditable) {
    return true;
  }
  if (typeof el.getAttribute === "function") {
    const ce = el.getAttribute("contenteditable");
    if (ce !== null && ce !== "false") return true;
  }
  if (typeof el.closest === "function" && el.closest('[contenteditable="true"], [contenteditable=""]')) {
    return true;
  }
  return false;
}

export function matchStudioShortcut(
  ev: ShortcutKeyEventLike,
  tabCount: number,
): StudioShortcutAction | null {
  if (ev.ctrlKey || ev.metaKey || ev.altKey) return null;
  if (isEditableEventTarget(ev.target ?? null)) return null;

  const key = ev.key;
  if (key === "Escape") return { type: "closeShortcuts" };
  if (key === "?") return { type: "toggleShortcuts" };
  if (key === " " || ev.code === "Space") return { type: "togglePlay" };
  if (key === "r" || key === "R") return { type: "resetCamera" };
  if (key === "l" || key === "L") return { type: "toggleLocale" };
  if (/^[1-9]$/.test(key)) {
    const idx = Number(key) - 1;
    if (idx >= 0 && idx < tabCount) {
      return { type: "tab", index: idx };
    }
  }
  return null;
}

export interface DisposableLike {
  dispose: () => void;
}

export interface TraversableSceneLike {
  traverse: (callback: (obj: unknown) => void) => void;
}

export function disposeThreeSceneResources(scene: TraversableSceneLike): {
  geometries: number;
  materials: number;
  textures: number;
} {
  const disposedGeos = new Set<DisposableLike>();
  const disposedMats = new Set<DisposableLike>();
  const disposedTexs = new Set<DisposableLike>();

  scene.traverse((obj) => {
    if (!obj || typeof obj !== "object") return;
    const node = obj as {
      geometry?: DisposableLike;
      material?: DisposableLike | DisposableLike[];
    };
    if (node.geometry && typeof node.geometry.dispose === "function" && !disposedGeos.has(node.geometry)) {
      node.geometry.dispose();
      disposedGeos.add(node.geometry);
    }
    if (node.material) {
      const mats = Array.isArray(node.material) ? node.material : [node.material];
      for (const mat of mats) {
        if (!mat || typeof mat !== "object") continue;
        for (const val of Object.values(mat)) {
          if (
            val &&
            typeof val === "object" &&
            "isTexture" in val &&
            typeof (val as DisposableLike).dispose === "function"
          ) {
            const tex = val as DisposableLike;
            if (!disposedTexs.has(tex)) {
              tex.dispose();
              disposedTexs.add(tex);
            }
          }
        }
        if (typeof mat.dispose === "function" && !disposedMats.has(mat)) {
          mat.dispose();
          disposedMats.add(mat);
        }
      }
    }
  });

  return {
    geometries: disposedGeos.size,
    materials: disposedMats.size,
    textures: disposedTexs.size,
  };
}
