import { describe, expect, it, vi } from "vitest";
import {
  FpsTelemetryAccumulator,
  clampFrameDelta,
  disposeThreeSceneResources,
  expDampAlpha,
  isEditableEventTarget,
  matchStudioShortcut,
  prefersReducedMotion,
} from "./studioMotion";

describe("Stratos Wave 9 60/120Hz rAF, Complete Three.js Disposal & VIP Shortcuts", () => {
  it("clamps dt to 0.05s max and resets cleanly on resume", () => {
    expect(clampFrameDelta(1000, 0)).toBe(0);
    expect(clampFrameDelta(1016.67, 1000)).toBeCloseTo(0.01667, 4);
    expect(clampFrameDelta(4200, 1000)).toBe(0.05);
    expect(clampFrameDelta(950, 1000)).toBe(0);
  });

  it("matches exponential damping identically between 60Hz and 120Hz", () => {
    const a60 = expDampAlpha(5.2, 1 / 60);
    const a120 = expDampAlpha(5.2, 1 / 120);
    expect((1 - a120) ** 2).toBeCloseTo(1 - a60, 6);
  });

  it("emits FPS telemetry only after >= 500ms interval", () => {
    const fps = new FpsTelemetryAccumulator(500);
    expect(fps.recordFrame(100)).toBeNull();
    for (let i = 1; i < 30; i += 1) {
      expect(fps.recordFrame(100 + i * 16)).toBeNull();
    }
    const sample = fps.recordFrame(600);
    expect(sample).not.toBeNull();
    expect(sample!.fps).toBe(60);
    expect(sample!.label).toMatch(/60 FPS \| \d+\.\d ms/);
  });

  it("P0 regression: recursively disposes all unique geometries, materials, and textures", () => {
    const geo1 = { dispose: vi.fn() };
    const geo2 = { dispose: vi.fn() };
    const tex = { isTexture: true, dispose: vi.fn() };
    const mat1 = { map: tex, dispose: vi.fn() };
    const mat2 = { dispose: vi.fn() };

    const mockScene = {
      traverse(cb: (obj: unknown) => void) {
        cb({ geometry: geo1, material: mat1 });
        cb({ geometry: geo1, material: [mat1, mat2] });
        cb({ geometry: geo2, material: mat2 });
      },
    };

    const counts = disposeThreeSceneResources(mockScene);
    expect(counts).toEqual({ geometries: 2, materials: 2, textures: 1 });
    expect(geo1.dispose).toHaveBeenCalledTimes(1);
    expect(geo2.dispose).toHaveBeenCalledTimes(1);
    expect(mat1.dispose).toHaveBeenCalledTimes(1);
    expect(mat2.dispose).toHaveBeenCalledTimes(1);
    expect(tex.dispose).toHaveBeenCalledTimes(1);
  });

  it("handles VIP studio keyboard shortcuts while ignoring editable inputs", () => {
    expect(matchStudioShortcut({ key: "1" }, 5)).toEqual({ type: "tab", index: 0 });
    expect(matchStudioShortcut({ key: "4" }, 5)).toEqual({ type: "tab", index: 3 });
    expect(matchStudioShortcut({ key: "5" }, 5)).toEqual({ type: "tab", index: 4 });
    expect(matchStudioShortcut({ key: " ", code: "Space" }, 5)).toEqual({ type: "togglePlay" });
    expect(matchStudioShortcut({ key: "r" }, 5)).toEqual({ type: "resetCamera" });
    expect(matchStudioShortcut({ key: "l" }, 5)).toEqual({ type: "toggleLocale" });
    expect(matchStudioShortcut({ key: "?" }, 5)).toEqual({ type: "toggleShortcuts" });
    expect(matchStudioShortcut({ key: "Escape" }, 5)).toEqual({ type: "closeShortcuts" });

    expect(isEditableEventTarget({ tagName: "INPUT" } as unknown as EventTarget)).toBe(true);
    expect(isEditableEventTarget({ tagName: "TEXTAREA" } as unknown as EventTarget)).toBe(true);
    expect(isEditableEventTarget({ tagName: "SELECT" } as unknown as EventTarget)).toBe(true);
    expect(
      matchStudioShortcut({ key: " ", target: { tagName: "TEXTAREA" } as unknown as EventTarget }, 5),
    ).toBeNull();
    expect(prefersReducedMotion()).toBe(false);
  });
});
