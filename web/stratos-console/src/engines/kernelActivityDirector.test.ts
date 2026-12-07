import { describe, expect, it } from "vitest";
import livingActorsSrc from "../graphics/livingKernelActors.ts?raw";
import directorSrc from "./kernelActivityDirector.ts?raw";
import {
  KERNEL_ACTIVITY_PHASES,
  MAX_DIRECTOR_DT_SEC,
  PHASE_TRANSITION_SEC,
  clampDirectorDt,
  computeKernelChoreographyFrame,
  createKernelDirectorState,
  getKernelPhaseSpec,
  getNextKernelPhaseId,
  selectKernelPhase,
  stepKernelDirector,
  toggleKernelAutoCycle,
} from "./kernelActivityDirector";

describe("Wave 18 eBPF Kernel Activity Director Choreography Engine", () => {
  it("defines 4 ordered Living World phases with bilingual EN/VI labels and telemetry", () => {
    expect(KERNEL_ACTIVITY_PHASES).toHaveLength(4);
    expect(KERNEL_ACTIVITY_PHASES.map((p) => p.id)).toEqual([
      "ebpf_verify",
      "xdp_40m_drop",
      "af_xdp_bypass",
      "sub_us_lock",
    ]);
    expect(KERNEL_ACTIVITY_PHASES[0].labelEn).toBe("eBPF Verify");
    expect(KERNEL_ACTIVITY_PHASES[1].labelEn).toBe("XDP 40M Drop");
    expect(KERNEL_ACTIVITY_PHASES[2].labelEn).toBe("AF_XDP Bypass");
    expect(KERNEL_ACTIVITY_PHASES[3].labelEn).toBe("Sub-us Lock");

    for (const phase of KERNEL_ACTIVITY_PHASES) {
      expect(phase.labelVi.length).toBeGreaterThan(4);
      expect(phase.statusEn.length).toBeGreaterThan(10);
      expect(phase.statusVi.length).toBeGreaterThan(10);
      expect(phase.durationSec).toBeGreaterThan(0);
    }
  });

  it("initializes cleanly at ebpf_verify with autoCycle enabled", () => {
    const state = createKernelDirectorState();
    expect(state.activePhase).toBe("ebpf_verify");
    expect(state.previousPhase).toBe("ebpf_verify");
    expect(state.autoCycle).toBe(true);
    expect(state.transitionProgress).toBe(1);
    expect(state.cycleCount).toBe(0);
  });

  it("clamps invalid, negative, and lag-spike delta times to [0, 0.05]", () => {
    expect(clampDirectorDt(-0.2)).toBe(0);
    expect(clampDirectorDt(Number.NaN)).toBe(0);
    expect(clampDirectorDt(Number.POSITIVE_INFINITY)).toBe(0);
    expect(clampDirectorDt(0.016)).toBeCloseTo(0.016, 6);
    expect(clampDirectorDt(2.5)).toBe(MAX_DIRECTOR_DT_SEC);
  });

  it("switches phase on manual click, resets transitionProgress, and pauses autoCycle", () => {
    const init = createKernelDirectorState("ebpf_verify", true);
    const next = selectKernelPhase(init, "xdp_40m_drop");
    expect(next.activePhase).toBe("xdp_40m_drop");
    expect(next.previousPhase).toBe("ebpf_verify");
    expect(next.autoCycle).toBe(false);
    expect(next.transitionProgress).toBe(0);
    expect(next.phaseElapsedSec).toBe(0);

    const toggled = toggleKernelAutoCycle(next);
    expect(toggled.autoCycle).toBe(true);
  });

  it("auto-cycles through all 4 phases in order and increments cycleCount on full loop", () => {
    let state = createKernelDirectorState("ebpf_verify", true);
    const visited = [state.activePhase];

    // Step in clamped 0.05s increments across all 4 phases (4 * 7.5s = 30s -> 600 steps + buffer)
    for (let i = 0; i < 620; i += 1) {
      const prev = state.activePhase;
      state = stepKernelDirector(state, 0.05);
      if (state.activePhase !== prev) {
        visited.push(state.activePhase);
      }
    }

    expect(visited.slice(0, 5)).toEqual([
      "ebpf_verify",
      "xdp_40m_drop",
      "af_xdp_bypass",
      "sub_us_lock",
      "ebpf_verify",
    ]);
    expect(state.cycleCount).toBeGreaterThanOrEqual(1);
    expect(getNextKernelPhaseId("sub_us_lock")).toBe("ebpf_verify");
  });

  it("stays locked on manually selected phase when autoCycle is false", () => {
    let state = selectKernelPhase(createKernelDirectorState(), "af_xdp_bypass");
    for (let i = 0; i < 400; i += 1) {
      state = stepKernelDirector(state, 0.05);
    }
    expect(state.activePhase).toBe("af_xdp_bypass");
    expect(state.transitionProgress).toBe(1);
  });

  it("drives distinct peak choreography intensities for each of the 4 phases", () => {
    const fVerify = computeKernelChoreographyFrame(
      createKernelDirectorState("ebpf_verify", false),
      1.2,
    );
    const fDrop = computeKernelChoreographyFrame(
      createKernelDirectorState("xdp_40m_drop", false),
      1.2,
    );
    const fBypass = computeKernelChoreographyFrame(
      createKernelDirectorState("af_xdp_bypass", false),
      1.2,
    );
    const fLock = computeKernelChoreographyFrame(
      createKernelDirectorState("sub_us_lock", false),
      1.2,
    );

    expect(fVerify.verifierBeamIntensity).toBe(1.0);
    expect(fVerify.turretMode).toBe("verifier_calibrate");

    expect(fDrop.xdpShieldPower).toBe(1.0);
    expect(fDrop.synFloodBurstScale).toBeGreaterThan(1.4);
    expect(fDrop.turretMode).toBe("xdp_intercept_overdrive");

    expect(fBypass.afXdpRailSpeed).toBeGreaterThan(2.4);
    expect(fBypass.afXdpRailGlow).toBe(1.0);
    expect(fBypass.turretMode).toBe("af_xdp_escort");

    expect(fLock.stabilityHaloIntensity).toBe(1.0);
    expect(fLock.turretMode).toBe("sub_us_harmonic_lock");
  });

  it("smoothly blends choreography intensities across transition duration and respects eBPF mode", () => {
    const start = selectKernelPhase(createKernelDirectorState("ebpf_verify", false), "xdp_40m_drop");
    const mid = stepKernelDirector(start, PHASE_TRANSITION_SEC * 0.06);
    const midFrame = computeKernelChoreographyFrame(mid, 0.5, { isEbpfMode: true });
    const verifySpec = getKernelPhaseSpec("ebpf_verify");
    const dropSpec = getKernelPhaseSpec("xdp_40m_drop");

    expect(midFrame.xdpShieldPower).toBeGreaterThan(verifySpec.xdpShieldPower);
    expect(midFrame.xdpShieldPower).toBeLessThan(dropSpec.xdpShieldPower);

    const sidecarDrop = computeKernelChoreographyFrame(
      createKernelDirectorState("xdp_40m_drop", false),
      1.0,
      { isEbpfMode: false },
    );
    expect(sidecarDrop.xdpShieldPower).toBeLessThan(0.5);
  });

  it("enforces Wave 21C ZERO PointLights, authentic non-human robotics actors, zero cartoon humans, and zero emojis", () => {
    expect(livingActorsSrc).not.toMatch(/new\s+THREE\.PointLight\b/);
    expect(livingActorsSrc).toContain("XdpOpticalTurretAlpha");
    expect(livingActorsSrc).toContain("XdpOpticalTurretBeta");
    expect(livingActorsSrc).toContain("EbpfVerifierScannerHead");
    expect(livingActorsSrc).toContain("AfXdpDmaShuttles");
    expect(livingActorsSrc).not.toMatch(
      /KernelSystemsEngineer|hairCap|scleraMat|glassesGroup|jacketMat|skinMat|arFrameMat/,
    );
    expect(livingActorsSrc).not.toMatch(/\p{Extended_Pictographic}/u);
    expect(directorSrc).not.toMatch(/\p{Extended_Pictographic}/u);
  });
});
