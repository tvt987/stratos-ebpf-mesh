export type KernelActivityPhaseId =
  | "ebpf_verify"
  | "xdp_40m_drop"
  | "af_xdp_bypass"
  | "sub_us_lock";

export type KernelPhaseAccent = "amber" | "crimson" | "cyan" | "emerald";

export type EngineerPoseId =
  | "inspect_console"
  | "point_xdp_gate"
  | "guide_fastpath"
  | "approve_lock";

export interface KernelPhaseSpec {
  readonly id: KernelActivityPhaseId;
  readonly index: number;
  readonly stepCode: string;
  readonly durationSec: number;
  readonly accent: KernelPhaseAccent;
  readonly labelEn: string;
  readonly labelVi: string;
  readonly statusEn: string;
  readonly statusVi: string;
  readonly telemetryTagEn: string;
  readonly telemetryTagVi: string;
  readonly verifierBeamIntensity: number;
  readonly xdpShieldPower: number;
  readonly synFloodBurstScale: number;
  readonly afXdpRailSpeed: number;
  readonly afXdpRailGlow: number;
  readonly stabilityHaloIntensity: number;
  readonly engineerPose: EngineerPoseId;
  readonly consoleAccentHex: number;
  readonly dropRateMpps: number;
  readonly latencyUs: number;
  readonly packetLossPct: number;
}

export const KERNEL_ACTIVITY_PHASES: readonly KernelPhaseSpec[] = [
  {
    id: "ebpf_verify",
    index: 0,
    stepCode: "01",
    durationSec: 7.5,
    accent: "amber",
    labelEn: "eBPF Verify",
    labelVi: "Kiểm Chứng Bytecode eBPF",
    statusEn: "Golden bytecode verifier scanning DAG safety (0 infinite loops)",
    statusVi: "Tia vàng kiểm chứng bytecode eBPF an toàn (0 vòng lặp vô hạn)",
    telemetryTagEn: "DAG SAFE · 0 LOOPS",
    telemetryTagVi: "DAG AN TOÀN · 0 LẶP",
    verifierBeamIntensity: 1.0,
    xdpShieldPower: 0.32,
    synFloodBurstScale: 0.24,
    afXdpRailSpeed: 1.15,
    afXdpRailGlow: 0.36,
    stabilityHaloIntensity: 0.16,
    engineerPose: "inspect_console",
    consoleAccentHex: 0xf59e0b,
    dropRateMpps: 12.4,
    latencyUs: 1.4,
    packetLossPct: 0.0,
  },
  {
    id: "xdp_40m_drop",
    index: 1,
    stepCode: "02",
    durationSec: 7.5,
    accent: "crimson",
    labelEn: "XDP 40M Drop",
    labelVi: "Chặn DDoS 40 Mpps tại NIC",
    statusEn: "Crimson SYN-flood deflected at NIC driver XDP_DROP (40 Mpps, 0% CPU)",
    statusVi: "Lũ SYN đỏ bị chặn tức thì tại khiên XDP_DROP (40 Mpps, 0% CPU)",
    telemetryTagEn: "40.0 MPPS · 0% CPU",
    telemetryTagVi: "40.0 MPPS · 0% CPU",
    verifierBeamIntensity: 0.22,
    xdpShieldPower: 1.0,
    synFloodBurstScale: 1.55,
    afXdpRailSpeed: 1.35,
    afXdpRailGlow: 0.55,
    stabilityHaloIntensity: 0.24,
    engineerPose: "point_xdp_gate",
    consoleAccentHex: 0xf43f5e,
    dropRateMpps: 40.0,
    latencyUs: 0.85,
    packetLossPct: 0.0,
  },
  {
    id: "af_xdp_bypass",
    index: 2,
    stepCode: "03",
    durationSec: 7.5,
    accent: "cyan",
    labelEn: "AF_XDP Bypass",
    labelVi: "Tăng Tốc Zero-Copy",
    statusEn: "Authorized cyan frames accelerate via zero-copy DMA skipping sk_buff",
    statusVi: "Khung mạng xanh vượt tốc DMA Zero-Copy bỏ qua cấp phát sk_buff",
    telemetryTagEn: "ZERO-COPY DMA · 0 SKB",
    telemetryTagVi: "ZERO-COPY DMA · 0 SKB",
    verifierBeamIntensity: 0.34,
    xdpShieldPower: 0.65,
    synFloodBurstScale: 0.35,
    afXdpRailSpeed: 2.65,
    afXdpRailGlow: 1.0,
    stabilityHaloIntensity: 0.38,
    engineerPose: "guide_fastpath",
    consoleAccentHex: 0x22d3ee,
    dropRateMpps: 18.2,
    latencyUs: 0.62,
    packetLossPct: 0.0,
  },
  {
    id: "sub_us_lock",
    index: 3,
    stepCode: "04",
    durationSec: 7.5,
    accent: "emerald",
    labelEn: "Sub-us Lock",
    labelVi: "Độ Trễ Dưới 1 Micro-Giây",
    statusEn: "Emerald stability halo locked: sub-microsecond latency & 0% loss",
    statusVi: "Vòng ổn định lục bảo khóa pha: độ trễ <1us và 0% mất gói",
    telemetryTagEn: "0.48 US · 0% LOSS",
    telemetryTagVi: "0.48 US · 0% MẤT GÓI",
    verifierBeamIntensity: 0.28,
    xdpShieldPower: 0.78,
    synFloodBurstScale: 0.22,
    afXdpRailSpeed: 1.85,
    afXdpRailGlow: 0.82,
    stabilityHaloIntensity: 1.0,
    engineerPose: "approve_lock",
    consoleAccentHex: 0x10b981,
    dropRateMpps: 8.6,
    latencyUs: 0.48,
    packetLossPct: 0.0,
  },
] as const;

export interface KernelDirectorState {
  readonly activePhase: KernelActivityPhaseId;
  readonly previousPhase: KernelActivityPhaseId;
  readonly autoCycle: boolean;
  readonly phaseElapsedSec: number;
  readonly transitionProgress: number;
  readonly cycleCount: number;
}

export interface KernelChoreographyFrame {
  readonly activePhase: KernelActivityPhaseId;
  readonly spec: KernelPhaseSpec;
  readonly transitionAlpha: number;
  readonly verifierBeamIntensity: number;
  readonly verifierSweepU: number;
  readonly xdpShieldPower: number;
  readonly synFloodBurstScale: number;
  readonly afXdpRailSpeed: number;
  readonly afXdpRailGlow: number;
  readonly stabilityHaloIntensity: number;
  readonly engineerPose: EngineerPoseId;
  readonly consoleAccentHex: number;
  readonly phaseProgress01: number;
}

export const PHASE_TRANSITION_SEC = 0.65;
export const MAX_DIRECTOR_DT_SEC = 0.05;

export function getKernelPhaseSpec(phaseId: KernelActivityPhaseId): KernelPhaseSpec {
  const found = KERNEL_ACTIVITY_PHASES.find((p) => p.id === phaseId);
  return found ?? KERNEL_ACTIVITY_PHASES[0];
}

export function getNextKernelPhaseId(phaseId: KernelActivityPhaseId): KernelActivityPhaseId {
  const idx = KERNEL_ACTIVITY_PHASES.findIndex((p) => p.id === phaseId);
  const safeIdx = idx >= 0 ? idx : 0;
  return KERNEL_ACTIVITY_PHASES[(safeIdx + 1) % KERNEL_ACTIVITY_PHASES.length].id;
}

export function createKernelDirectorState(
  initialPhase: KernelActivityPhaseId = "ebpf_verify",
  autoCycle = true,
): KernelDirectorState {
  return {
    activePhase: initialPhase,
    previousPhase: initialPhase,
    autoCycle,
    phaseElapsedSec: 0,
    transitionProgress: 1,
    cycleCount: 0,
  };
}

export function selectKernelPhase(
  state: KernelDirectorState,
  phaseId: KernelActivityPhaseId,
  preserveAutoCycle = false,
): KernelDirectorState {
  if (state.activePhase === phaseId) {
    return {
      ...state,
      autoCycle: preserveAutoCycle ? state.autoCycle : false,
      phaseElapsedSec: 0,
    };
  }
  return {
    activePhase: phaseId,
    previousPhase: state.activePhase,
    autoCycle: preserveAutoCycle ? state.autoCycle : false,
    phaseElapsedSec: 0,
    transitionProgress: 0,
    cycleCount: state.cycleCount,
  };
}

export function toggleKernelAutoCycle(state: KernelDirectorState): KernelDirectorState {
  return {
    ...state,
    autoCycle: !state.autoCycle,
  };
}

export function clampDirectorDt(rawDtSec: number): number {
  if (!Number.isFinite(rawDtSec) || rawDtSec <= 0) return 0;
  return rawDtSec > MAX_DIRECTOR_DT_SEC ? MAX_DIRECTOR_DT_SEC : rawDtSec;
}

export function stepKernelDirector(
  state: KernelDirectorState,
  rawDtSec: number,
): KernelDirectorState {
  const dt = clampDirectorDt(rawDtSec);
  if (dt === 0) return state;

  const spec = getKernelPhaseSpec(state.activePhase);
  const nextTransition = Math.min(1, state.transitionProgress + dt / PHASE_TRANSITION_SEC);
  const nextElapsed = state.phaseElapsedSec + dt;

  if (state.autoCycle && nextElapsed >= spec.durationSec) {
    const nextPhase = getNextKernelPhaseId(state.activePhase);
    const wrapped = nextPhase === KERNEL_ACTIVITY_PHASES[0].id;
    return {
      activePhase: nextPhase,
      previousPhase: state.activePhase,
      autoCycle: true,
      phaseElapsedSec: 0,
      transitionProgress: 0,
      cycleCount: state.cycleCount + (wrapped ? 1 : 0),
    };
  }

  return {
    ...state,
    phaseElapsedSec: nextElapsed,
    transitionProgress: nextTransition,
  };
}

function smoothstep01(t: number): number {
  const c = Math.max(0, Math.min(1, t));
  return c * c * (3 - 2 * c);
}

function lerpNum(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

export function computeKernelChoreographyFrame(
  state: KernelDirectorState,
  elapsedSec: number,
  options: {
    readonly floodActive?: boolean;
    readonly isEbpfMode?: boolean;
  } = {},
): KernelChoreographyFrame {
  const prevSpec = getKernelPhaseSpec(state.previousPhase);
  const curSpec = getKernelPhaseSpec(state.activePhase);
  const alpha = smoothstep01(state.transitionProgress);

  const isEbpf = options.isEbpfMode ?? true;
  const floodBoost = options.floodActive === false ? 0.65 : 1.0;

  const verifierBeamIntensity = lerpNum(
    prevSpec.verifierBeamIntensity,
    curSpec.verifierBeamIntensity,
    alpha,
  );
  const rawXdpShield = lerpNum(prevSpec.xdpShieldPower, curSpec.xdpShieldPower, alpha);
  const xdpShieldPower = isEbpf ? rawXdpShield : rawXdpShield * 0.28;
  const synFloodBurstScale =
    lerpNum(prevSpec.synFloodBurstScale, curSpec.synFloodBurstScale, alpha) * floodBoost;
  const afXdpRailSpeed = lerpNum(prevSpec.afXdpRailSpeed, curSpec.afXdpRailSpeed, alpha);
  const afXdpRailGlow =
    lerpNum(prevSpec.afXdpRailGlow, curSpec.afXdpRailGlow, alpha) * (isEbpf ? 1.0 : 0.35);
  const stabilityHaloIntensity = lerpNum(
    prevSpec.stabilityHaloIntensity,
    curSpec.stabilityHaloIntensity,
    alpha,
  );

  const verifierSweepU = 0.5 + 0.5 * Math.sin(elapsedSec * 2.25);
  const phaseProgress01 = Math.max(
    0,
    Math.min(1, state.phaseElapsedSec / Math.max(0.1, curSpec.durationSec)),
  );

  return {
    activePhase: state.activePhase,
    spec: curSpec,
    transitionAlpha: alpha,
    verifierBeamIntensity,
    verifierSweepU,
    xdpShieldPower,
    synFloodBurstScale,
    afXdpRailSpeed,
    afXdpRailGlow,
    stabilityHaloIntensity,
    engineerPose: curSpec.engineerPose,
    consoleAccentHex: curSpec.consoleAccentHex,
    phaseProgress01,
  };
}
