import type { KernelActivityPhaseId } from "./kernelActivityDirector";

export type TourStopId =
  | "xdp_turret_console"
  | "nic_xdp_gate"
  | "verifier_sockmap"
  | "pipeline_overview";

export type Vec3Readonly = readonly [number, number, number];

export interface MutableVec3Like {
  x: number;
  y: number;
  z: number;
}

export interface GuidedTourStopSpec {
  readonly id: TourStopId;
  readonly index: number;
  readonly stepCode: string;
  readonly titleEn: string;
  readonly titleVi: string;
  readonly captionEn: string;
  readonly captionVi: string;
  readonly pos: Vec3Readonly;
  readonly look: Vec3Readonly;
  readonly glideDurationSec: number;
  readonly dwellDurationSec: number;
  readonly cutawayEnabled: boolean;
  readonly linkedPhase: KernelActivityPhaseId;
}

export const GUIDED_TOUR_STOPS: readonly GuidedTourStopSpec[] = [
  {
    id: "xdp_turret_console",
    index: 0,
    stepCode: "01",
    titleEn: "XDP Optical Interceptor Turret & Console",
    titleVi: "Tháp Quang Chặn XDP & Trạm Verifier",
    captionEn: "Dual XDP_DROP optical turrets deflecting SYN-flood shards beside the 400GbE bench",
    captionVi: "Tháp quang XDP_DROP kép đánh chặn mảnh SYN-flood cạnh trạm eBPF 400GbE",
    pos: [-2.15, 3.65, 12.95],
    look: [-5.15, 0.42, 3.15],
    glideDurationSec: 1.05,
    dwellDurationSec: 5.0,
    cutawayEnabled: false,
    linkedPhase: "ebpf_verify",
  },
  {
    id: "nic_xdp_gate",
    index: 1,
    stepCode: "02",
    titleEn: "NIC Ring Buffer & XDP Fast-Path Gate",
    titleVi: "Vòng Đệm NIC & Cổng Chặn XDP",
    captionEn: "400GbE QSFP-DD DMA ring & dual XDP interceptor turrets feeding the emerald deflector prism (14 ns/pkt)",
    captionVi: "Vòng DMA 400GbE QSFP-DD và tháp quang XDP kép phối hợp cùng khiên lăng kính lục bảo (14 ns/gói)",
    pos: [-9.2, 4.3, 10.6],
    look: [-6.1, 1.0, 0.15],
    glideDurationSec: 1.45,
    dwellDurationSec: 5.0,
    cutawayEnabled: true,
    linkedPhase: "xdp_40m_drop",
  },
  {
    id: "verifier_sockmap",
    index: 2,
    stepCode: "03",
    titleEn: "Overhead Verifier Gantry & AF_XDP DMA Shuttles",
    titleVi: "Dàn Quét Verifier & Xe Thoi DMA AF_XDP",
    captionEn: "Gliding golden Verifier scanner head above BPF silicon die & cyan-gold AF_XDP shuttle carts bypassing Istio trench",
    captionVi: "Đầu quét Verifier vàng lướt trên chip BPF và xe thoi DMA AF_XDP lam-vàng vượt qua rãnh Istio",
    pos: [3.85, 4.65, 10.2],
    look: [2.0, 1.15, 0.0],
    glideDurationSec: 1.45,
    dwellDurationSec: 5.0,
    cutawayEnabled: true,
    linkedPhase: "af_xdp_bypass",
  },
  {
    id: "pipeline_overview",
    index: 3,
    stepCode: "04",
    titleEn: "Full Kernel Pipeline Overview",
    titleVi: "Toàn Cảnh Đường Ống Kernel 400GbE",
    captionEn: "End-to-end 400GbE NIC-to-Pod datapath with autonomous XDP turrets & DMA shuttles locked under 1 us",
    captionVi: "Toàn cảnh luồng 400GbE NIC-tới-Pod cùng tháp quang XDP và xe thoi DMA khóa độ trễ dưới 1 us",
    pos: [-0.2, 9.1, 21.8],
    look: [-0.15, 0.45, 0.0],
    glideDurationSec: 1.55,
    dwellDurationSec: 5.2,
    cutawayEnabled: false,
    linkedPhase: "sub_us_lock",
  },
] as const;

export type TourMotionPhase = "idle" | "glide" | "dwell";

export interface GuidedTourState {
  readonly active: boolean;
  readonly stopIndex: number;
  readonly motionPhase: TourMotionPhase;
  readonly elapsedInPhaseSec: number;
  readonly fromPos: Vec3Readonly;
  readonly fromLook: Vec3Readonly;
  readonly completedLoops: number;
}

export interface GuidedTourStepResult {
  readonly state: GuidedTourState;
  readonly stopChanged: boolean;
  readonly arrivedAtStop: boolean;
}

export const MIN_TOUR_POLAR_RAD = 0.14;
export const MAX_TOUR_POLAR_RAD = Math.PI * 0.47;

/**
 * C2 quintic smoothstep (Perlin smootherstep):
 * f(0)=0, f(1)=1, f'(0)=f'(1)=0, f''(0)=f''(1)=0.
 */
export function smootherstepC2(rawT: number): number {
  if (!Number.isFinite(rawT) || rawT <= 0) return 0;
  if (rawT >= 1) return 1;
  return rawT * rawT * rawT * (rawT * (rawT * 6 - 15) + 10);
}

/**
 * Shortest signed angular delta in [-PI, PI].
 */
export function shortestAngleDelta(fromRad: number, toRad: number): number {
  const diff = toRad - fromRad;
  return Math.atan2(Math.sin(diff), Math.cos(diff));
}

function clampPolar(phi: number): number {
  return Math.max(MIN_TOUR_POLAR_RAD, Math.min(MAX_TOUR_POLAR_RAD, phi));
}

export interface SphericalOffset {
  readonly radius: number;
  readonly theta: number;
  readonly phi: number;
}

export function offsetToSpherical(
  pos: Vec3Readonly,
  look: Vec3Readonly,
): SphericalOffset {
  const dx = pos[0] - look[0];
  const dy = pos[1] - look[1];
  const dz = pos[2] - look[2];
  const radius = Math.max(0.5, Math.hypot(dx, dy, dz));
  const theta = Math.atan2(dx, dz);
  const cosPhi = Math.max(-1, Math.min(1, dy / radius));
  const phi = clampPolar(Math.acos(cosPhi));
  return { radius, theta, phi };
}

export function getGuidedTourStop(index: number): GuidedTourStopSpec {
  const len = GUIDED_TOUR_STOPS.length;
  const normalized = ((Math.floor(index) % len) + len) % len;
  return GUIDED_TOUR_STOPS[normalized];
}

export function createGuidedTourState(): GuidedTourState {
  const overview = GUIDED_TOUR_STOPS[3];
  return {
    active: false,
    stopIndex: 0,
    motionPhase: "idle",
    elapsedInPhaseSec: 0,
    fromPos: overview.pos,
    fromLook: overview.look,
    completedLoops: 0,
  };
}

export function startGuidedTour(
  currentPos: Vec3Readonly,
  currentLook: Vec3Readonly,
  startIndex = 0,
): GuidedTourState {
  const stop = getGuidedTourStop(startIndex);
  return {
    active: true,
    stopIndex: stop.index,
    motionPhase: "glide",
    elapsedInPhaseSec: 0,
    fromPos: [currentPos[0], currentPos[1], currentPos[2]],
    fromLook: [currentLook[0], currentLook[1], currentLook[2]],
    completedLoops: 0,
  };
}

export function jumpGuidedTourStop(
  state: GuidedTourState,
  targetIndex: number,
  currentPos: Vec3Readonly,
  currentLook: Vec3Readonly,
): GuidedTourState {
  const stop = getGuidedTourStop(targetIndex);
  return {
    active: true,
    stopIndex: stop.index,
    motionPhase: "glide",
    elapsedInPhaseSec: 0,
    fromPos: [currentPos[0], currentPos[1], currentPos[2]],
    fromLook: [currentLook[0], currentLook[1], currentLook[2]],
    completedLoops: state.completedLoops,
  };
}

export function cancelGuidedTour(state: GuidedTourState): GuidedTourState {
  if (!state.active) return state;
  return {
    ...state,
    active: false,
    motionPhase: "idle",
    elapsedInPhaseSec: 0,
  };
}

export function stepGuidedTour(
  state: GuidedTourState,
  rawDtSec: number,
  maxDtSec = 0.25,
): GuidedTourStepResult {
  if (!state.active || !Number.isFinite(rawDtSec) || rawDtSec <= 0) {
    return { state, stopChanged: false, arrivedAtStop: false };
  }

  const dt = Math.min(Math.max(0.001, maxDtSec), rawDtSec);
  const stop = getGuidedTourStop(state.stopIndex);
  const nextElapsed = state.elapsedInPhaseSec + dt;

  if (state.motionPhase === "glide") {
    if (nextElapsed >= stop.glideDurationSec) {
      return {
        state: {
          ...state,
          motionPhase: "dwell",
          elapsedInPhaseSec: nextElapsed - stop.glideDurationSec,
        },
        stopChanged: false,
        arrivedAtStop: true,
      };
    }
    return {
      state: {
        ...state,
        elapsedInPhaseSec: nextElapsed,
      },
      stopChanged: false,
      arrivedAtStop: false,
    };
  }

  // Dwell sub-phase: auto-advance to next stop cleanly
  if (nextElapsed >= stop.dwellDurationSec) {
    const nextIdx = (state.stopIndex + 1) % GUIDED_TOUR_STOPS.length;
    const wrapped = nextIdx === 0;
    return {
      state: {
        active: true,
        stopIndex: nextIdx,
        motionPhase: "glide",
        elapsedInPhaseSec: 0,
        fromPos: stop.pos,
        fromLook: stop.look,
        completedLoops: state.completedLoops + (wrapped ? 1 : 0),
      },
      stopChanged: true,
      arrivedAtStop: false,
    };
  }

  return {
    state: {
      ...state,
      elapsedInPhaseSec: nextElapsed,
    },
    stopChanged: false,
    arrivedAtStop: false,
  };
}

/**
 * Zero-allocation C2 smoothstep spherical + target pose evaluator.
 * Writes directly into pre-allocated outPos & outLook Vector3-compatible structs.
 */
export function evaluateGuidedTourPoseInto(
  state: GuidedTourState,
  outPos: MutableVec3Like,
  outLook: MutableVec3Like,
): void {
  const stop = getGuidedTourStop(state.stopIndex);

  if (!state.active || state.motionPhase === "idle") {
    outPos.x = stop.pos[0];
    outPos.y = stop.pos[1];
    outPos.z = stop.pos[2];
    outLook.x = stop.look[0];
    outLook.y = stop.look[1];
    outLook.z = stop.look[2];
    return;
  }

  if (state.motionPhase === "glide") {
    const rawT = stop.glideDurationSec > 0 ? state.elapsedInPhaseSec / stop.glideDurationSec : 1;
    const u = smootherstepC2(rawT);

    // Smooth target interpolation
    const lx = state.fromLook[0] + (stop.look[0] - state.fromLook[0]) * u;
    const ly = state.fromLook[1] + (stop.look[1] - state.fromLook[1]) * u;
    const lz = state.fromLook[2] + (stop.look[2] - state.fromLook[2]) * u;

    // Spherical offset interpolation around target for clean orbital clearance
    const s0 = offsetToSpherical(state.fromPos, state.fromLook);
    const s1 = offsetToSpherical(stop.pos, stop.look);
    const r = s0.radius + (s1.radius - s0.radius) * u;
    const theta = s0.theta + shortestAngleDelta(s0.theta, s1.theta) * u;
    const phi = clampPolar(s0.phi + (s1.phi - s0.phi) * u);

    const sinPhi = Math.sin(phi);
    outLook.x = lx;
    outLook.y = ly;
    outLook.z = lz;
    outPos.x = lx + r * sinPhi * Math.sin(theta);
    outPos.y = Math.max(1.2, ly + r * Math.cos(phi));
    outPos.z = lz + r * sinPhi * Math.cos(theta);
    return;
  }

  // Dwell sub-phase: locked on stop with ultra-subtle steadicam micro-orbit
  const dwellRamp = smootherstepC2(Math.min(1, state.elapsedInPhaseSec / 0.85));
  const sway = Math.sin(state.elapsedInPhaseSec * 0.65) * 0.026 * dwellRamp;
  const s = offsetToSpherical(stop.pos, stop.look);
  const sinPhi = Math.sin(s.phi);
  const theta = s.theta + sway;

  outLook.x = stop.look[0];
  outLook.y = stop.look[1];
  outLook.z = stop.look[2];
  outPos.x = stop.look[0] + s.radius * sinPhi * Math.sin(theta);
  outPos.y = Math.max(1.2, stop.look[1] + s.radius * Math.cos(s.phi));
  outPos.z = stop.look[2] + s.radius * sinPhi * Math.cos(theta);
}
