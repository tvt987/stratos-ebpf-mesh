import type { KernelActivityPhaseId } from "./kernelActivityDirector";

export interface AudioContextLike {
  readonly state: AudioContextState | string;
  readonly currentTime: number;
  readonly sampleRate: number;
  readonly destination: AudioNode;
  createGain(): GainNode;
  createOscillator(): OscillatorNode;
  createBiquadFilter(): BiquadFilterNode;
  createBuffer(numberOfChannels: number, length: number, sampleRate: number): AudioBuffer;
  createBufferSource(): AudioBufferSourceNode;
  resume(): Promise<void> | void;
  suspend(): Promise<void> | void;
  close(): Promise<void> | void;
}

export type AudioContextFactory = () => AudioContextLike | null;

export interface EbpfAudioFoleyOptions {
  readonly audioContextFactory?: AudioContextFactory;
  readonly masterVolume?: number;
  readonly attachGlobalListeners?: boolean;
}

export interface EbpfAudioFoleyState {
  readonly enabled: boolean;
  readonly supported: boolean;
  readonly contextCreated: boolean;
  readonly silenced: boolean;
  readonly disposed: boolean;
  readonly pauseReasons: readonly string[];
}

export interface EbpfAudioFoleyController {
  getState(): EbpfAudioFoleyState;
  setEnabled(nextEnabled: boolean): boolean;
  toggle(): boolean;
  setDocsOpen(open: boolean): void;
  setScenePaused(paused: boolean): void;
  setModalPaused(paused: boolean): void;
  setDocumentHidden(hidden: boolean): void;
  updatePipelineLoad(opts: {
    readonly floodActive: boolean;
    readonly isEbpfMode: boolean;
    readonly attackPpsMillions: number;
    readonly activePhase: KernelActivityPhaseId;
  }): void;
  triggerXdpDropTick(intensity01?: number, isEbpfMode?: boolean): void;
  triggerSockmapGlide(speedScale?: number): void;
  triggerPhaseTransition(phaseId: KernelActivityPhaseId): void;
  triggerTourStopCue(stopIndex: number): void;
  dispose(): void;
}

function defaultAudioContextFactory(): AudioContextLike | null {
  if (typeof window === "undefined") return null;
  const w = window as unknown as {
    AudioContext?: new () => AudioContextLike;
    webkitAudioContext?: new () => AudioContextLike;
  };
  const Ctor = w.AudioContext ?? w.webkitAudioContext;
  if (typeof Ctor !== "function") return null;
  try {
    return new Ctor();
  } catch {
    return null;
  }
}

function clamp01(v: number): number {
  if (!Number.isFinite(v)) return 0;
  return Math.max(0, Math.min(1, v));
}

function safeCancelAndSet(param: AudioParam, value: number, now: number, timeConstant = 0.03): void {
  try {
    if (typeof param.cancelScheduledValues === "function") {
      param.cancelScheduledValues(now);
    }
    if (typeof param.setTargetAtTime === "function") {
      param.setTargetAtTime(value, now, timeConstant);
    } else {
      param.value = value;
    }
  } catch {
    // Defensive guard against mock/closed AudioParams
  }
}

/**
 * Wave 19G Opt-In Procedural Web Audio Linux Kernel XDP / eBPF Pipeline Foley:
 * - Muted by default (zero AudioContext created until user clicks Enable).
 * - Synthesizes cleanroom NIC rack airflow bed, sub-microsecond XDP_DROP packet deflection ticks,
 *   sockmap zero-copy splice glides, and eBPF Verifier Pass harmonic chimes ($0, CSP-safe).
 * - Auto-silences on tvt:pause-bg-webgl, document.hidden, Docs drawer open, scene pause, or dispose().
 */
export function createEbpfAudioFoley(
  options: EbpfAudioFoleyOptions = {},
): EbpfAudioFoleyController {
  const factory = options.audioContextFactory ?? defaultAudioContextFactory;
  const targetMasterVolume = Math.max(0.02, Math.min(0.4, options.masterVolume ?? 0.2));
  const attachGlobal = options.attachGlobalListeners ?? true;

  let enabled = false;
  let supported = true;
  let disposed = false;
  let ctx: AudioContextLike | null = null;
  let masterGain: GainNode | null = null;
  let airflowGain: GainNode | null = null;
  let airflowFilter: BiquadFilterNode | null = null;
  let airflowSource: AudioBufferSourceNode | null = null;
  let rackHumOsc: OscillatorNode | null = null;
  let rackHumGain: GainNode | null = null;

  let isDocsOpen = false;
  let isScenePaused = false;
  let isModalPaused = false;
  let isDocumentHidden = typeof document !== "undefined" ? Boolean(document.hidden) : false;

  let lastDropTickMs = 0;
  let lastSpliceGlideMs = 0;
  let lastChimeMs = 0;

  const getPauseReasons = (): string[] => {
    const reasons: string[] = [];
    if (isDocumentHidden) reasons.push("document-hidden");
    if (isModalPaused) reasons.push("modal-webgl-pause");
    if (isDocsOpen) reasons.push("docs-drawer-open");
    if (isScenePaused) reasons.push("scene-paused");
    return reasons;
  };

  const isEffectivelySilenced = (): boolean => {
    return disposed || !enabled || isDocumentHidden || isModalPaused || isDocsOpen || isScenePaused;
  };

  const syncGainAndPower = (): void => {
    if (!ctx || !masterGain) return;
    const now = ctx.currentTime;
    const silent = isEffectivelySilenced();
    if (silent) {
      safeCancelAndSet(masterGain.gain, 0.0001, now, 0.015);
      if (ctx.state === "running" && typeof ctx.suspend === "function") {
        try {
          const p = ctx.suspend();
          if (p && typeof (p as Promise<void>).catch === "function") {
            (p as Promise<void>).catch(() => undefined);
          }
        } catch {
          // ignore suspend errors
        }
      }
    } else {
      if (ctx.state === "suspended" && typeof ctx.resume === "function") {
        try {
          const p = ctx.resume();
          if (p && typeof (p as Promise<void>).catch === "function") {
            (p as Promise<void>).catch(() => undefined);
          }
        } catch {
          // ignore resume errors
        }
      }
      safeCancelAndSet(masterGain.gain, targetMasterVolume, now, 0.04);
    }
  };

  const buildCleanroomRackBed = (audioCtx: AudioContextLike, dest: GainNode): void => {
    const sampleRate = Math.max(8000, audioCtx.sampleRate || 44100);
    const frameCount = Math.min(sampleRate * 2, 96000);
    const noiseBuffer = audioCtx.createBuffer(1, frameCount, sampleRate);
    if (typeof noiseBuffer.getChannelData === "function") {
      const data = noiseBuffer.getChannelData(0);
      // Pink-tinted cleanroom airflow noise using deterministic PRNG (zero Math.random spikes)
      let seed = 0x517cc1b7;
      let b0 = 0;
      let b1 = 0;
      let b2 = 0;
      for (let i = 0; i < data.length; i += 1) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        const white = (seed / 0xffffffff) * 2 - 1;
        b0 = 0.997 * b0 + white * 0.029;
        b1 = 0.985 * b1 + white * 0.032;
        b2 = 0.95 * b2 + white * 0.048;
        data[i] = (b0 + b1 + b2 + white * 0.08) * 0.42;
      }
    }

    const src = audioCtx.createBufferSource();
    src.buffer = noiseBuffer;
    src.loop = true;

    const band = audioCtx.createBiquadFilter();
    band.type = "bandpass";
    band.frequency.value = 430;
    band.Q.value = 0.85;

    const lp = audioCtx.createBiquadFilter();
    lp.type = "lowpass";
    lp.frequency.value = 940;

    const bedGain = audioCtx.createGain();
    bedGain.gain.value = 0.14;

    src.connect(band);
    band.connect(lp);
    lp.connect(bedGain);
    bedGain.connect(dest);
    src.start(0);

    // Subtle 118 Hz NIC rack fan resonance
    const hum = audioCtx.createOscillator();
    hum.type = "sine";
    hum.frequency.value = 118;
    const hGain = audioCtx.createGain();
    hGain.gain.value = 0.018;
    hum.connect(hGain);
    hGain.connect(dest);
    hum.start(0);

    airflowSource = src;
    airflowFilter = band;
    airflowGain = bedGain;
    rackHumOsc = hum;
    rackHumGain = hGain;
  };

  const ensureContext = (): boolean => {
    if (disposed || !supported) return false;
    if (ctx) return true;
    const created = factory();
    if (!created) {
      supported = false;
      return false;
    }
    try {
      const mGain = created.createGain();
      mGain.gain.value = 0.0001;
      mGain.connect(created.destination);
      buildCleanroomRackBed(created, mGain);
      ctx = created;
      masterGain = mGain;
      return true;
    } catch {
      supported = false;
      ctx = null;
      masterGain = null;
      return false;
    }
  };

  const scheduleTone = (
    startOffsetSec: number,
    durationSec: number,
    freqStart: number,
    freqEnd: number,
    peakGain: number,
    wave: OscillatorType = "sine",
    filterHz?: number,
  ): void => {
    if (!ctx || !masterGain || isEffectivelySilenced()) return;
    const t0 = ctx.currentTime + Math.max(0, startOffsetSec);
    const t1 = t0 + Math.max(0.015, durationSec);

    const osc = ctx.createOscillator();
    osc.type = wave;
    osc.frequency.setValueAtTime(freqStart, t0);
    if (freqEnd !== freqStart) {
      osc.frequency.exponentialRampToValueAtTime(Math.max(40, freqEnd), t1);
    }

    const env = ctx.createGain();
    env.gain.setValueAtTime(0.0001, t0);
    env.gain.linearRampToValueAtTime(peakGain, t0 + Math.min(0.012, durationSec * 0.25));
    env.gain.exponentialRampToValueAtTime(0.0001, t1);

    if (filterHz && filterHz > 0) {
      const flt = ctx.createBiquadFilter();
      flt.type = "bandpass";
      flt.frequency.value = filterHz;
      flt.Q.value = 1.6;
      osc.connect(flt);
      flt.connect(env);
    } else {
      osc.connect(env);
    }

    env.connect(masterGain);
    osc.start(t0);
    osc.stop(t1 + 0.015);
  };

  const handleVisibilityChange = (): void => {
    if (typeof document === "undefined") return;
    isDocumentHidden = Boolean(document.hidden);
    syncGainAndPower();
  };

  const handleModalPause = (ev: Event): void => {
    const paused = Boolean((ev as CustomEvent<{ paused?: boolean }>).detail?.paused);
    isModalPaused = paused;
    syncGainAndPower();
  };

  if (attachGlobal) {
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }
    if (typeof window !== "undefined") {
      window.addEventListener("tvt:pause-bg-webgl", handleModalPause);
    }
  }

  return {
    getState(): EbpfAudioFoleyState {
      return {
        enabled,
        supported,
        contextCreated: ctx !== null,
        silenced: isEffectivelySilenced(),
        disposed,
        pauseReasons: getPauseReasons(),
      };
    },

    setEnabled(nextEnabled: boolean): boolean {
      if (disposed) return false;
      if (!nextEnabled) {
        enabled = false;
        syncGainAndPower();
        return false;
      }
      if (!ensureContext()) {
        enabled = false;
        return false;
      }
      enabled = true;
      syncGainAndPower();
      // Subtle activation harmonic acknowledging opt-in sound
      if (!isEffectivelySilenced()) {
        scheduleTone(0, 0.14, 587.33, 880, 0.08, "sine");
      }
      return true;
    },

    toggle(): boolean {
      return this.setEnabled(!enabled);
    },

    setDocsOpen(open: boolean): void {
      if (isDocsOpen === open) return;
      isDocsOpen = open;
      syncGainAndPower();
    },

    setScenePaused(paused: boolean): void {
      if (isScenePaused === paused) return;
      isScenePaused = paused;
      syncGainAndPower();
    },

    setModalPaused(paused: boolean): void {
      if (isModalPaused === paused) return;
      isModalPaused = paused;
      syncGainAndPower();
    },

    setDocumentHidden(hidden: boolean): void {
      if (isDocumentHidden === hidden) return;
      isDocumentHidden = hidden;
      syncGainAndPower();
    },

    updatePipelineLoad({ floodActive, isEbpfMode, attackPpsMillions, activePhase }): void {
      if (!ctx || !airflowFilter || !airflowGain || !rackHumGain || isEffectivelySilenced()) return;
      const now = ctx.currentTime;
      const load01 = floodActive ? clamp01(attackPpsMillions / 40) : 0.18;
      const phaseBoost = activePhase === "xdp_40m_drop" ? 0.25 : activePhase === "af_xdp_bypass" ? 0.15 : 0;
      const targetFreq = isEbpfMode
        ? 390 + (load01 + phaseBoost) * 260
        : 270 + load01 * 140;
      const targetBedGain = 0.11 + (load01 + phaseBoost) * 0.085;
      safeCancelAndSet(airflowFilter.frequency, targetFreq, now, 0.18);
      safeCancelAndSet(airflowGain.gain, targetBedGain, now, 0.18);
      safeCancelAndSet(rackHumGain.gain, isEbpfMode ? 0.016 : 0.028, now, 0.2);
    },

    triggerXdpDropTick(intensity01 = 0.7, isEbpfMode = true): void {
      if (isEffectivelySilenced() || !ctx) return;
      const nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
      const clamped = clamp01(intensity01);
      const minIntervalMs = isEbpfMode ? 105 - clamped * 30 : 180;
      if (nowMs - lastDropTickMs < minIntervalMs) return;
      lastDropTickMs = nowMs;

      if (isEbpfMode) {
        // Crisp sub-microsecond XDP_DROP metallic deflection tick
        const baseFreq = 2500 + clamped * 680;
        scheduleTone(0, 0.024, baseFreq, 920, 0.045 + clamped * 0.035, "triangle", 1900);
        scheduleTone(0.004, 0.018, 1480, 740, 0.022 + clamped * 0.018, "sine");
      } else {
        // Lower muffled sk_buff / iptables congestion thud
        scheduleTone(0, 0.065, 210, 118, 0.04 + clamped * 0.025, "sine");
      }
    },

    triggerSockmapGlide(speedScale = 1.0): void {
      if (isEffectivelySilenced() || !ctx) return;
      const nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
      if (nowMs - lastSpliceGlideMs < 240) return;
      lastSpliceGlideMs = nowMs;

      const clampedSpeed = Math.max(0.6, Math.min(2.2, speedScale));
      const dur = 0.16 / Math.sqrt(clampedSpeed);
      scheduleTone(0, dur, 520, 980, 0.055, "sine", 860);
      scheduleTone(0.022, dur * 0.9, 780, 1320, 0.03, "triangle", 1120);
    },

    triggerPhaseTransition(phaseId: KernelActivityPhaseId): void {
      if (isEffectivelySilenced() || !ctx) return;
      const nowMs = typeof performance !== "undefined" ? performance.now() : Date.now();
      if (nowMs - lastChimeMs < 140) return;
      lastChimeMs = nowMs;

      if (phaseId === "ebpf_verify") {
        // Clean eBPF Verifier Pass ascending fifth harmonic chime (D5 -> A5)
        scheduleTone(0, 0.2, 587.33, 587.33, 0.075, "sine");
        scheduleTone(0.075, 0.24, 880.0, 880.0, 0.068, "sine");
        scheduleTone(0.075, 0.18, 1760.0, 1760.0, 0.02, "triangle");
      } else if (phaseId === "xdp_40m_drop") {
        // Tight defensive shield lock transient + high-Q deflection tick
        scheduleTone(0, 0.11, 440.0, 659.25, 0.068, "triangle", 760);
        scheduleTone(0.06, 0.03, 2850, 960, 0.055, "triangle", 2000);
      } else if (phaseId === "af_xdp_bypass") {
        // Smooth zero-copy sockmap splice glide (C5 -> C6)
        scheduleTone(0, 0.19, 523.25, 1046.5, 0.068, "sine", 920);
        scheduleTone(0.04, 0.17, 783.99, 1318.5, 0.034, "triangle", 1150);
      } else {
        // sub_us_lock: serene emerald stability triad shimmer (C5 - E5 - G5)
        scheduleTone(0, 0.28, 523.25, 523.25, 0.055, "sine");
        scheduleTone(0.055, 0.3, 659.25, 659.25, 0.052, "sine");
        scheduleTone(0.11, 0.34, 783.99, 783.99, 0.05, "sine");
      }
    },

    triggerTourStopCue(stopIndex: number): void {
      if (isEffectivelySilenced() || !ctx) return;
      const safeIdx = Math.max(0, Math.min(3, Math.floor(stopIndex)));
      const freq = 640 + safeIdx * 85;
      scheduleTone(0, 0.085, freq, freq * 1.12, 0.042, "sine");
    },

    dispose(): void {
      if (disposed) return;
      disposed = true;
      enabled = false;

      if (attachGlobal) {
        if (typeof document !== "undefined") {
          document.removeEventListener("visibilitychange", handleVisibilityChange);
        }
        if (typeof window !== "undefined") {
          window.removeEventListener("tvt:pause-bg-webgl", handleModalPause);
        }
      }

      try {
        airflowSource?.stop();
        airflowSource?.disconnect();
      } catch {
        // ignore stop/disconnect errors
      }
      try {
        rackHumOsc?.stop();
        rackHumOsc?.disconnect();
      } catch {
        // ignore
      }
      try {
        masterGain?.disconnect();
      } catch {
        // ignore
      }
      if (ctx && typeof ctx.close === "function") {
        try {
          const p = ctx.close();
          if (p && typeof (p as Promise<void>).catch === "function") {
            (p as Promise<void>).catch(() => undefined);
          }
        } catch {
          // ignore close errors
        }
      }

      airflowSource = null;
      airflowFilter = null;
      airflowGain = null;
      rackHumOsc = null;
      rackHumGain = null;
      masterGain = null;
      ctx = null;
    },
  };
}
