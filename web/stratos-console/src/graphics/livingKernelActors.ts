import * as THREE from "three";
import type { KernelChoreographyFrame } from "../engines/kernelActivityDirector";
import { dampFactor } from "./studioStageRuntime";

export interface LivingKernelWorldHandle {
  readonly root: THREE.Group;
  readonly pickableTurretConsoleMeshes: THREE.Object3D[];
  update(
    dt: number,
    elapsedSec: number,
    frame: KernelChoreographyFrame,
    isEbpfMode: boolean,
    floodActive?: boolean,
  ): void;
  dispose(): void;
}

interface DmaShuttleUnit {
  progress: number;
  speed: number;
  railIndex: 0 | 1;
  phase: number;
}

interface BurstShardUnit {
  progress: number;
  speed: number;
  laneZ: number;
  heightOffset: number;
  phase: number;
  deflected: boolean;
  deflectTime: number;
  pos: THREE.Vector3;
  vel: THREE.Vector3;
}

interface TurretRig {
  readonly name: string;
  readonly root: THREE.Group;
  readonly yawGroup: THREE.Group;
  readonly pitchGroup: THREE.Group;
  readonly recoilGroup: THREE.Group;
  readonly lidarRing: THREE.Mesh;
  readonly muzzleFlashL: THREE.Mesh;
  readonly muzzleFlashR: THREE.Mesh;
  readonly beamOuter: THREE.Mesh;
  readonly beamCore: THREE.Mesh;
  readonly beamOuterMat: THREE.MeshBasicMaterial;
  readonly beamCoreMat: THREE.MeshBasicMaterial;
  readonly muzzleMat: THREE.MeshBasicMaterial;
  readonly impactGroup: THREE.Group;
  readonly impactRing: THREE.Mesh;
  readonly impactMat: THREE.MeshBasicMaterial;
  readonly pivotWorld: THREE.Vector3;
  readonly zSide: 1 | -1;
  yaw: number;
  pitch: number;
  recoil: number;
  barrelToggle: 1 | -1;
  firePulse: number;
  fireCooldown: number;
  readonly targetWorld: THREE.Vector3;
  readonly hitWorld: THREE.Vector3;
}

interface RailLut {
  readonly samples: number;
  readonly xs: Float32Array;
  readonly ys: Float32Array;
  readonly zs: Float32Array;
  readonly pitches: Float32Array;
}

function shortestAngle(fromRad: number, toRad: number): number {
  const diff = toRad - fromRad;
  return Math.atan2(Math.sin(diff), Math.cos(diff));
}

function buildRailLut(curve: THREE.CatmullRomCurve3, samples = 96): RailLut {
  const xs = new Float32Array(samples + 1);
  const ys = new Float32Array(samples + 1);
  const zs = new Float32Array(samples + 1);
  const pitches = new Float32Array(samples + 1);
  const pt = new THREE.Vector3();
  const tan = new THREE.Vector3();

  for (let i = 0; i <= samples; i += 1) {
    const u = i / samples;
    curve.getPointAt(u, pt);
    curve.getTangentAt(u, tan);
    xs[i] = pt.x;
    ys[i] = pt.y;
    zs[i] = pt.z;
    pitches[i] = Math.atan2(tan.y, Math.max(0.001, tan.x));
  }

  return { samples, xs, ys, zs, pitches };
}

function sampleRailLut(
  lut: RailLut,
  rawU: number,
  outPos: THREE.Vector3,
): number {
  const u = Math.max(0, Math.min(1, rawU));
  const scaled = u * lut.samples;
  const i0 = Math.min(lut.samples - 1, Math.floor(scaled));
  const i1 = i0 + 1;
  const f = scaled - i0;

  outPos.set(
    lut.xs[i0] + (lut.xs[i1] - lut.xs[i0]) * f,
    lut.ys[i0] + (lut.ys[i1] - lut.ys[i0]) * f,
    lut.zs[i0] + (lut.zs[i1] - lut.zs[i0]) * f,
  );
  return lut.pitches[i0] + (lut.pitches[i1] - lut.pitches[i0]) * f;
}

function createConsoleScreenTexture(): THREE.CanvasTexture {
  const width = 512;
  const height = 256;
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");

  if (ctx) {
    // Deep obsidian console screen background
    ctx.fillStyle = "#060c16";
    ctx.fillRect(0, 0, width, height);

    // Subtle precision grid
    ctx.strokeStyle = "rgba(34, 211, 238, 0.12)";
    ctx.lineWidth = 1;
    for (let x = 16; x < width; x += 24) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, height);
      ctx.stroke();
    }
    for (let y = 16; y < height; y += 24) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(width, y);
      ctx.stroke();
    }

    // Header bar
    ctx.fillStyle = "#0e1b2d";
    ctx.fillRect(8, 8, width - 16, 28);
    ctx.strokeStyle = "#22d3ee";
    ctx.lineWidth = 1.5;
    ctx.strokeRect(8, 8, width - 16, 28);

    ctx.fillStyle = "#67e8f9";
    ctx.font = "bold 12px Consolas, monospace";
    ctx.fillText("XDP OPTICAL INTERCEPTOR // eBPF VERIFIER LIVE", 16, 26);

    ctx.fillStyle = "#84cc16";
    ctx.fillText("40.0 MPPS", 418, 26);

    // Left panel: Verifier & Turret interlock checklist
    ctx.fillStyle = "rgba(10, 19, 33, 0.9)";
    ctx.fillRect(10, 44, 178, 154);
    ctx.strokeStyle = "rgba(245, 158, 11, 0.55)";
    ctx.strokeRect(10, 44, 178, 154);

    ctx.fillStyle = "#fbbf24";
    ctx.font = "bold 11px Consolas, monospace";
    ctx.fillText("BPF VERIFIER + TURRETS", 18, 62);

    const checks = [
      "[OK] ACYCLIC CFG DAG",
      "[OK] STACK <= 512B",
      "[OK] TURRET A+B LOCK",
      "[OK] XDP_DROP ARMED",
      "[OK] AF_XDP SHUTTLE",
      "[OK] 0% POD CPU TAX",
    ];
    ctx.font = "11px Consolas, monospace";
    checks.forEach((line, i) => {
      ctx.fillStyle = i < 2 ? "#fde68a" : i === 2 ? "#34d399" : "#86efac";
      ctx.fillText(line, 18, 84 + i * 19);
    });

    // Center panel: XDP Ring-Buffer Circular Gauge
    const cx = 266;
    const cy = 122;
    ctx.strokeStyle = "rgba(34, 211, 238, 0.25)";
    ctx.lineWidth = 10;
    ctx.beginPath();
    ctx.arc(cx, cy, 48, 0, Math.PI * 2);
    ctx.stroke();

    ctx.strokeStyle = "#10b981";
    ctx.lineWidth = 10;
    ctx.beginPath();
    ctx.arc(cx, cy, 48, -Math.PI * 0.75, Math.PI * 0.62);
    ctx.stroke();

    ctx.strokeStyle = "#f43f5e";
    ctx.lineWidth = 5;
    ctx.beginPath();
    ctx.arc(cx, cy, 36, -Math.PI * 0.3, Math.PI * 0.45);
    ctx.stroke();

    ctx.fillStyle = "#f1f5f9";
    ctx.font = "bold 15px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.fillText("RINGBUF", cx, cy - 2);
    ctx.fillStyle = "#67e8f9";
    ctx.font = "bold 12px Consolas, monospace";
    ctx.fillText("0.48 us", cx, cy + 16);
    ctx.textAlign = "left";

    // Right panel: Live packet-drop & DMA shuttle histogram
    ctx.fillStyle = "rgba(10, 19, 33, 0.9)";
    ctx.fillRect(344, 44, 158, 154);
    ctx.strokeStyle = "rgba(34, 211, 238, 0.55)";
    ctx.strokeRect(344, 44, 158, 154);

    ctx.fillStyle = "#67e8f9";
    ctx.font = "bold 11px Consolas, monospace";
    ctx.fillText("NIC DMA TELEMETRY", 352, 62);

    const bars = [0.76, 0.92, 0.84, 0.96, 0.68, 0.88, 0.95, 0.79, 0.9, 0.85];
    bars.forEach((v, idx) => {
      const bx = 354 + idx * 14;
      const bh = Math.round(v * 76);
      ctx.fillStyle = idx % 3 === 1 ? "#f43f5e" : "#22d3ee";
      ctx.fillRect(bx, 156 - bh, 9, bh);
    });

    ctx.fillStyle = "#a3e635";
    ctx.font = "bold 11px Consolas, monospace";
    ctx.fillText("DROP: 40.0M/s  LOSS: 0%", 350, 182);

    // Bottom status strip
    ctx.fillStyle = "#0b1524";
    ctx.fillRect(10, 208, width - 20, 36);
    ctx.strokeStyle = "#10b981";
    ctx.strokeRect(10, 208, width - 20, 36);

    ctx.fillStyle = "#34d399";
    ctx.font = "bold 12px Consolas, monospace";
    ctx.fillText("KERNEL 6.8 // DUAL XDP TURRETS + AF_XDP DMA ACTIVE", 20, 230);
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.anisotropy = 4;
  tex.needsUpdate = true;
  return tex;
}

export function createLivingKernelWorld(options: {
  readonly isSwiftShader?: boolean;
} = {}): LivingKernelWorldHandle {
  const isSw = options.isSwiftShader ?? false;
  const root = new THREE.Group();
  root.name = "StratosLivingKernelWorld";

  const pickableTurretConsoleMeshes: THREE.Object3D[] = [];
  const trackedDisposables: Array<{ dispose(): void }> = [];

  const track = <T extends { dispose(): void }>(res: T): T => {
    trackedDisposables.push(res);
    return res;
  };

  // =========================================================================
  // SHARED HARDWARE MATERIALS (ZERO PointLights, high-readability PBR + emissives)
  // =========================================================================
  const titaniumMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x9fb3cc,
      roughness: 0.24,
      metalness: 0.84,
    }),
  );
  const obsidianMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x162030,
      roughness: 0.4,
      metalness: 0.68,
    }),
  );
  const darkArmorMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x0f1726,
      roughness: 0.34,
      metalness: 0.76,
    }),
  );
  const copperAccentMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xd9822b,
      roughness: 0.26,
      metalness: 0.9,
    }),
  );
  const champagneGoldMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xf6cf6f,
      emissive: 0xd97706,
      emissiveIntensity: 0.62,
      roughness: 0.22,
      metalness: 0.88,
    }),
  );
  const goldEmitterMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xfbbf24,
      emissive: 0xf59e0b,
      emissiveIntensity: 1.35,
      roughness: 0.22,
      metalness: 0.72,
    }),
  );
  const turretEmeraldMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x34d399,
      emissive: 0x10b981,
      emissiveIntensity: 1.65,
      roughness: 0.18,
      metalness: 0.3,
    }),
  );
  const turretLensMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x6ee7b7,
      emissive: 0x059669,
      emissiveIntensity: 1.9,
      roughness: 0.1,
      metalness: 0.25,
    }),
  );
  const cyanGlowMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x22d3ee,
      emissive: 0x06b6d4,
      emissiveIntensity: 1.65,
      roughness: 0.18,
      metalness: 0.25,
    }),
  );
  const laserReticleCoreMat = track(
    new THREE.MeshBasicMaterial({
      color: 0xecfccb,
    }),
  );

  // =========================================================================
  // 1. PRIMARY NON-HUMAN ACTOR: DUAL ARTICULATED XDP-DROP OPTICAL INTERCEPTOR TURRETS
  //    Bolted symmetrically on the 400GbE Copper PCB flanking the NIC DMA RX-Ring
  // =========================================================================
  const sharedFlangeGeo = track(new THREE.CylinderGeometry(0.84, 0.94, 0.22, 8));
  const sharedAnchorBoltGeo = track(new THREE.CylinderGeometry(0.065, 0.065, 0.09, 6));
  const sharedCopperDrumGeo = track(new THREE.CylinderGeometry(0.66, 0.76, 0.34, 16));
  const sharedBaseRingGeo = track(new THREE.TorusGeometry(0.75, 0.038, 8, 24));
  const sharedRiserGeo = track(new THREE.CylinderGeometry(0.46, 0.56, 0.52, 16));
  const sharedSlewCollarGeo = track(new THREE.TorusGeometry(0.51, 0.045, 8, 24));
  const sharedSlewPlateGeo = track(new THREE.CylinderGeometry(0.58, 0.56, 0.16, 12));
  const sharedCheekGeo = track(new THREE.BoxGeometry(0.18, 0.68, 0.58));
  const sharedCheekRibGeo = track(new THREE.BoxGeometry(0.055, 0.56, 0.14));
  const sharedCheekStripGeo = track(new THREE.BoxGeometry(0.045, 0.44, 0.1));
  const sharedCapacitorBankGeo = track(new THREE.BoxGeometry(0.78, 0.44, 0.34));
  const sharedCapCellGeo = track(new THREE.CylinderGeometry(0.068, 0.068, 0.36, 10));
  const sharedLidarMastGeo = track(new THREE.CylinderGeometry(0.08, 0.11, 0.28, 10));
  const sharedLidarDomeGeo = track(new THREE.CylinderGeometry(0.22, 0.27, 0.18, 12));
  const sharedLidarRingGeo = track(new THREE.TorusGeometry(0.26, 0.026, 8, 18));
  const sharedOpticsBlockGeo = track(new THREE.BoxGeometry(0.68, 0.48, 0.88));
  const sharedOpticsCrownGeo = track(new THREE.BoxGeometry(0.56, 0.1, 0.76));
  const sharedLensBezelGeo = track(new THREE.TorusGeometry(0.165, 0.032, 8, 20));
  const sharedLensCoreGeo = track(new THREE.SphereGeometry(0.135, 14, 10));
  const sharedLensPinGeo = track(new THREE.SphereGeometry(0.052, 10, 8));
  const sharedBarrelGeo = track(new THREE.CylinderGeometry(0.086, 0.108, 1.24, 12));
  sharedBarrelGeo.rotateX(Math.PI / 2);
  const sharedBarrelShroudGeo = track(new THREE.BoxGeometry(0.14, 0.23, 0.74));
  const sharedBarrelGuideGeo = track(new THREE.BoxGeometry(0.046, 0.042, 0.88));
  const sharedCoilRingGeo = track(new THREE.TorusGeometry(0.116, 0.022, 8, 16));
  const sharedMuzzleRingGeo = track(new THREE.TorusGeometry(0.096, 0.024, 8, 16));
  const sharedMuzzleFlashGeo = track(new THREE.OctahedronGeometry(0.17, 0));
  const sharedBeamOuterGeo = track(new THREE.CylinderGeometry(0.068, 0.044, 1.0, 10, 1, true));
  const sharedBeamCoreGeo = track(new THREE.CylinderGeometry(0.025, 0.018, 1.0, 8, 1, true));
  const sharedImpactRingGeo = track(new THREE.TorusGeometry(0.32, 0.042, 8, 18));
  const sharedImpactCoreGeo = track(new THREE.OctahedronGeometry(0.16, 0));

  const createXdpOpticalTurret = (
    name: string,
    basePos: readonly [number, number, number],
    zSide: 1 | -1,
    initialYaw: number,
  ): TurretRig => {
    const tRoot = new THREE.Group();
    tRoot.name = name;
    tRoot.position.set(basePos[0], basePos[1], basePos[2]);
    root.add(tRoot);

    // Armored hexagonal/octagonal base flange bolted to PCB
    const flange = new THREE.Mesh(sharedFlangeGeo, darkArmorMat);
    flange.position.y = 0.11;
    flange.castShadow = true;
    flange.receiveShadow = true;
    tRoot.add(flange);
    pickableTurretConsoleMeshes.push(flange);

    for (let i = 0; i < 8; i += 1) {
      const a = (i / 8) * Math.PI * 2 + Math.PI / 8;
      const bolt = new THREE.Mesh(sharedAnchorBoltGeo, champagneGoldMat);
      bolt.position.set(Math.cos(a) * 0.74, 0.23, Math.sin(a) * 0.74);
      tRoot.add(bolt);
    }

    // Copper heat-sink drum + glowing emerald base status ring
    const copperDrum = new THREE.Mesh(sharedCopperDrumGeo, copperAccentMat);
    copperDrum.position.y = 0.38;
    copperDrum.castShadow = true;
    tRoot.add(copperDrum);
    pickableTurretConsoleMeshes.push(copperDrum);

    const baseRing = new THREE.Mesh(sharedBaseRingGeo, turretEmeraldMat);
    baseRing.rotation.x = Math.PI / 2;
    baseRing.position.y = 0.25;
    tRoot.add(baseRing);

    // Titanium armored riser column + slewing gear collar
    const riser = new THREE.Mesh(sharedRiserGeo, titaniumMat);
    riser.position.y = 0.8;
    riser.castShadow = true;
    tRoot.add(riser);
    pickableTurretConsoleMeshes.push(riser);

    const slewCollar = new THREE.Mesh(sharedSlewCollarGeo, obsidianMat);
    slewCollar.rotation.x = Math.PI / 2;
    slewCollar.position.y = 1.04;
    tRoot.add(slewCollar);

    // Azimuth Yaw Gimbal Group (y = 1.12 local)
    const yawGroup = new THREE.Group();
    yawGroup.position.set(0, 1.12, 0);
    yawGroup.rotation.y = initialYaw;
    tRoot.add(yawGroup);

    const slewPlate = new THREE.Mesh(sharedSlewPlateGeo, obsidianMat);
    slewPlate.position.y = 0.08;
    slewPlate.castShadow = true;
    yawGroup.add(slewPlate);

    for (const xSign of [-1, 1]) {
      const cheek = new THREE.Mesh(sharedCheekGeo, darkArmorMat);
      cheek.position.set(xSign * 0.5, 0.44, 0.02);
      cheek.castShadow = true;
      yawGroup.add(cheek);
      pickableTurretConsoleMeshes.push(cheek);

      const rib = new THREE.Mesh(sharedCheekRibGeo, titaniumMat);
      rib.position.set(xSign * 0.6, 0.44, 0.14);
      yawGroup.add(rib);

      const strip = new THREE.Mesh(sharedCheekStripGeo, turretEmeraldMat);
      strip.position.set(xSign * 0.605, 0.45, -0.08);
      yawGroup.add(strip);
    }

    // Rear high-voltage capacitor bank + 3 glowing emerald energy cells
    const capBank = new THREE.Mesh(sharedCapacitorBankGeo, obsidianMat);
    capBank.position.set(0, 0.46, -0.46);
    capBank.castShadow = true;
    yawGroup.add(capBank);

    for (const cx of [-0.22, 0, 0.22]) {
      const cell = new THREE.Mesh(sharedCapCellGeo, cx === 0 ? cyanGlowMat : turretEmeraldMat);
      cell.position.set(cx, 0.52, -0.58);
      yawGroup.add(cell);
    }

    // Top-mounted Rotating Optical Lidar Acquisition Pod
    const lidarMast = new THREE.Mesh(sharedLidarMastGeo, titaniumMat);
    lidarMast.position.set(0, 0.82, -0.34);
    yawGroup.add(lidarMast);

    const lidarDome = new THREE.Mesh(sharedLidarDomeGeo, darkArmorMat);
    lidarDome.position.set(0, 1.0, -0.34);
    yawGroup.add(lidarDome);

    const lidarRing = new THREE.Mesh(sharedLidarRingGeo, turretEmeraldMat);
    lidarRing.rotation.x = Math.PI / 2;
    lidarRing.position.set(0, 1.0, -0.34);
    yawGroup.add(lidarRing);

    // Elevation Pitch Gimbal Group (pivoted inside yoke at y = 0.56)
    const pitchGroup = new THREE.Group();
    pitchGroup.position.set(0, 0.56, 0.04);
    yawGroup.add(pitchGroup);

    const opticsBlock = new THREE.Mesh(sharedOpticsBlockGeo, darkArmorMat);
    opticsBlock.castShadow = true;
    pitchGroup.add(opticsBlock);
    pickableTurretConsoleMeshes.push(opticsBlock);

    const opticsCrown = new THREE.Mesh(sharedOpticsCrownGeo, titaniumMat);
    opticsCrown.position.set(0, 0.27, -0.02);
    pitchGroup.add(opticsCrown);

    // Central Emerald Optical Targeting Aperture (zero human features — pure silicon optics!)
    const lensBezel = new THREE.Mesh(sharedLensBezelGeo, titaniumMat);
    lensBezel.position.set(0, 0.02, 0.45);
    pitchGroup.add(lensBezel);

    const lensCore = new THREE.Mesh(sharedLensCoreGeo, turretLensMat);
    lensCore.position.set(0, 0.02, 0.45);
    lensCore.scale.set(1, 1, 0.42);
    pitchGroup.add(lensCore);

    const lensPin = new THREE.Mesh(sharedLensPinGeo, laserReticleCoreMat);
    lensPin.position.set(0, 0.02, 0.505);
    pitchGroup.add(lensPin);

    // Recoil Group carrying Twin Parallel Optical Deflector Barrels
    const recoilGroup = new THREE.Group();
    pitchGroup.add(recoilGroup);

    const muzzleMat = track(
      new THREE.MeshBasicMaterial({
        color: 0xd9f99d,
        transparent: true,
        opacity: 0.0,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      }),
    );

    const muzzleFlashes: THREE.Mesh[] = [];
    for (const xSign of [-1, 1]) {
      const bx = xSign * 0.34;

      const barrel = new THREE.Mesh(sharedBarrelGeo, titaniumMat);
      barrel.position.set(bx, -0.02, 0.66);
      barrel.castShadow = true;
      recoilGroup.add(barrel);
      pickableTurretConsoleMeshes.push(barrel);

      const shroud = new THREE.Mesh(sharedBarrelShroudGeo, obsidianMat);
      shroud.position.set(bx, -0.02, 0.42);
      recoilGroup.add(shroud);

      const guideStrip = new THREE.Mesh(sharedBarrelGuideGeo, turretEmeraldMat);
      guideStrip.position.set(bx, 0.115, 0.68);
      recoilGroup.add(guideStrip);

      for (const cz of [0.56, 0.84, 1.1]) {
        const coil = new THREE.Mesh(sharedCoilRingGeo, copperAccentMat);
        coil.position.set(bx, -0.02, cz);
        recoilGroup.add(coil);
      }

      const muzzleCrown = new THREE.Mesh(sharedMuzzleRingGeo, turretEmeraldMat);
      muzzleCrown.position.set(bx, -0.02, 1.27);
      recoilGroup.add(muzzleCrown);

      const flash = new THREE.Mesh(sharedMuzzleFlashGeo, muzzleMat);
      flash.position.set(bx, -0.02, 1.35);
      flash.scale.set(0.7, 0.7, 1.35);
      recoilGroup.add(flash);
      muzzleFlashes.push(flash);
    }

    // World-Space Pre-Allocated Optical Deflection Laser Beam & Impact Flare
    const beamOuterMat = track(
      new THREE.MeshBasicMaterial({
        color: 0x10b981,
        transparent: true,
        opacity: 0.0,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
        side: THREE.DoubleSide,
      }),
    );
    const beamCoreMat = track(
      new THREE.MeshBasicMaterial({
        color: 0xecfccb,
        transparent: true,
        opacity: 0.0,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      }),
    );
    const beamOuter = new THREE.Mesh(sharedBeamOuterGeo, beamOuterMat);
    beamOuter.visible = false;
    root.add(beamOuter);

    const beamCore = new THREE.Mesh(sharedBeamCoreGeo, beamCoreMat);
    beamCore.visible = false;
    root.add(beamCore);

    const impactMat = track(
      new THREE.MeshBasicMaterial({
        color: 0x6ee7b7,
        transparent: true,
        opacity: 0.0,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      }),
    );
    const impactGroup = new THREE.Group();
    impactGroup.visible = false;
    root.add(impactGroup);

    const impactRing = new THREE.Mesh(sharedImpactRingGeo, impactMat);
    impactGroup.add(impactRing);

    const impactCore = new THREE.Mesh(sharedImpactCoreGeo, impactMat);
    impactGroup.add(impactCore);

    return {
      name,
      root: tRoot,
      yawGroup,
      pitchGroup,
      recoilGroup,
      lidarRing,
      muzzleFlashL: muzzleFlashes[0],
      muzzleFlashR: muzzleFlashes[1],
      beamOuter,
      beamCore,
      beamOuterMat,
      beamCoreMat,
      muzzleMat,
      impactGroup,
      impactRing,
      impactMat,
      pivotWorld: new THREE.Vector3(basePos[0], basePos[1] + 1.68, basePos[2]),
      zSide,
      yaw: initialYaw,
      pitch: 0.06,
      recoil: 0,
      barrelToggle: 1,
      firePulse: 0.65,
      fireCooldown: zSide === 1 ? 0.05 : 0.22,
      targetWorld: new THREE.Vector3(-5.35, 1.05, zSide * 0.65),
      hitWorld: new THREE.Vector3(-5.35, 1.05, zSide * 0.65),
    };
  };

  // Turret Alpha (Front Foreground Hero on Copper PCB) & Turret Beta (Rear Flank Twin)
  const turretAlpha = createXdpOpticalTurret("XdpOpticalTurretAlpha", [-6.25, -0.74, 3.65], 1, 2.86);
  const turretBeta = createXdpOpticalTurret("XdpOpticalTurretBeta", [-6.55, -0.74, -3.65], -1, 0.32);
  const turrets: readonly TurretRig[] = [turretAlpha, turretBeta];

  // =========================================================================
  // 2. ILLUMINATED XDP INTERCEPTOR & eBPF VERIFIER TELEMETRY CONSOLE
  //    Centered cleanly on a tailored front-left anti-static bay (zero empty human gap!)
  // =========================================================================
  const bayGroup = new THREE.Group();
  bayGroup.position.set(-4.15, -2.26, 6.38);
  root.add(bayGroup);

  const bayDeck = new THREE.Mesh(
    track(new THREE.BoxGeometry(3.25, 0.08, 1.72)),
    obsidianMat,
  );
  bayDeck.position.y = 0.04;
  bayDeck.receiveShadow = true;
  bayGroup.add(bayDeck);

  const bayTrimMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x22d3ee,
      emissive: 0x06b6d4,
      emissiveIntensity: 1.15,
      roughness: 0.25,
      metalness: 0.3,
    }),
  );
  const bayTrimFront = new THREE.Mesh(
    track(new THREE.BoxGeometry(3.12, 0.03, 0.055)),
    bayTrimMat,
  );
  bayTrimFront.position.set(0, 0.085, 0.82);
  bayGroup.add(bayTrimFront);

  const bayTrimBack = new THREE.Mesh(
    track(new THREE.BoxGeometry(3.12, 0.03, 0.055)),
    bayTrimMat,
  );
  bayTrimBack.position.set(0, 0.085, -0.82);
  bayGroup.add(bayTrimBack);

  const consoleRoot = new THREE.Group();
  consoleRoot.name = "EbpfVerifierConsole";
  consoleRoot.position.set(-4.15, -2.18, 6.38);
  consoleRoot.rotation.y = 0.16;
  root.add(consoleRoot);

  const consolePlinth = new THREE.Mesh(
    track(new THREE.BoxGeometry(2.22, 0.16, 1.1)),
    titaniumMat,
  );
  consolePlinth.position.set(0, 0.08, 0);
  consolePlinth.castShadow = true;
  consolePlinth.receiveShadow = true;
  consoleRoot.add(consolePlinth);
  pickableTurretConsoleMeshes.push(consolePlinth);

  const consoleColumn = new THREE.Mesh(
    track(new THREE.BoxGeometry(1.52, 1.44, 0.74)),
    obsidianMat,
  );
  consoleColumn.position.set(0, 0.86, -0.05);
  consoleColumn.castShadow = true;
  consoleRoot.add(consoleColumn);
  pickableTurretConsoleMeshes.push(consoleColumn);

  // Copper thermal cooling fins on console pedestal
  const consoleFinGeo = track(new THREE.BoxGeometry(1.6, 0.05, 0.12));
  for (let i = 0; i < 4; i += 1) {
    const fin = new THREE.Mesh(consoleFinGeo, copperAccentMat);
    fin.position.set(0, 0.46 + i * 0.22, 0.29);
    consoleRoot.add(fin);
  }

  // Slanted Illuminated Control Desk
  const consoleDesk = new THREE.Mesh(
    track(new THREE.BoxGeometry(2.32, 0.18, 1.08)),
    obsidianMat,
  );
  consoleDesk.position.set(0, 1.64, 0.12);
  consoleDesk.rotation.x = 0.22;
  consoleDesk.castShadow = true;
  consoleRoot.add(consoleDesk);

  const consoleAccentMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xf59e0b,
      emissive: 0xf59e0b,
      emissiveIntensity: 1.45,
      roughness: 0.2,
      metalness: 0.2,
    }),
  );
  const deckKeyStrip = new THREE.Mesh(
    track(new THREE.BoxGeometry(1.36, 0.03, 0.34)),
    consoleAccentMat,
  );
  deckKeyStrip.position.set(-0.28, 1.74, 0.22);
  deckKeyStrip.rotation.x = 0.22;
  consoleRoot.add(deckKeyStrip);

  const ringDial = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.18, 0.2, 0.07, 20)),
    titaniumMat,
  );
  ringDial.position.set(0.68, 1.76, 0.2);
  ringDial.rotation.x = 0.22;
  consoleRoot.add(ringDial);

  const ringDialGlow = new THREE.Mesh(
    track(new THREE.TorusGeometry(0.2, 0.022, 8, 24)),
    cyanGlowMat,
  );
  ringDialGlow.position.set(0.68, 1.78, 0.2);
  ringDialGlow.rotation.x = Math.PI / 2 + 0.22;
  consoleRoot.add(ringDialGlow);

  // Tilted Illuminated Holographic Display Monitor
  const screenTex = track(createConsoleScreenTexture());
  const screenMat = track(
    new THREE.MeshBasicMaterial({
      map: screenTex,
    }),
  );
  const screenHousing = new THREE.Mesh(
    track(new THREE.BoxGeometry(2.34, 1.2, 0.1)),
    obsidianMat,
  );
  screenHousing.position.set(0, 2.26, -0.28);
  screenHousing.rotation.x = -0.26;
  screenHousing.castShadow = true;
  consoleRoot.add(screenHousing);
  pickableTurretConsoleMeshes.push(screenHousing);

  const screenFace = new THREE.Mesh(
    track(new THREE.PlaneGeometry(2.18, 1.06)),
    screenMat,
  );
  screenFace.position.set(0, 0, 0.056);
  screenHousing.add(screenFace);

  const consoleBeacon = new THREE.Mesh(
    track(new THREE.BoxGeometry(2.24, 0.065, 0.08)),
    consoleAccentMat,
  );
  consoleBeacon.position.set(0, 0.635, 0.02);
  screenHousing.add(consoleBeacon);

  // Twin Optical Fiber Umbilicals wiring Console to BOTH the 400GbE Copper PCB & Turret Alpha
  const umbilicalMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x22d3ee,
      emissive: 0x06b6d4,
      emissiveIntensity: 1.2,
      roughness: 0.28,
      metalness: 0.3,
    }),
  );
  const pcbUmbilicalCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(-4.05, -1.65, 5.92),
    new THREE.Vector3(-4.15, -1.78, 5.42),
    new THREE.Vector3(-4.25, -1.14, 4.92),
  ]);
  root.add(
    new THREE.Mesh(
      track(new THREE.TubeGeometry(pcbUmbilicalCurve, 24, 0.055, 10, false)),
      umbilicalMat,
    ),
  );

  const turretLinkMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x34d399,
      emissive: 0x10b981,
      emissiveIntensity: 1.25,
      roughness: 0.26,
      metalness: 0.3,
    }),
  );
  const turretUmbilicalCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(-4.95, -1.7, 6.08),
    new THREE.Vector3(-5.78, -1.88, 5.55),
    new THREE.Vector3(-6.22, -1.16, 4.9),
    new THREE.Vector3(-6.25, -0.58, 4.35),
  ]);
  root.add(
    new THREE.Mesh(
      track(new THREE.TubeGeometry(turretUmbilicalCurve, 28, 0.052, 10, false)),
      turretLinkMat,
    ),
  );

  // =========================================================================
  // 3. EMERALD XDP_DROP SHIELD EMITTER RINGS & CRIMSON SYN-FLOOD BURST SHARDS
  // =========================================================================
  const xdpShieldGroup = new THREE.Group();
  xdpShieldGroup.position.set(-4.35, -0.74, 0);
  xdpShieldGroup.rotation.y = 0.36;
  root.add(xdpShieldGroup);

  const emeraldShieldRingMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x10b981,
      transparent: true,
      opacity: 0.84,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }),
  );
  const outerShieldRing = new THREE.Mesh(
    track(new THREE.TorusGeometry(2.14, 0.075, 10, 8)),
    emeraldShieldRingMat,
  );
  outerShieldRing.rotation.y = Math.PI / 2;
  outerShieldRing.position.set(0, 1.85, 0);
  xdpShieldGroup.add(outerShieldRing);

  const shieldCurtainMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x10b981,
      transparent: true,
      opacity: 0.22,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
      side: THREE.DoubleSide,
    }),
  );
  const shieldCurtain = new THREE.Mesh(
    track(new THREE.CircleGeometry(2.05, 8)),
    shieldCurtainMat,
  );
  shieldCurtain.rotation.y = Math.PI / 2;
  shieldCurtain.position.set(-0.14, 1.85, 0);
  xdpShieldGroup.add(shieldCurtain);

  const impactPulseRingMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x34d399,
      transparent: true,
      opacity: 0.68,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }),
  );
  const impactPulseRing = new THREE.Mesh(
    track(new THREE.TorusGeometry(1.5, 0.085, 10, 24)),
    impactPulseRingMat,
  );
  impactPulseRing.rotation.y = Math.PI / 2;
  impactPulseRing.position.set(-0.22, 1.82, 0);
  xdpShieldGroup.add(impactPulseRing);

  // 4 Emerald Emitter Nodes mounted on XDP stanchion corners
  const emitterNodeGeo = track(new THREE.OctahedronGeometry(0.16, 0));
  const emitterNodeMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x34d399,
      emissive: 0x10b981,
      emissiveIntensity: 1.8,
      roughness: 0.18,
      metalness: 0.25,
    }),
  );
  const emitterOffsets: Array<[number, number]> = [
    [0.72, -2.55],
    [0.72, 2.55],
    [2.98, -2.55],
    [2.98, 2.55],
  ];
  for (const [ey, ez] of emitterOffsets) {
    const node = new THREE.Mesh(emitterNodeGeo, emitterNodeMat);
    node.position.set(-0.28, ey, ez);
    xdpShieldGroup.add(node);
  }

  // Crimson SYN-Flood DDoS Burst Shards tracked & deflected by Dual XDP Turrets + Prism
  const SHARD_COUNT = isSw ? 34 : 54;
  const shardGeo = track(new THREE.ConeGeometry(0.14, 0.44, 4));
  shardGeo.rotateZ(-Math.PI / 2);
  const shardMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xfb7185,
      emissive: 0xf43f5e,
      emissiveIntensity: 2.0,
      roughness: 0.2,
      metalness: 0.15,
    }),
  );
  const shardInst = new THREE.InstancedMesh(shardGeo, shardMat, SHARD_COUNT);
  root.add(shardInst);

  const shards: BurstShardUnit[] = Array.from({ length: SHARD_COUNT }, (_, i) => ({
    progress: i / SHARD_COUNT,
    speed: 0.46 + (i % 6) * 0.048,
    laneZ: Math.sin(i * 2.13) * 1.85,
    heightOffset: Math.cos(i * 1.57) * 0.62,
    phase: i * 1.31,
    deflected: false,
    deflectTime: 0,
    pos: new THREE.Vector3(-6.2, 1.05, Math.sin(i * 2.13) * 1.6),
    vel: new THREE.Vector3(),
  }));

  // =========================================================================
  // 4. OVERHEAD eBPF VERIFIER LASER-SCANNER GANTRY & ARTICULATED SCANNER HEAD
  // =========================================================================
  const verifierGroup = new THREE.Group();
  verifierGroup.name = "EbpfVerifierGantry";
  verifierGroup.position.set(1.95, 1.58, 0);
  root.add(verifierGroup);

  // 4-Post CNC Precision Verifier Arch Frame over BPF Silicon Die
  const archPostGeo = track(new THREE.BoxGeometry(0.16, 2.08, 0.16));
  const archFootGeo = track(new THREE.BoxGeometry(0.28, 0.1, 0.28));
  const archCapGeo = track(new THREE.BoxGeometry(0.24, 0.12, 0.24));
  for (const xSign of [-1, 1]) {
    for (const zSign of [-1, 1]) {
      const post = new THREE.Mesh(archPostGeo, darkArmorMat);
      post.position.set(xSign * 1.62, 1.02, zSign * 1.72);
      post.castShadow = true;
      verifierGroup.add(post);

      const foot = new THREE.Mesh(archFootGeo, titaniumMat);
      foot.position.set(xSign * 1.62, 0.04, zSign * 1.72);
      verifierGroup.add(foot);

      const cap = new THREE.Mesh(archCapGeo, copperAccentMat);
      cap.position.set(xSign * 1.62, 2.08, zSign * 1.72);
      verifierGroup.add(cap);
    }
  }

  const railBeamGeo = track(new THREE.BoxGeometry(3.48, 0.13, 0.18));
  const railGlowStripGeo = track(new THREE.BoxGeometry(3.26, 0.035, 0.045));
  for (const zSign of [-1, 1]) {
    const crossbar = new THREE.Mesh(railBeamGeo, titaniumMat);
    crossbar.position.set(0, 2.08, zSign * 1.72);
    verifierGroup.add(crossbar);

    const glowStrip = new THREE.Mesh(railGlowStripGeo, goldEmitterMat);
    glowStrip.position.set(0, 2.15, zSign * 1.72);
    verifierGroup.add(glowStrip);
  }

  // Primary X-axis Gliding Gantry Bridge
  const verifierCarriage = new THREE.Group();
  verifierCarriage.position.set(0, 2.08, 0);
  verifierGroup.add(verifierCarriage);

  const bridgeSpine = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.22, 0.14, 3.64)),
    obsidianMat,
  );
  verifierCarriage.add(bridgeSpine);

  const bridgeGoldRail = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.1, 0.05, 3.5)),
    goldEmitterMat,
  );
  bridgeGoldRail.position.y = 0.09;
  verifierCarriage.add(bridgeGoldRail);

  // Articulated Overhead Golden Verifier Scanner Head (glides transversely along Z!)
  const verifierScannerHead = new THREE.Group();
  verifierScannerHead.name = "EbpfVerifierScannerHead";
  verifierScannerHead.position.set(0, -0.14, 0);
  verifierCarriage.add(verifierScannerHead);

  const scannerPodBody = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.56, 0.28, 0.68)),
    darkArmorMat,
  );
  scannerPodBody.castShadow = true;
  verifierScannerHead.add(scannerPodBody);

  const scannerCrown = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.46, 0.08, 0.56)),
    champagneGoldMat,
  );
  scannerCrown.position.y = 0.17;
  verifierScannerHead.add(scannerCrown);

  // Side servo canisters on the Scanner Head
  const servoGeo = track(new THREE.CylinderGeometry(0.09, 0.09, 0.34, 10));
  servoGeo.rotateZ(Math.PI / 2);
  for (const zSign of [-1, 1]) {
    const servo = new THREE.Mesh(servoGeo, copperAccentMat);
    servo.position.set(0, 0.02, zSign * 0.42);
    verifierScannerHead.add(servo);
  }

  // Triple downward Golden Optical Verifier Lens Barrels
  const verifierLensGeo = track(new THREE.CylinderGeometry(0.065, 0.082, 0.22, 12));
  for (const lz of [-0.18, 0, 0.18]) {
    const lens = new THREE.Mesh(verifierLensGeo, goldEmitterMat);
    lens.position.set(0, -0.2, lz);
    verifierScannerHead.add(lens);
  }

  // Counter-rotating Golden DAG Collimator Ring underneath Scanner Head
  const verifierCollimator = new THREE.Mesh(
    track(new THREE.TorusGeometry(0.32, 0.026, 8, 20)),
    goldEmitterMat,
  );
  verifierCollimator.rotation.x = Math.PI / 2;
  verifierCollimator.position.y = -0.32;
  verifierScannerHead.add(verifierCollimator);

  // Volumetric Golden Bytecode-Verifier Laser Curtain & Focused Scanner Cone
  const verifierBeamMat = track(
    new THREE.MeshBasicMaterial({
      color: 0xfbbf24,
      transparent: true,
      opacity: 0.42,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
      side: THREE.DoubleSide,
    }),
  );
  const verifierLaserSheet = new THREE.Mesh(
    track(new THREE.PlaneGeometry(2.5, 1.72)),
    verifierBeamMat,
  );
  verifierLaserSheet.rotation.y = Math.PI / 2;
  verifierLaserSheet.position.set(0, -0.94, 0);
  verifierCarriage.add(verifierLaserSheet);

  const verifierScanCone = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.09, 0.82, 1.56, 4, 1, true)),
    verifierBeamMat,
  );
  verifierScanCone.rotation.y = Math.PI / 4;
  verifierScanCone.position.set(0, -1.06, 0);
  verifierScannerHead.add(verifierScanCone);

  const verifierFloorLineMat = track(
    new THREE.MeshBasicMaterial({
      color: 0xfef08a,
      transparent: true,
      opacity: 0.9,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }),
  );
  const verifierFloorLine = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.11, 0.048, 2.5)),
    verifierFloorLineMat,
  );
  verifierFloorLine.position.set(0, -1.68, 0);
  verifierCarriage.add(verifierFloorLine);

  // Live DAG Verification Target Reticle gliding across the BPF Silicon Die
  const verifierReticle = new THREE.Mesh(
    track(new THREE.TorusGeometry(0.42, 0.032, 8, 16)),
    verifierFloorLineMat,
  );
  verifierReticle.rotation.x = Math.PI / 2;
  verifierReticle.position.set(0, -1.52, 0);
  verifierScannerHead.add(verifierReticle);

  // Counter-rotating Golden Verifier Lock Ring around BPF Silicon Die
  const verifierLockRingMat = track(
    new THREE.MeshBasicMaterial({
      color: 0xf59e0b,
      transparent: true,
      opacity: 0.62,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }),
  );
  const verifierLockRing = new THREE.Mesh(
    track(new THREE.TorusGeometry(1.52, 0.04, 8, 32)),
    verifierLockRingMat,
  );
  verifierLockRing.rotation.x = Math.PI / 2;
  verifierLockRing.position.set(0, 0.62, 0);
  verifierGroup.add(verifierLockRing);

  // =========================================================================
  // 5. SECONDARY NON-HUMAN ACTOR: ZERO-COPY AF_XDP DMA SHUTTLE CARTS
  //    Autonomous cyan-gold mag-lev packet carriages zipping along bypass rails
  // =========================================================================
  const afXdpRailMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x34d399,
      emissive: 0x10b981,
      emissiveIntensity: 1.4,
      roughness: 0.18,
      metalness: 0.35,
      transparent: true,
      opacity: 0.85,
    }),
  );

  const railLuts: RailLut[] = [];
  for (const zSign of [-1, 1] as const) {
    const railCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-7.05, 0.78, zSign * 1.48),
      new THREE.Vector3(-3.2, 1.56, zSign * 1.48),
      new THREE.Vector3(1.95, 1.92, zSign * 1.48),
      new THREE.Vector3(6.1, 1.64, zSign * 1.48),
      new THREE.Vector3(7.55, 1.12, zSign * 1.48),
    ]);
    railLuts.push(buildRailLut(railCurve, 96));

    const railMesh = new THREE.Mesh(
      track(new THREE.TubeGeometry(railCurve, 48, 0.056, 10, false)),
      afXdpRailMat,
    );
    root.add(railMesh);
  }

  const shuttleGroup = new THREE.Group();
  shuttleGroup.name = "AfXdpDmaShuttles";
  root.add(shuttleGroup);

  const SHUTTLE_COUNT = isSw ? 12 : 18;

  // Layer 1: Machined Obsidian-Titanium Aerodynamic Carriage Hull
  const shuttleChassisGeo = track(new THREE.BoxGeometry(0.86, 0.18, 0.36));
  const shuttleChassisMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x1c283d,
      roughness: 0.3,
      metalness: 0.82,
    }),
  );
  const shuttleChassisInst = new THREE.InstancedMesh(
    shuttleChassisGeo,
    shuttleChassisMat,
    SHUTTLE_COUNT,
  );
  shuttleGroup.add(shuttleChassisInst);

  // Layer 2: High-Luminance Glowing Cyan DMA Payload Core Capsule
  const shuttleCoreGeo = track(new THREE.BoxGeometry(0.62, 0.17, 0.28));
  const shuttleCoreMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x22d3ee,
      emissive: 0x06b6d4,
      emissiveIntensity: 2.55,
      roughness: 0.1,
      metalness: 0.15,
    }),
  );
  const shuttleCoreInst = new THREE.InstancedMesh(
    shuttleCoreGeo,
    shuttleCoreMat,
    SHUTTLE_COUNT,
  );
  shuttleGroup.add(shuttleCoreInst);

  // Layer 3: Champagne-Gold Mag-Lev Guide Bogie Runners
  const shuttleBogieGeo = track(new THREE.BoxGeometry(0.82, 0.1, 0.46));
  const shuttleBogieInst = new THREE.InstancedMesh(
    shuttleBogieGeo,
    champagneGoldMat,
    SHUTTLE_COUNT,
  );
  shuttleGroup.add(shuttleBogieInst);

  // Layer 4: Aerodynamic Cyan-White Optical Guidance Nose Cone
  const shuttleNoseGeo = track(new THREE.ConeGeometry(0.115, 0.28, 4));
  shuttleNoseGeo.rotateZ(-Math.PI / 2);
  const shuttleNoseMat = track(
    new THREE.MeshBasicMaterial({
      color: 0xa5f3fc,
    }),
  );
  const shuttleNoseInst = new THREE.InstancedMesh(
    shuttleNoseGeo,
    shuttleNoseMat,
    SHUTTLE_COUNT,
  );
  shuttleGroup.add(shuttleNoseInst);

  const shuttles: DmaShuttleUnit[] = Array.from({ length: SHUTTLE_COUNT }, (_, i) => ({
    progress: (Math.floor(i / 2) / (SHUTTLE_COUNT / 2) + (i % 2) * 0.08) % 1.0,
    speed: 0.24 + (i % 3) * 0.028,
    railIndex: (i % 2) as 0 | 1,
    phase: i * 0.91,
  }));

  // Animated Directional Zero-Copy Chevron Pulses gliding along the AF_XDP Fast-Path Rail
  const CHEVRON_COUNT = 18;
  const chevronGeo = track(new THREE.ConeGeometry(0.13, 0.32, 3));
  chevronGeo.rotateZ(-Math.PI / 2);
  const chevronMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x22d3ee,
      transparent: true,
      opacity: 0.88,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }),
  );
  const chevronInst = new THREE.InstancedMesh(chevronGeo, chevronMat, CHEVRON_COUNT);
  root.add(chevronInst);

  // =========================================================================
  // 6. SUB-US LOCK STABILITY HALOS (Crowning Kernel Pipeline + Verifier Console)
  // =========================================================================
  const pipelineHaloMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x10b981,
      transparent: true,
      opacity: 0.2,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }),
  );
  const pipelineHaloGroup = new THREE.Group();
  pipelineHaloGroup.position.set(1.95, 3.16, 0);
  root.add(pipelineHaloGroup);

  const pipelineHaloOuter = new THREE.Mesh(
    track(new THREE.TorusGeometry(2.32, 0.052, 10, 48)),
    pipelineHaloMat,
  );
  pipelineHaloOuter.rotation.x = Math.PI / 2;
  pipelineHaloGroup.add(pipelineHaloOuter);

  const pipelineHaloInner = new THREE.Mesh(
    track(new THREE.TorusGeometry(1.78, 0.032, 8, 36)),
    pipelineHaloMat,
  );
  pipelineHaloInner.rotation.x = Math.PI / 2;
  pipelineHaloGroup.add(pipelineHaloInner);

  const consoleHaloMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x34d399,
      transparent: true,
      opacity: 0.16,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }),
  );
  const consoleHalo = new THREE.Mesh(
    track(new THREE.TorusGeometry(1.08, 0.038, 8, 32)),
    consoleHaloMat,
  );
  consoleHalo.position.set(-4.15, 0.8, 6.38);
  consoleHalo.rotation.x = Math.PI / 2;
  root.add(consoleHalo);

  // =========================================================================
  // PRE-ALLOCATED SCRATCH OBJECTS (ZERO PER-FRAME ALLOCATIONS!)
  // =========================================================================
  const dummyObj = new THREE.Object3D();
  const tmpColor = new THREE.Color();
  const tmpPt = new THREE.Vector3();
  const tmpAimDir = new THREE.Vector3();
  const tmpRight = new THREE.Vector3();
  const tmpMuzzle = new THREE.Vector3();
  const tmpBeamVec = new THREE.Vector3();
  const tmpBeamDir = new THREE.Vector3();
  const tmpMid = new THREE.Vector3();
  const tmpQuat = new THREE.Quaternion();
  const UP_Y = new THREE.Vector3(0, 1, 0);
  const EMERALD_HEX = 0x10b981;
  const AMBER_HEX = 0xf59e0b;

  let chevronPhase = 0;

  return {
    root,
    pickableTurretConsoleMeshes,

    update(dt, elapsedSec, frame, isEbpfMode, floodActive = true) {
      const safeDt = Math.min(0.05, Math.max(0, dt));
      const alpha = dampFactor(6.5, Math.max(safeDt, 0.016));
      const turretAlpha = dampFactor(11.5, Math.max(safeDt, 0.016));

      const isOverdrive = frame.turretMode === "xdp_intercept_overdrive";
      const isEscort = frame.turretMode === "af_xdp_escort";
      const isHarmonic = frame.turretMode === "sub_us_harmonic_lock";
      const effectiveFlood = floodActive || isOverdrive;

      // 1. Update Crimson SYN-Flood DDoS Shards first so Turrets track live positions
      const activeShards = effectiveFlood
        ? Math.min(
            SHARD_COUNT,
            Math.max(12, Math.round((frame.synFloodBurstScale / 1.55) * SHARD_COUNT)),
          )
        : 0;
      const shardSpeedMult = 0.85 + frame.synFloodBurstScale * 0.72;

      for (let i = 0; i < SHARD_COUNT; i += 1) {
        const sh = shards[i];
        if (i >= activeShards) {
          sh.pos.set(0, -45, 0);
          dummyObj.position.set(0, -45, 0);
          dummyObj.scale.setScalar(0.001);
          dummyObj.updateMatrix();
          shardInst.setMatrixAt(i, dummyObj.matrix);
          continue;
        }

        if (sh.deflected) {
          sh.deflectTime += safeDt;
          sh.pos.addScaledVector(sh.vel, safeDt);
          sh.vel.y -= 12.0 * safeDt;
          const fade = Math.max(0.02, 1.0 - sh.deflectTime * 1.9);
          dummyObj.position.copy(sh.pos);
          dummyObj.rotation.set(elapsedSec * 7 + sh.phase, elapsedSec * 9, elapsedSec * 5);
          dummyObj.scale.setScalar(fade * (0.95 + frame.xdpShieldPower * 0.35));
          dummyObj.updateMatrix();
          shardInst.setMatrixAt(i, dummyObj.matrix);
          if (sh.deflectTime > 0.52) {
            sh.deflected = false;
            sh.progress = 0;
          }
          continue;
        }

        sh.progress += safeDt * sh.speed * shardSpeedMult;
        const x = -7.35 + sh.progress * 14.8;
        const impactX = -4.52 - sh.laneZ * 0.34;
        if (isEbpfMode && x >= impactX) {
          sh.deflected = true;
          sh.deflectTime = 0;
          sh.pos.set(impactX, 1.08 + sh.heightOffset, sh.laneZ * 0.86);
          sh.vel.set(
            -3.8 - Math.abs(Math.sin(sh.phase)) * 3.4,
            2.2 + Math.abs(Math.cos(sh.phase)) * 2.8,
            Math.sin(sh.phase * 1.9) * 3.6,
          );
          dummyObj.position.copy(sh.pos);
          dummyObj.rotation.set(0, 0, 0.5);
          dummyObj.scale.setScalar(1.25);
          dummyObj.updateMatrix();
          shardInst.setMatrixAt(i, dummyObj.matrix);
          continue;
        }

        if (sh.progress > 1.0) sh.progress -= 1.0;
        const y = 1.05 + sh.heightOffset * 0.7 + Math.sin(sh.progress * 10 + sh.phase) * 0.16;
        sh.pos.set(x, y, sh.laneZ);
        dummyObj.position.copy(sh.pos);
        dummyObj.rotation.set(0, 0, 0);
        dummyObj.scale.set(1.15, 0.95, 0.95);
        dummyObj.updateMatrix();
        shardInst.setMatrixAt(i, dummyObj.matrix);
      }
      shardInst.instanceMatrix.needsUpdate = true;

      // 2. Update Dual Articulated XDP-Drop Optical Interceptor Turrets & Deflection Beams
      tmpColor.setHex(isEbpfMode ? EMERALD_HEX : AMBER_HEX);
      turretEmeraldMat.color.lerp(tmpColor, alpha);
      turretEmeraldMat.emissive.lerp(tmpColor, alpha);
      turretEmeraldMat.emissiveIntensity = isEbpfMode
        ? 1.15 + frame.xdpShieldPower * 1.25
        : 0.32;
      turretLensMat.emissiveIntensity = isEbpfMode
        ? 1.35 + frame.xdpShieldPower * 1.2
        : 0.28;

      const cadenceSec = isOverdrive ? 0.14 : isEscort ? 0.24 : 0.28;

      for (let ti = 0; ti < turrets.length; ti += 1) {
        const turret = turrets[ti];
        turret.lidarRing.rotation.z = elapsedSec * (isEbpfMode ? (isOverdrive ? 4.8 : 2.6) : 0.4);

        if (!isEbpfMode) {
          // Istio Sidecar standby posture: barrels depressed, lasers offline
          const standbyYaw = turret.zSide === 1 ? 2.65 : 0.5;
          turret.yaw += shortestAngle(turret.yaw, standbyYaw) * alpha;
          turret.pitch += (0.34 - turret.pitch) * alpha;
          turret.recoil *= 0.85;
          turret.yawGroup.rotation.y = turret.yaw;
          turret.pitchGroup.rotation.x = turret.pitch;
          turret.recoilGroup.position.z = -turret.recoil;
          turret.beamOuter.visible = false;
          turret.beamCore.visible = false;
          turret.impactGroup.visible = false;
          turret.muzzleMat.opacity = 0;
          continue;
        }

        // Acquire highest-priority incoming crimson SYN-flood shard inside intercept zone
        let bestShard: BurstShardUnit | null = null;
        let bestScore = -1e9;
        for (let i = 0; i < activeShards; i += 1) {
          const sh = shards[i];
          if (sh.deflected) continue;
          if (sh.pos.x < -7.15 || sh.pos.x > -4.35) continue;
          const sameSideBonus = sh.pos.z * turret.zSide >= -0.25 ? 2.0 : 0.0;
          const score = sameSideBonus + (sh.pos.x + 7.2);
          if (score > bestScore) {
            bestScore = score;
            bestShard = sh;
          }
        }

        if (bestShard && effectiveFlood) {
          turret.targetWorld.copy(bestShard.pos);
        } else {
          // Smooth optical calibration sweep across RX-Ring / XDP intercept corridor
          const sweepS = Math.sin(elapsedSec * (isHarmonic ? 1.15 : 1.95) + ti * Math.PI);
          turret.targetWorld.set(
            -5.55 + sweepS * 0.95,
            1.1 + Math.cos(elapsedSec * 1.4 + ti) * 0.25,
            turret.zSide * 0.45 + sweepS * 0.65,
          );
        }

        // Compute exact damped yaw & pitch to point +Z barrel assembly at targetWorld
        const dx = turret.targetWorld.x - turret.pivotWorld.x;
        const dy = turret.targetWorld.y - turret.pivotWorld.y;
        const dz = turret.targetWorld.z - turret.pivotWorld.z;
        const horizDist = Math.max(0.25, Math.hypot(dx, dz));
        const goalYaw = Math.atan2(dx, dz);
        const goalPitch = Math.max(-0.55, Math.min(0.45, -Math.atan2(dy, horizDist)));

        turret.yaw += shortestAngle(turret.yaw, goalYaw) * turretAlpha;
        turret.pitch += (goalPitch - turret.pitch) * turretAlpha;
        turret.yawGroup.rotation.y = turret.yaw;
        turret.pitchGroup.rotation.x = turret.pitch;

        // Fire cadence & crisp mechanical barrel recoil
        turret.fireCooldown -= safeDt;
        const canFire = effectiveFlood || isOverdrive;
        if (canFire && turret.fireCooldown <= 0) {
          turret.fireCooldown = cadenceSec;
          turret.barrelToggle = turret.barrelToggle === 1 ? -1 : 1;
          turret.firePulse = 1.0;
          turret.recoil = isOverdrive ? 0.14 : 0.095;
          turret.hitWorld.copy(turret.targetWorld);

          // Physically intercept & shatter the targeted shard early before sk_buff!
          if (bestShard && bestShard.pos.x > -6.15 && !bestShard.deflected) {
            bestShard.deflected = true;
            bestShard.deflectTime = 0;
            bestShard.vel.set(
              -4.2 - Math.abs(Math.sin(bestShard.phase)) * 2.8,
              2.4 + Math.abs(Math.cos(bestShard.phase)) * 2.5,
              -turret.zSide * (2.0 + Math.abs(Math.sin(bestShard.phase * 1.5)) * 2.2),
            );
          }
        } else {
          const decayRate = isOverdrive ? 3.4 : 4.2;
          turret.firePulse = Math.max(canFire ? 0.28 : 0.0, turret.firePulse - safeDt * decayRate);
        }

        turret.recoil += (0 - turret.recoil) * dampFactor(16.0, Math.max(safeDt, 0.016));
        turret.recoilGroup.position.z = -turret.recoil;

        // Compute world muzzle position from damped yaw & pitch (zero updateMatrixWorld needed!)
        const cosP = Math.cos(turret.pitch);
        const sinP = Math.sin(turret.pitch);
        const sinY = Math.sin(turret.yaw);
        const cosY = Math.cos(turret.yaw);
        tmpAimDir.set(cosP * sinY, -sinP, cosP * cosY).normalize();
        tmpRight.set(cosY, 0, -sinY);
        const barrelOffsetX = turret.barrelToggle * 0.34;
        tmpMuzzle
          .copy(turret.pivotWorld)
          .addScaledVector(tmpAimDir, 1.32 - turret.recoil)
          .addScaledVector(tmpRight, barrelOffsetX);

        const beamStrength = canFire ? Math.max(0.42, turret.firePulse) : 0;
        if (beamStrength > 0.05) {
          // Track current target smoothly while beam is energized
          turret.hitWorld.lerp(turret.targetWorld, 0.35);
          tmpBeamVec.subVectors(turret.hitWorld, tmpMuzzle);
          const beamLen = tmpBeamVec.length();
          if (beamLen > 0.2) {
            tmpBeamDir.copy(tmpBeamVec).multiplyScalar(1 / beamLen);
            tmpMid.addVectors(tmpMuzzle, turret.hitWorld).multiplyScalar(0.5);
            tmpQuat.setFromUnitVectors(UP_Y, tmpBeamDir);

            const thick = (isOverdrive ? 1.25 : 0.95) * (0.7 + beamStrength * 0.55);
            turret.beamOuter.visible = true;
            turret.beamOuter.position.copy(tmpMid);
            turret.beamOuter.quaternion.copy(tmpQuat);
            turret.beamOuter.scale.set(thick, beamLen, thick);
            turret.beamOuterMat.opacity = Math.min(0.88, 0.35 + beamStrength * 0.55);

            turret.beamCore.visible = true;
            turret.beamCore.position.copy(tmpMid);
            turret.beamCore.quaternion.copy(tmpQuat);
            turret.beamCore.scale.set(thick * 0.9, beamLen, thick * 0.9);
            turret.beamCoreMat.opacity = Math.min(0.98, 0.55 + beamStrength * 0.45);

            turret.impactGroup.visible = true;
            turret.impactGroup.position.copy(turret.hitWorld);
            turret.impactGroup.lookAt(turret.pivotWorld);
            const impScale = 0.65 + (1.0 - beamStrength) * 0.95;
            turret.impactRing.scale.setScalar(impScale);
            turret.impactRing.rotation.z = elapsedSec * 6.5;
            turret.impactMat.opacity = Math.min(0.92, beamStrength * 0.95);

            turret.muzzleMat.opacity = Math.min(0.95, beamStrength * 0.95);
            turret.muzzleFlashL.visible = turret.barrelToggle === -1 || isOverdrive;
            turret.muzzleFlashR.visible = turret.barrelToggle === 1 || isOverdrive;
            const flashScale = 0.6 + beamStrength * 0.7;
            turret.muzzleFlashL.scale.set(flashScale, flashScale, flashScale * 1.6);
            turret.muzzleFlashR.scale.set(flashScale, flashScale, flashScale * 1.6);
          }
        } else {
          turret.beamOuter.visible = false;
          turret.beamCore.visible = false;
          turret.impactGroup.visible = false;
          turret.muzzleMat.opacity = 0;
        }
      }

      // 3. Illuminated Verifier Console Phase Accent Sync
      tmpColor.setHex(frame.consoleAccentHex);
      consoleAccentMat.color.lerp(tmpColor, alpha);
      consoleAccentMat.emissive.lerp(tmpColor, alpha);
      consoleAccentMat.emissiveIntensity = 1.15 + 0.45 * Math.sin(elapsedSec * 3.6);
      ringDialGlow.rotation.z = elapsedSec * 1.8;
      turretLinkMat.emissiveIntensity = isEbpfMode
        ? 0.95 + frame.xdpShieldPower * 1.1
        : 0.25;

      // 4. Gliding Overhead Golden eBPF Verifier Laser-Scanner Head across BPF Silicon Die
      const vInt = frame.verifierBeamIntensity;
      verifierCarriage.position.x = -1.3 + frame.verifierSweepU * 2.6;
      verifierScannerHead.position.z = Math.sin(elapsedSec * 2.75) * 0.72;
      verifierCollimator.rotation.z = elapsedSec * (1.8 + vInt * 3.4);
      verifierReticle.rotation.z = -elapsedSec * (1.4 + vInt * 2.6);
      const reticlePulse = 0.85 + 0.22 * Math.sin(elapsedSec * 5.2);
      verifierReticle.scale.set(reticlePulse, reticlePulse, 1);
      verifierBeamMat.opacity = 0.06 + vInt * 0.44;
      verifierFloorLineMat.opacity = 0.12 + vInt * 0.86;
      verifierLockRingMat.opacity = 0.1 + vInt * 0.72;
      verifierLockRing.rotation.z = elapsedSec * (0.8 + vInt * 1.8);
      const lockPulse = 0.94 + vInt * 0.14 * Math.sin(elapsedSec * 4.0);
      verifierLockRing.scale.set(lockPulse, lockPulse, 1);
      goldEmitterMat.emissiveIntensity = 0.55 + vInt * 1.65;

      // 5. Emerald XDP_DROP Shield Emitter & Impact Pulse Ring
      const shieldPow = frame.xdpShieldPower;
      outerShieldRing.rotation.x = elapsedSec * (0.35 + shieldPow * 0.9);
      emeraldShieldRingMat.opacity = 0.14 + shieldPow * 0.82;
      shieldCurtainMat.opacity = 0.04 + shieldPow * 0.28;
      const pulsePhase = (elapsedSec * (1.2 + shieldPow * 2.0)) % 1.0;
      const pulseScale = 0.38 + pulsePhase * 1.15;
      impactPulseRing.scale.set(pulseScale, pulseScale, 1);
      impactPulseRingMat.opacity = (1.0 - pulsePhase) * shieldPow * 0.9;
      emitterNodeMat.emissiveIntensity = 0.4 + shieldPow * 2.1;

      // 6. Zero-Copy AF_XDP DMA Shuttle Carts zipping smoothly along twin bypass rails
      const shuttleSpeedMult = frame.afXdpRailSpeed * (isEbpfMode ? 1.0 : 0.34);
      const shuttleStretch = 0.96 + frame.afXdpRailGlow * 0.36;
      shuttleCoreMat.emissiveIntensity = isEbpfMode
        ? 1.5 + frame.afXdpRailGlow * 1.6
        : 0.35;

      for (let i = 0; i < SHUTTLE_COUNT; i += 1) {
        const s = shuttles[i];
        s.progress += safeDt * s.speed * shuttleSpeedMult;
        if (s.progress > 1.0) s.progress -= 1.0;

        const lut = railLuts[s.railIndex];
        const pitchZ = sampleRailLut(lut, s.progress, tmpPt);
        const hoverBob = Math.sin(elapsedSec * 5.2 + s.phase) * 0.018;
        const cosPitch = Math.cos(pitchZ);
        const sinPitch = Math.sin(pitchZ);

        // Layer 1: Machined obsidian-titanium chassis sled
        dummyObj.position.set(tmpPt.x, tmpPt.y + 0.17 + hoverBob, tmpPt.z);
        dummyObj.rotation.set(0, 0, pitchZ);
        dummyObj.scale.set(shuttleStretch, 1.0, 1.0);
        dummyObj.updateMatrix();
        shuttleChassisInst.setMatrixAt(i, dummyObj.matrix);

        // Layer 2: Glowing cyan DMA payload capsule
        dummyObj.position.set(
          tmpPt.x - sinPitch * 0.07,
          tmpPt.y + 0.24 + hoverBob,
          tmpPt.z,
        );
        dummyObj.rotation.set(0, 0, pitchZ);
        dummyObj.scale.set(shuttleStretch * 1.02, 1.0, 1.0);
        dummyObj.updateMatrix();
        shuttleCoreInst.setMatrixAt(i, dummyObj.matrix);

        // Layer 3: Champagne-gold mag-lev bogie runners gripping rail
        dummyObj.position.set(tmpPt.x, tmpPt.y + 0.07 + hoverBob * 0.5, tmpPt.z);
        dummyObj.rotation.set(0, 0, pitchZ);
        dummyObj.scale.set(shuttleStretch, 1.0, 1.0);
        dummyObj.updateMatrix();
        shuttleBogieInst.setMatrixAt(i, dummyObj.matrix);

        // Layer 4: Aerodynamic cyan-white optical nose cone ahead of sled
        const noseOffset = 0.54 * shuttleStretch;
        dummyObj.position.set(
          tmpPt.x + cosPitch * noseOffset,
          tmpPt.y + 0.17 + sinPitch * noseOffset + hoverBob,
          tmpPt.z,
        );
        dummyObj.rotation.set(0, 0, pitchZ);
        dummyObj.scale.set(1.0, 1.0, 1.0);
        dummyObj.updateMatrix();
        shuttleNoseInst.setMatrixAt(i, dummyObj.matrix);
      }
      shuttleChassisInst.instanceMatrix.needsUpdate = true;
      shuttleCoreInst.instanceMatrix.needsUpdate = true;
      shuttleBogieInst.instanceMatrix.needsUpdate = true;
      shuttleNoseInst.instanceMatrix.needsUpdate = true;

      // 7. Zero-Copy AF_XDP Bypass Rails & Directional Chevrons
      afXdpRailMat.emissiveIntensity = isEbpfMode
        ? 0.55 + frame.afXdpRailGlow * 1.85
        : 0.22;
      afXdpRailMat.opacity = isEbpfMode ? 0.4 + frame.afXdpRailGlow * 0.58 : 0.25;
      chevronMat.opacity = isEbpfMode ? 0.22 + frame.afXdpRailGlow * 0.74 : 0.1;
      chevronPhase = (chevronPhase + safeDt * 0.38 * frame.afXdpRailSpeed) % 1.0;

      for (let i = 0; i < CHEVRON_COUNT; i += 1) {
        const railIdx = i < CHEVRON_COUNT / 2 ? 0 : 1;
        const localIdx = i % (CHEVRON_COUNT / 2);
        const u = (localIdx / (CHEVRON_COUNT / 2) + chevronPhase) % 1.0;
        const pitchZ = sampleRailLut(railLuts[railIdx], u, tmpPt);
        dummyObj.position.set(tmpPt.x, tmpPt.y - 0.02, tmpPt.z);
        dummyObj.rotation.set(0, 0, pitchZ);
        const sc = 0.68 + frame.afXdpRailGlow * 0.52;
        dummyObj.scale.set(sc * 1.15, sc, sc);
        dummyObj.updateMatrix();
        chevronInst.setMatrixAt(i, dummyObj.matrix);
      }
      chevronInst.instanceMatrix.needsUpdate = true;

      // 8. Sub-us Lock Emerald Stability Halos (Crowning Pipeline & Verifier Console)
      const haloInt = frame.stabilityHaloIntensity;
      pipelineHaloMat.opacity = 0.06 + haloInt * 0.74;
      pipelineHaloOuter.rotation.z = elapsedSec * 0.45;
      pipelineHaloInner.rotation.z = -elapsedSec * 0.72;
      const haloBob = Math.sin(elapsedSec * 2.2) * 0.08;
      pipelineHaloGroup.position.y = 3.16 + haloBob;
      const haloScale = 0.88 + haloInt * 0.16;
      pipelineHaloGroup.scale.setScalar(haloScale);

      consoleHaloMat.opacity = 0.05 + haloInt * 0.68;
      consoleHalo.rotation.z = -elapsedSec * 0.6;
      consoleHalo.position.y = 0.8 + haloBob * 0.6;
    },

    dispose() {
      for (const item of trackedDisposables) {
        item.dispose();
      }
      trackedDisposables.length = 0;
    },
  };
}
