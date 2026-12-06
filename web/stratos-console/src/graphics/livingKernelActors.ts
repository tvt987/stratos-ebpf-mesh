import * as THREE from "three";
import type { KernelChoreographyFrame } from "../engines/kernelActivityDirector";
import { dampFactor } from "./studioStageRuntime";

export interface LivingKernelWorldHandle {
  readonly root: THREE.Group;
  readonly pickableEngineerMeshes: THREE.Object3D[];
  update(
    dt: number,
    elapsedSec: number,
    frame: KernelChoreographyFrame,
    isEbpfMode: boolean,
  ): void;
  dispose(): void;
}

interface FrameShuttleUnit {
  progress: number;
  speed: number;
  laneIndex: number;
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
    ctx.font = "bold 13px Consolas, monospace";
    ctx.fillText("STRATOS eBPF VERIFIER // XDP_RX_RING LIVE", 18, 27);

    ctx.fillStyle = "#84cc16";
    ctx.fillText("40.0 MPPS", 412, 27);

    // Left panel: Verifier checklist
    ctx.fillStyle = "rgba(10, 19, 33, 0.9)";
    ctx.fillRect(10, 44, 174, 154);
    ctx.strokeStyle = "rgba(245, 158, 11, 0.55)";
    ctx.strokeRect(10, 44, 174, 154);

    ctx.fillStyle = "#fbbf24";
    ctx.font = "bold 11px Consolas, monospace";
    ctx.fillText("BPF VERIFIER DAG", 18, 62);

    const checks = [
      "[OK] ACYCLIC CFG",
      "[OK] STACK <= 512B",
      "[OK] BOUNDS SAFE",
      "[OK] XDP_DROP ARMED",
      "[OK] AF_XDP ZERO-CPY",
      "[OK] 0% POD CPU TAX",
    ];
    ctx.font = "11px Consolas, monospace";
    checks.forEach((line, i) => {
      ctx.fillStyle = i < 3 ? "#fde68a" : "#86efac";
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

    // Right panel: Live packet-drop & cyan fast-path histogram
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
    ctx.fillText("KERNEL 6.8 // XDP_DRV + SOCKMAP + AF_XDP ACTIVE", 22, 230);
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

  const pickableEngineerMeshes: THREE.Object3D[] = [];
  const trackedDisposables: Array<{ dispose(): void }> = [];

  const track = <T extends { dispose(): void }>(res: T): T => {
    trackedDisposables.push(res);
    return res;
  };

  // Shared materials (ZERO PointLights, high-readability PBR + emissive accents)
  const titaniumMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x7a8ca3,
      roughness: 0.3,
      metalness: 0.84,
    }),
  );
  const obsidianMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x161f2e,
      roughness: 0.42,
      metalness: 0.62,
    }),
  );
  const copperAccentMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xd9822b,
      roughness: 0.28,
      metalness: 0.88,
    }),
  );
  const goldEmitterMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xfbbf24,
      emissive: 0xf59e0b,
      emissiveIntensity: 1.25,
      roughness: 0.24,
      metalness: 0.72,
    }),
  );

  // =========================================================================
  // 1. ANTI-STATIC OPERATOR BAY MAT (Front-Left clear of plinth z > 5.65)
  // =========================================================================
  const bayGroup = new THREE.Group();
  bayGroup.position.set(-5.05, -2.26, 6.52);
  root.add(bayGroup);

  const bayDeck = new THREE.Mesh(
    track(new THREE.BoxGeometry(5.55, 0.08, 1.82)),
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
    track(new THREE.BoxGeometry(5.4, 0.03, 0.055)),
    bayTrimMat,
  );
  bayTrimFront.position.set(0, 0.085, 0.87);
  bayGroup.add(bayTrimFront);

  const bayTrimBack = new THREE.Mesh(
    track(new THREE.BoxGeometry(5.4, 0.03, 0.055)),
    bayTrimMat,
  );
  bayTrimBack.position.set(0, 0.085, -0.87);
  bayGroup.add(bayTrimBack);

  // =========================================================================
  // 2. 3D KERNEL SYSTEMS ENGINEER (Sculpted Open Bright Face + Cobalt AR Glasses)
  // =========================================================================
  const engineerRoot = new THREE.Group();
  engineerRoot.name = "KernelSystemsEngineer";
  engineerRoot.position.set(-6.22, -2.18, 6.45);
  engineerRoot.rotation.y = 0.36;
  root.add(engineerRoot);

  // Engineer Materials
  const skinMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xf2c6a8,
      emissive: 0x381e10,
      emissiveIntensity: 0.24,
      roughness: 0.54,
      metalness: 0.02,
    }),
  );
  const hairMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x201916,
      roughness: 0.68,
      metalness: 0.08,
    }),
  );
  const browMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x1b1512,
      roughness: 0.72,
      metalness: 0.05,
    }),
  );
  const scleraMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xffffff,
      emissive: 0xe2e8f0,
      emissiveIntensity: 0.35,
      roughness: 0.2,
      metalness: 0.0,
    }),
  );
  const irisMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x172554,
      roughness: 0.18,
      metalness: 0.12,
    }),
  );
  const pupilMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x05070d,
    }),
  );
  const catchlightMat = track(
    new THREE.MeshBasicMaterial({
      color: 0xffffff,
    }),
  );
  const smileMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xc96960,
      emissive: 0x521c18,
      emissiveIntensity: 0.2,
      roughness: 0.48,
      metalness: 0.0,
    }),
  );
  const teethMat = track(
    new THREE.MeshBasicMaterial({
      color: 0xfefce8,
    }),
  );
  const jacketMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x253042,
      roughness: 0.52,
      metalness: 0.18,
    }),
  );
  const jacketLapelMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x1b2433,
      roughness: 0.44,
      metalness: 0.26,
    }),
  );
  const ivoryShirtMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xf4f1e8,
      emissive: 0x26241d,
      emissiveIntensity: 0.14,
      roughness: 0.62,
      metalness: 0.02,
    }),
  );
  const trouserMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x19202c,
      roughness: 0.65,
      metalness: 0.1,
    }),
  );
  const bootMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x0f151f,
      roughness: 0.42,
      metalness: 0.34,
    }),
  );
  const arFrameMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x2563eb,
      emissive: 0x2563eb,
      emissiveIntensity: 0.65,
      roughness: 0.2,
      metalness: 0.85,
    }),
  );
  const arLensMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.22,
      depthWrite: false,
      side: THREE.DoubleSide,
    }),
  );
  const emblemAmberMat = track(
    new THREE.MeshStandardMaterial({
      color: 0xf59e0b,
      emissive: 0xf59e0b,
      emissiveIntensity: 1.55,
      roughness: 0.2,
      metalness: 0.3,
    }),
  );
  const emblemCyanMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x22d3ee,
      emissive: 0x22d3ee,
      emissiveIntensity: 1.75,
      roughness: 0.18,
      metalness: 0.2,
    }),
  );

  // Boots & Legs (local Y: 0.0 -> 1.88)
  const legGeo = track(new THREE.CylinderGeometry(0.185, 0.135, 1.66, 16));
  const bootUpperGeo = track(new THREE.BoxGeometry(0.27, 0.22, 0.48));
  const bootSoleGeo = track(new THREE.BoxGeometry(0.29, 0.05, 0.51));

  for (const xSign of [-1, 1]) {
    const leg = new THREE.Mesh(legGeo, trouserMat);
    leg.position.set(xSign * 0.23, 1.03, 0);
    leg.castShadow = true;
    engineerRoot.add(leg);
    pickableEngineerMeshes.push(leg);

    const boot = new THREE.Mesh(bootUpperGeo, bootMat);
    boot.position.set(xSign * 0.23, 0.14, 0.08);
    boot.rotation.y = xSign * 0.08;
    boot.castShadow = true;
    engineerRoot.add(boot);

    const sole = new THREE.Mesh(bootSoleGeo, bayTrimMat);
    sole.position.set(xSign * 0.23, 0.025, 0.08);
    sole.rotation.y = xSign * 0.08;
    engineerRoot.add(sole);
  }

  // Pelvis & Belt
  const hips = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.39, 0.37, 0.28, 18)),
    trouserMat,
  );
  hips.position.set(0, 1.86, 0);
  hips.scale.set(1.06, 1, 0.72);
  hips.castShadow = true;
  engineerRoot.add(hips);

  const belt = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.405, 0.405, 0.08, 18)),
    bootMat,
  );
  belt.position.set(0, 1.98, 0);
  belt.scale.set(1.06, 1, 0.73);
  engineerRoot.add(belt);

  const buckle = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.15, 0.09, 0.06)),
    titaniumMat,
  );
  buckle.position.set(0, 1.98, 0.3);
  engineerRoot.add(buckle);

  // Articulated Torso Group (pivoted at waist y = 1.96)
  const torsoGroup = new THREE.Group();
  torsoGroup.position.set(0, 1.96, 0);
  engineerRoot.add(torsoGroup);

  // Main Graphite Engineering Jacket Body
  const jacketBody = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.49, 0.39, 1.24, 20)),
    jacketMat,
  );
  jacketBody.position.set(0, 0.64, 0);
  jacketBody.scale.set(1.08, 1, 0.72);
  jacketBody.castShadow = true;
  torsoGroup.add(jacketBody);
  pickableEngineerMeshes.push(jacketBody);

  // Crisp Ivory Shirt V-Front & Standing Collar (clearly visible inside jacket lapels)
  const shirtPanel = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.28, 0.92, 0.16)),
    ivoryShirtMat,
  );
  shirtPanel.position.set(0, 0.8, 0.285);
  torsoGroup.add(shirtPanel);

  const shirtCollar = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.22, 0.24, 0.17, 16)),
    ivoryShirtMat,
  );
  shirtCollar.position.set(0, 1.3, 0.02);
  torsoGroup.add(shirtCollar);

  // Structured Jacket Lapels (Left & Right framing ivory shirt)
  const lapelGeo = track(new THREE.BoxGeometry(0.16, 0.92, 0.09));
  for (const xSign of [-1, 1]) {
    const lapel = new THREE.Mesh(lapelGeo, jacketLapelMat);
    lapel.position.set(xSign * 0.21, 0.8, 0.34);
    lapel.rotation.z = xSign * -0.15;
    lapel.rotation.y = xSign * 0.18;
    torsoGroup.add(lapel);
  }

  // Shoulder Epaulette Accents
  const epauletteGeo = track(new THREE.BoxGeometry(0.26, 0.05, 0.18));
  for (const xSign of [-1, 1]) {
    const ep = new THREE.Mesh(epauletteGeo, jacketLapelMat);
    ep.position.set(xSign * 0.42, 1.26, 0);
    ep.rotation.z = xSign * -0.18;
    torsoGroup.add(ep);
  }

  // Glowing Amber/Cyan eBPF Emblem on Left Chest (+X side)
  const emblemGroup = new THREE.Group();
  emblemGroup.position.set(0.26, 0.96, 0.345);
  emblemGroup.rotation.y = 0.28;
  torsoGroup.add(emblemGroup);

  const emblemPlate = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.115, 0.115, 0.03, 6)),
    obsidianMat,
  );
  emblemPlate.rotation.x = Math.PI / 2;
  emblemGroup.add(emblemPlate);

  const emblemRing = new THREE.Mesh(
    track(new THREE.TorusGeometry(0.082, 0.017, 8, 6)),
    emblemAmberMat,
  );
  emblemRing.position.z = 0.02;
  emblemGroup.add(emblemRing);

  const emblemCore = new THREE.Mesh(
    track(new THREE.OctahedronGeometry(0.042, 0)),
    emblemCyanMat,
  );
  emblemCore.position.z = 0.028;
  emblemGroup.add(emblemCore);

  // Articulated Arms & Hands
  const upperArmGeo = track(new THREE.CylinderGeometry(0.135, 0.115, 0.68, 14));
  const forearmGeo = track(new THREE.CylinderGeometry(0.112, 0.095, 0.62, 14));
  const cuffGeo = track(new THREE.CylinderGeometry(0.102, 0.098, 0.08, 12));
  const shoulderCapGeo = track(new THREE.SphereGeometry(0.155, 14, 12));
  const handGeo = track(new THREE.SphereGeometry(0.105, 12, 10));

  // Left Arm (+X = console & XDP gate gesture side)
  const leftShoulderGroup = new THREE.Group();
  leftShoulderGroup.position.set(0.56, 1.18, 0.02);
  torsoGroup.add(leftShoulderGroup);

  const leftShoulderCap = new THREE.Mesh(shoulderCapGeo, jacketMat);
  leftShoulderGroup.add(leftShoulderCap);

  const leftUpperArm = new THREE.Mesh(upperArmGeo, jacketMat);
  leftUpperArm.position.set(0.04, -0.34, 0);
  leftUpperArm.castShadow = true;
  leftShoulderGroup.add(leftUpperArm);

  const leftElbowGroup = new THREE.Group();
  leftElbowGroup.position.set(0.05, -0.66, 0);
  leftShoulderGroup.add(leftElbowGroup);

  const leftForearm = new THREE.Mesh(forearmGeo, jacketMat);
  leftForearm.position.set(0, -0.3, 0);
  leftForearm.castShadow = true;
  leftElbowGroup.add(leftForearm);

  const leftCuff = new THREE.Mesh(cuffGeo, ivoryShirtMat);
  leftCuff.position.set(0, -0.6, 0);
  leftElbowGroup.add(leftCuff);

  const leftHand = new THREE.Mesh(handGeo, skinMat);
  leftHand.position.set(0, -0.7, 0.02);
  leftHand.scale.set(0.92, 1.18, 0.72);
  leftElbowGroup.add(leftHand);

  // Right Arm (-X = outer side holding glowing eBPF diagnostic slate)
  const rightShoulderGroup = new THREE.Group();
  rightShoulderGroup.position.set(-0.56, 1.18, 0.02);
  torsoGroup.add(rightShoulderGroup);

  const rightShoulderCap = new THREE.Mesh(shoulderCapGeo, jacketMat);
  rightShoulderGroup.add(rightShoulderCap);

  const rightUpperArm = new THREE.Mesh(upperArmGeo, jacketMat);
  rightUpperArm.position.set(-0.04, -0.34, 0);
  rightUpperArm.castShadow = true;
  rightShoulderGroup.add(rightUpperArm);

  const rightElbowGroup = new THREE.Group();
  rightElbowGroup.position.set(-0.05, -0.66, 0);
  rightShoulderGroup.add(rightElbowGroup);

  const rightForearm = new THREE.Mesh(forearmGeo, jacketMat);
  rightForearm.position.set(0, -0.3, 0);
  rightForearm.castShadow = true;
  rightElbowGroup.add(rightForearm);

  const rightCuff = new THREE.Mesh(cuffGeo, ivoryShirtMat);
  rightCuff.position.set(0, -0.6, 0);
  rightElbowGroup.add(rightCuff);

  const rightHand = new THREE.Mesh(handGeo, skinMat);
  rightHand.position.set(0, -0.7, 0.02);
  rightHand.scale.set(0.92, 1.18, 0.72);
  rightElbowGroup.add(rightHand);

  // Compact Glowing Diagnostic Holo-Slate cradled naturally in Right Hand
  const slateFrame = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.46, 0.32, 0.036)),
    obsidianMat,
  );
  slateFrame.position.set(0.12, -0.68, 0.24);
  slateFrame.rotation.set(-0.92, 0.28, 0.12);
  rightElbowGroup.add(slateFrame);

  const slateScreenMat = track(
    new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.9,
    }),
  );
  const slateScreen = new THREE.Mesh(
    track(new THREE.PlaneGeometry(0.4, 0.25)),
    slateScreenMat,
  );
  slateScreen.position.set(0, 0, 0.022);
  slateFrame.add(slateScreen);

  // Neck & Sculpted Expressive 3D Head
  const neck = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.145, 0.165, 0.28, 14)),
    skinMat,
  );
  neck.position.set(0, 1.4, 0.01);
  torsoGroup.add(neck);

  const headGroup = new THREE.Group();
  headGroup.position.set(0, 1.84, 0.02);
  torsoGroup.add(headGroup);

  // Sculpted Head Cranium (Open Bright Front +Z Face)
  const headMesh = new THREE.Mesh(
    track(new THREE.SphereGeometry(0.445, 26, 20)),
    skinMat,
  );
  headMesh.scale.set(0.95, 1.05, 0.96);
  headMesh.castShadow = true;
  headGroup.add(headMesh);
  pickableEngineerMeshes.push(headMesh);

  // Ears (left & right)
  const earGeo = track(new THREE.SphereGeometry(0.095, 12, 10));
  for (const xSign of [-1, 1]) {
    const ear = new THREE.Mesh(earGeo, skinMat);
    ear.position.set(xSign * 0.42, -0.02, -0.02);
    ear.scale.set(0.45, 1.05, 0.72);
    headGroup.add(ear);
  }

  // CRITICAL HAIR CRAFT: Back-tilted hair dome NEVER covering front face (+Z)!
  const hairCap = new THREE.Mesh(
    track(new THREE.SphereGeometry(0.468, 24, 16, 0, Math.PI * 2, 0, Math.PI * 0.48)),
    hairMat,
  );
  hairCap.position.set(0, 0.06, -0.095);
  hairCap.rotation.x = -0.62;
  hairCap.scale.set(0.97, 1.04, 0.99);
  headGroup.add(hairCap);

  // Back-of-head hair nape (strictly behind Z <= -0.1)
  const hairBack = new THREE.Mesh(
    track(new THREE.SphereGeometry(0.448, 20, 14, 0, Math.PI * 2, Math.PI * 0.34, Math.PI * 0.44)),
    hairMat,
  );
  hairBack.position.set(0, -0.02, -0.145);
  hairBack.rotation.x = -0.22;
  hairBack.scale.set(0.93, 1.0, 0.88);
  headGroup.add(hairBack);

  // Swept-back top crest cleanly high above forehead (y = +0.42, tilted back)
  const hairCrest = new THREE.Mesh(
    track(new THREE.SphereGeometry(0.28, 16, 12)),
    hairMat,
  );
  hairCrest.position.set(0, 0.43, -0.05);
  hairCrest.rotation.x = -0.36;
  hairCrest.scale.set(1.24, 0.44, 0.95);
  headGroup.add(hairCrest);

  // Clean side temples strictly behind brow line
  const templeGeo = track(new THREE.BoxGeometry(0.08, 0.2, 0.22));
  for (const xSign of [-1, 1]) {
    const temple = new THREE.Mesh(templeGeo, hairMat);
    temple.position.set(xSign * 0.415, 0.12, -0.1);
    headGroup.add(temple);
  }

  // 3D Expressive Eyes (White Sclera + Deep Iris + Pupil + Bright White Catchlight)
  const scleraGeo = track(new THREE.SphereGeometry(0.068, 16, 14));
  const irisGeo = track(new THREE.SphereGeometry(0.041, 14, 12));
  const pupilGeo = track(new THREE.SphereGeometry(0.022, 12, 10));
  const catchGeo = track(new THREE.SphereGeometry(0.015, 10, 8));

  for (const xSign of [-1, 1]) {
    const eyePivot = new THREE.Group();
    eyePivot.position.set(xSign * 0.155, 0.055, 0.382);
    headGroup.add(eyePivot);

    const sclera = new THREE.Mesh(scleraGeo, scleraMat);
    sclera.scale.set(1.08, 0.92, 0.72);
    eyePivot.add(sclera);

    const iris = new THREE.Mesh(irisGeo, irisMat);
    iris.position.set(0, 0, 0.036);
    iris.scale.set(1, 1, 0.52);
    eyePivot.add(iris);

    const pupil = new THREE.Mesh(pupilGeo, pupilMat);
    pupil.position.set(0, 0, 0.052);
    pupil.scale.set(1, 1, 0.45);
    eyePivot.add(pupil);

    const catchlight = new THREE.Mesh(catchGeo, catchlightMat);
    catchlight.position.set(0.018, 0.02, 0.062);
    eyePivot.add(catchlight);
  }

  // Expressive Arched Eyebrows
  for (const xSign of [-1, 1]) {
    const browCurve = new THREE.QuadraticBezierCurve3(
      new THREE.Vector3(xSign * 0.08, 0.145, 0.4),
      new THREE.Vector3(xSign * 0.155, 0.178, 0.405),
      new THREE.Vector3(xSign * 0.235, 0.15, 0.375),
    );
    const browMesh = new THREE.Mesh(
      track(new THREE.TubeGeometry(browCurve, 12, 0.017, 8, false)),
      browMat,
    );
    headGroup.add(browMesh);
  }

  // Sculpted Nose
  const noseBridge = new THREE.Mesh(
    track(new THREE.CapsuleGeometry(0.032, 0.065, 6, 10)),
    skinMat,
  );
  noseBridge.position.set(0, -0.022, 0.432);
  noseBridge.rotation.x = 0.24;
  headGroup.add(noseBridge);

  // Warm Confident Smiling Mouth
  const smileCurve = new THREE.QuadraticBezierCurve3(
    new THREE.Vector3(-0.11, -0.145, 0.388),
    new THREE.Vector3(0, -0.188, 0.422),
    new THREE.Vector3(0.11, -0.145, 0.388),
  );
  const smileMesh = new THREE.Mesh(
    track(new THREE.TubeGeometry(smileCurve, 16, 0.018, 8, false)),
    smileMat,
  );
  headGroup.add(smileMesh);

  const teethCurve = new THREE.QuadraticBezierCurve3(
    new THREE.Vector3(-0.075, -0.148, 0.398),
    new THREE.Vector3(0, -0.174, 0.42),
    new THREE.Vector3(0.075, -0.148, 0.398),
  );
  const teethMesh = new THREE.Mesh(
    track(new THREE.TubeGeometry(teethCurve, 12, 0.012, 6, false)),
    teethMat,
  );
  headGroup.add(teethMesh);

  // Sleek Cobalt AR Glasses (Sitting cleanly in front of eyes without hiding catchlights!)
  const glassesGroup = new THREE.Group();
  glassesGroup.position.set(0, 0.055, 0.468);
  headGroup.add(glassesGroup);

  const rimTopGeo = track(new THREE.BoxGeometry(0.2, 0.018, 0.02));
  const rimSideGeo = track(new THREE.BoxGeometry(0.018, 0.125, 0.02));
  const lensGeo = track(new THREE.PlaneGeometry(0.175, 0.102));
  const templeArmGeo = track(new THREE.BoxGeometry(0.018, 0.022, 0.5));

  for (const xSign of [-1, 1]) {
    const lx = xSign * 0.165;
    const topBar = new THREE.Mesh(rimTopGeo, arFrameMat);
    topBar.position.set(lx, 0.058, 0);
    glassesGroup.add(topBar);

    const botBar = new THREE.Mesh(rimTopGeo, arFrameMat);
    botBar.position.set(lx, -0.058, 0);
    glassesGroup.add(botBar);

    const outerBar = new THREE.Mesh(rimSideGeo, arFrameMat);
    outerBar.position.set(lx + xSign * 0.095, 0, 0);
    glassesGroup.add(outerBar);

    const innerBar = new THREE.Mesh(rimSideGeo, arFrameMat);
    innerBar.position.set(lx - xSign * 0.095, 0, 0);
    glassesGroup.add(innerBar);

    const lens = new THREE.Mesh(lensGeo, arLensMat);
    lens.position.set(lx, 0, -0.002);
    glassesGroup.add(lens);

    // Subtle AR corner HUD tick dot on outer rim
    const arTick = new THREE.Mesh(
      track(new THREE.BoxGeometry(0.032, 0.012, 0.026)),
      emblemCyanMat,
    );
    arTick.position.set(lx + xSign * 0.075, 0.042, 0.008);
    glassesGroup.add(arTick);

    // Sleek cobalt temple arms extending back to ears
    const arm = new THREE.Mesh(templeArmGeo, arFrameMat);
    arm.position.set(xSign * 0.355, 0.015, -0.245);
    arm.rotation.y = xSign * 0.34;
    glassesGroup.add(arm);
  }

  const noseBridgeBar = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.14, 0.02, 0.022)),
    arFrameMat,
  );
  noseBridgeBar.position.set(0, 0.02, 0.004);
  glassesGroup.add(noseBridgeBar);

  // =========================================================================
  // 3. ILLUMINATED eBPF VERIFIER & XDP RING-BUFFER CONSOLE
  // =========================================================================
  const consoleRoot = new THREE.Group();
  consoleRoot.name = "EbpfVerifierConsole";
  consoleRoot.position.set(-3.82, -2.18, 6.42);
  consoleRoot.rotation.y = -0.22;
  root.add(consoleRoot);

  // Machined Pedestal Base
  const consolePlinth = new THREE.Mesh(
    track(new THREE.BoxGeometry(2.15, 0.16, 1.08)),
    titaniumMat,
  );
  consolePlinth.position.set(0, 0.08, 0);
  consolePlinth.castShadow = true;
  consolePlinth.receiveShadow = true;
  consoleRoot.add(consolePlinth);
  pickableEngineerMeshes.push(consolePlinth);

  const consoleColumn = new THREE.Mesh(
    track(new THREE.BoxGeometry(1.48, 1.42, 0.72)),
    obsidianMat,
  );
  consoleColumn.position.set(0, 0.85, -0.05);
  consoleColumn.castShadow = true;
  consoleRoot.add(consoleColumn);
  pickableEngineerMeshes.push(consoleColumn);

  // Copper thermal cooling fins on console pedestal
  const consoleFinGeo = track(new THREE.BoxGeometry(1.56, 0.05, 0.12));
  for (let i = 0; i < 4; i += 1) {
    const fin = new THREE.Mesh(consoleFinGeo, copperAccentMat);
    fin.position.set(0, 0.45 + i * 0.22, 0.28);
    consoleRoot.add(fin);
  }

  // Slanted Illuminated Control Desk
  const consoleDesk = new THREE.Mesh(
    track(new THREE.BoxGeometry(2.26, 0.18, 1.06)),
    obsidianMat,
  );
  consoleDesk.position.set(0, 1.62, 0.12);
  consoleDesk.rotation.x = 0.22;
  consoleDesk.castShadow = true;
  consoleRoot.add(consoleDesk);

  // Backlit tactile key strips & rotary ring-buffer encoder on console deck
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
    track(new THREE.BoxGeometry(1.32, 0.03, 0.34)),
    consoleAccentMat,
  );
  deckKeyStrip.position.set(-0.28, 1.72, 0.22);
  deckKeyStrip.rotation.x = 0.22;
  consoleRoot.add(deckKeyStrip);

  const ringDial = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.18, 0.2, 0.07, 20)),
    titaniumMat,
  );
  ringDial.position.set(0.68, 1.74, 0.2);
  ringDial.rotation.x = 0.22;
  consoleRoot.add(ringDial);

  const ringDialGlow = new THREE.Mesh(
    track(new THREE.TorusGeometry(0.2, 0.022, 8, 24)),
    emblemCyanMat,
  );
  ringDialGlow.position.set(0.68, 1.76, 0.2);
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
    track(new THREE.BoxGeometry(2.28, 1.18, 0.1)),
    obsidianMat,
  );
  screenHousing.position.set(0, 2.24, -0.28);
  screenHousing.rotation.x = -0.26;
  screenHousing.castShadow = true;
  consoleRoot.add(screenHousing);
  pickableEngineerMeshes.push(screenHousing);

  const screenFace = new THREE.Mesh(
    track(new THREE.PlaneGeometry(2.12, 1.04)),
    screenMat,
  );
  screenFace.position.set(0, 0, 0.056);
  screenHousing.add(screenFace);

  // Glowing top phase-beacon bar above console display
  const consoleBeacon = new THREE.Mesh(
    track(new THREE.BoxGeometry(2.18, 0.065, 0.08)),
    consoleAccentMat,
  );
  consoleBeacon.position.set(0, 0.625, 0.02);
  screenHousing.add(consoleBeacon);

  // Optical Fiber Umbilical linking Console directly into the 400GbE Copper PCB Plinth
  const umbilicalCurve = new THREE.CatmullRomCurve3([
    new THREE.Vector3(-3.82, -1.65, 5.95),
    new THREE.Vector3(-3.95, -1.78, 5.45),
    new THREE.Vector3(-4.15, -1.15, 4.92),
  ]);
  const umbilicalMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x22d3ee,
      emissive: 0x06b6d4,
      emissiveIntensity: 1.15,
      roughness: 0.28,
      metalness: 0.3,
    }),
  );
  const umbilicalMesh = new THREE.Mesh(
    track(new THREE.TubeGeometry(umbilicalCurve, 24, 0.055, 10, false)),
    umbilicalMat,
  );
  root.add(umbilicalMesh);

  // =========================================================================
  // 4. EMERALD XDP_DROP SHIELD EMITTER RINGS & CRIMSON SYN-FLOOD BURST SHARDS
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

  // High-Speed Cyan Ethernet Frame Shuttles (InstancedMesh: crisp elongated cyan frames above bus)
  const SHUTTLE_COUNT = isSw ? 24 : 36;
  const shuttleGeo = track(new THREE.BoxGeometry(0.76, 0.16, 0.28));
  const shuttleMat = track(
    new THREE.MeshStandardMaterial({
      color: 0x00f0ff,
      emissive: 0x06b6d4,
      emissiveIntensity: 2.35,
      roughness: 0.12,
      metalness: 0.18,
    }),
  );
  const shuttleInst = new THREE.InstancedMesh(shuttleGeo, shuttleMat, SHUTTLE_COUNT);
  root.add(shuttleInst);

  const shuttleLanes = [-1.15, 0.0, 1.15];
  const shuttles: FrameShuttleUnit[] = Array.from({ length: SHUTTLE_COUNT }, (_, i) => ({
    progress: i / SHUTTLE_COUNT,
    speed: 0.28 + (i % 4) * 0.035,
    laneIndex: i % 3,
    phase: i * 0.91,
  }));

  // Crimson SYN-Flood DDoS Burst Shards slamming & deflecting off XDP Shield Gate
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
    speed: 0.48 + (i % 6) * 0.05,
    laneZ: Math.sin(i * 2.13) * 1.85,
    heightOffset: Math.cos(i * 1.57) * 0.65,
    phase: i * 1.31,
    deflected: false,
    deflectTime: 0,
    pos: new THREE.Vector3(),
    vel: new THREE.Vector3(),
  }));

  // =========================================================================
  // 5. GOLDEN eBPF VERIFIER SAFETY BEAM & OVERHEAD SCAN GANTRY
  // =========================================================================
  const verifierGroup = new THREE.Group();
  verifierGroup.position.set(1.95, 1.58, 0);
  root.add(verifierGroup);

  // Twin Slim Optical Verifier Arch Arms framing the BPF Silicon Die
  const archPostGeo = track(new THREE.BoxGeometry(0.14, 2.05, 0.14));
  for (const zSign of [-1, 1]) {
    const post = new THREE.Mesh(archPostGeo, obsidianMat);
    post.position.set(0, 1.0, zSign * 1.72);
    post.castShadow = true;
    verifierGroup.add(post);

    const cap = new THREE.Mesh(
      track(new THREE.BoxGeometry(0.24, 0.12, 0.24)),
      copperAccentMat,
    );
    cap.position.set(0, 2.04, zSign * 1.72);
    verifierGroup.add(cap);
  }

  const archCrossbar = new THREE.Mesh(
    track(new THREE.BoxGeometry(3.2, 0.12, 0.16)),
    titaniumMat,
  );
  archCrossbar.position.set(0, 2.04, -1.72);
  verifierGroup.add(archCrossbar);

  const archCrossbarFront = new THREE.Mesh(
    track(new THREE.BoxGeometry(3.2, 0.12, 0.16)),
    titaniumMat,
  );
  archCrossbarFront.position.set(0, 2.04, 1.72);
  verifierGroup.add(archCrossbarFront);

  // Sweeping Golden Bytecode-Verifier Emitter Carriage + Translucent Laser Curtain
  const verifierCarriage = new THREE.Group();
  verifierCarriage.position.set(0, 2.04, 0);
  verifierGroup.add(verifierCarriage);

  const carriageBar = new THREE.Mesh(
    track(new THREE.BoxGeometry(0.18, 0.14, 3.6)),
    goldEmitterMat,
  );
  verifierCarriage.add(carriageBar);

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
  // Dual crossed volumetric golden bytecode-verifier laser curtains (vivid from front Hero & cutaway!)
  const verifierLaserSheet = new THREE.Mesh(
    track(new THREE.PlaneGeometry(2.6, 1.82)),
    verifierBeamMat,
  );
  verifierLaserSheet.rotation.y = Math.PI / 2;
  verifierLaserSheet.position.set(0, -0.94, 0);
  verifierCarriage.add(verifierLaserSheet);

  const verifierFrontCone = new THREE.Mesh(
    track(new THREE.CylinderGeometry(0.08, 1.15, 1.82, 4, 1, true)),
    verifierBeamMat,
  );
  verifierFrontCone.rotation.y = Math.PI / 4;
  verifierFrontCone.position.set(0, -0.94, 0);
  verifierCarriage.add(verifierFrontCone);

  // Secondary cross-cone glow along the laser scan line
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
    track(new THREE.BoxGeometry(0.12, 0.05, 2.55)),
    verifierFloorLineMat,
  );
  verifierFloorLine.position.set(0, -1.7, 0);
  verifierCarriage.add(verifierFloorLine);

  // Counter-rotating Golden Verifier Lock Ring around BPF Die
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
  // 6. ZERO-COPY AF_XDP FAST-PATH RAIL & DIRECTIONAL CHEVRON PULSES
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
  for (const zSign of [-1, 1]) {
    const railCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-7.05, 0.78, zSign * 1.48),
      new THREE.Vector3(-3.2, 1.56, zSign * 1.48),
      new THREE.Vector3(1.95, 1.92, zSign * 1.48),
      new THREE.Vector3(6.1, 1.64, zSign * 1.48),
      new THREE.Vector3(7.55, 1.12, zSign * 1.48),
    ]);
    const railMesh = new THREE.Mesh(
      track(new THREE.TubeGeometry(railCurve, 48, 0.055, 10, false)),
      afXdpRailMat,
    );
    root.add(railMesh);
  }

  // Animated Directional Zero-Copy Chevron Pulses gliding along the AF_XDP Fast-Path Rail
  const CHEVRON_COUNT = 18;
  const chevronGeo = track(new THREE.ConeGeometry(0.14, 0.34, 3));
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
  // 7. SUB-US LOCK STABILITY HALOS (Crowning Kernel Pipeline + Verifier Console)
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
  pipelineHaloGroup.position.set(1.95, 3.12, 0);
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
  consoleHalo.position.set(-3.82, 0.78, 6.42);
  consoleHalo.rotation.x = Math.PI / 2;
  root.add(consoleHalo);

  // Pre-allocated scratch objects for ZERO per-frame allocations
  const dummyObj = new THREE.Object3D();
  const tmpColor = new THREE.Color();

  // Smoothly damped engineer pose angles
  const poseState = {
    headYaw: 0.04,
    headPitch: -0.16,
    torsoYaw: 0.02,
    leftShoulderX: -0.65,
    leftShoulderZ: 0.25,
    leftElbowX: -0.6,
    rightShoulderX: -0.45,
    rightShoulderZ: -0.12,
    rightElbowX: -0.82,
  };

  let chevronPhase = 0;

  return {
    root,
    pickableEngineerMeshes,

    update(dt, elapsedSec, frame, isEbpfMode) {
      const safeDt = Math.min(0.05, Math.max(0, dt));
      const alpha = dampFactor(6.5, Math.max(safeDt, 0.016));

      // 1. Update Engineer Natural Breathing & Phase-Driven Expressive Pose
      const breath = Math.sin(elapsedSec * 2.1);
      torsoGroup.position.y = 1.96 + breath * 0.022;
      torsoGroup.scale.y = 1.0 + breath * 0.008;

      let targetHeadYaw = 0.06;
      let targetHeadPitch = -0.15;
      let targetTorsoYaw = 0.04;
      let targetLShX = -0.68;
      let targetLShZ = 0.34;
      let targetLElbX = -0.62;
      let targetRShX = -0.44;
      let targetRShZ = -0.14;
      let targetRElbX = -0.84;

      if (frame.engineerPose === "inspect_console") {
        // Inspecting illuminated eBPF verifier console & golden scan beam
        targetHeadYaw = 0.14 + Math.sin(elapsedSec * 1.1) * 0.12;
        targetHeadPitch = -0.14 + Math.sin(elapsedSec * 0.85) * 0.04;
        targetTorsoYaw = 0.1;
        targetLShX = -0.64 + Math.sin(elapsedSec * 3.4) * 0.07;
        targetLShZ = 0.48;
        targetLElbX = -0.58 + Math.cos(elapsedSec * 3.4) * 0.08;
        targetRShX = -0.32;
        targetRShZ = -0.06;
        targetRElbX = -1.18;
      } else if (frame.engineerPose === "point_xdp_gate") {
        // Dramatically raising left arm gesturing straight toward blazing emerald XDP_DROP Shield Gate
        targetHeadYaw = 0.12 + Math.sin(elapsedSec * 1.6) * 0.08;
        targetHeadPitch = -0.22;
        targetTorsoYaw = 0.14;
        targetLShX = -0.34 + Math.sin(elapsedSec * 2.8) * 0.06;
        targetLShZ = 1.48;
        targetLElbX = -0.24;
        targetRShX = -0.38;
        targetRShZ = -0.08;
        targetRElbX = -1.22;
      } else if (frame.engineerPose === "guide_fastpath") {
        // Sweeping arm smoothly along the zero-copy AF_XDP fast-path rail
        targetHeadYaw = 0.22 + Math.sin(elapsedSec * 1.4) * 0.12;
        targetHeadPitch = -0.2;
        targetTorsoYaw = 0.18;
        targetLShX = -0.45;
        targetLShZ = 1.24 + Math.sin(elapsedSec * 2.4) * 0.16;
        targetLElbX = -0.32;
        targetRShX = -0.3;
        targetRShZ = -0.14;
        targetRElbX = -1.05;
      } else {
        // approve_lock: tranquil high-precision stance logging 0% packet loss
        targetHeadYaw = 0.04 + Math.sin(elapsedSec * 0.9) * 0.08;
        targetHeadPitch = -0.16 + Math.sin(elapsedSec * 2.2) * 0.04;
        targetTorsoYaw = 0.02;
        targetLShX = -0.56;
        targetLShZ = 0.42;
        targetLElbX = -0.68;
        targetRShX = -0.52;
        targetRShZ = -0.12;
        targetRElbX = -1.26;
      }

      poseState.headYaw += (targetHeadYaw - poseState.headYaw) * alpha;
      poseState.headPitch += (targetHeadPitch - poseState.headPitch) * alpha;
      poseState.torsoYaw += (targetTorsoYaw - poseState.torsoYaw) * alpha;
      poseState.leftShoulderX += (targetLShX - poseState.leftShoulderX) * alpha;
      poseState.leftShoulderZ += (targetLShZ - poseState.leftShoulderZ) * alpha;
      poseState.leftElbowX += (targetLElbX - poseState.leftElbowX) * alpha;
      poseState.rightShoulderX += (targetRShX - poseState.rightShoulderX) * alpha;
      poseState.rightShoulderZ += (targetRShZ - poseState.rightShoulderZ) * alpha;
      poseState.rightElbowX += (targetRElbX - poseState.rightElbowX) * alpha;

      torsoGroup.rotation.y = poseState.torsoYaw;
      headGroup.rotation.y = poseState.headYaw;
      headGroup.rotation.x = poseState.headPitch;

      leftShoulderGroup.rotation.set(poseState.leftShoulderX, 0, poseState.leftShoulderZ);
      leftElbowGroup.rotation.x = poseState.leftElbowX;
      rightShoulderGroup.rotation.set(poseState.rightShoulderX, 0, poseState.rightShoulderZ);
      rightElbowGroup.rotation.x = poseState.rightElbowX;

      // Subtle eBPF emblem & AR glasses HUD pulse
      emblemCore.rotation.z = elapsedSec * 1.4;
      emblemAmberMat.emissiveIntensity = 1.25 + 0.45 * Math.sin(elapsedSec * 3.0);
      arLensMat.opacity = 0.18 + 0.07 * Math.sin(elapsedSec * 4.2);

      // 2. Console Phase Accent Sync
      tmpColor.setHex(frame.consoleAccentHex);
      consoleAccentMat.color.lerp(tmpColor, alpha);
      consoleAccentMat.emissive.lerp(tmpColor, alpha);
      consoleAccentMat.emissiveIntensity = 1.15 + 0.45 * Math.sin(elapsedSec * 3.6);
      slateScreenMat.color.lerp(tmpColor, alpha * 0.6);
      ringDialGlow.rotation.z = elapsedSec * 1.8;

      // 3. Golden eBPF Verifier Safety Beam Sweep across BPF Silicon Die
      const vInt = frame.verifierBeamIntensity;
      verifierCarriage.position.x = -1.25 + frame.verifierSweepU * 2.5;
      verifierBeamMat.opacity = 0.04 + vInt * 0.44;
      verifierFloorLineMat.opacity = 0.08 + vInt * 0.88;
      verifierLockRingMat.opacity = 0.08 + vInt * 0.74;
      verifierLockRing.rotation.z = elapsedSec * (0.8 + vInt * 1.8);
      const lockPulse = 0.94 + vInt * 0.14 * Math.sin(elapsedSec * 4.0);
      verifierLockRing.scale.set(lockPulse, lockPulse, 1);
      goldEmitterMat.emissiveIntensity = 0.45 + vInt * 1.65;

      // 4. Emerald XDP_DROP Shield Emitter & Impact Pulse Ring
      const shieldPow = frame.xdpShieldPower;
      outerShieldRing.rotation.x = elapsedSec * (0.35 + shieldPow * 0.9);
      emeraldShieldRingMat.opacity = 0.14 + shieldPow * 0.82;
      shieldCurtainMat.opacity = 0.04 + shieldPow * 0.28;
      const pulsePhase = (elapsedSec * (1.2 + shieldPow * 2.0)) % 1.0;
      const pulseScale = 0.38 + pulsePhase * 1.15;
      impactPulseRing.scale.set(pulseScale, pulseScale, 1);
      impactPulseRingMat.opacity = (1.0 - pulsePhase) * shieldPow * 0.9;
      emitterNodeMat.emissiveIntensity = 0.4 + shieldPow * 2.1;

      // 5. Wire-Speed Cyan Ethernet Frame Shuttles (NIC -> Socket Conduit, crisp above tubes)
      const shuttleSpeedMult = frame.afXdpRailSpeed * (isEbpfMode ? 1.0 : 0.42);
      const shuttleStretch = 0.96 + frame.afXdpRailGlow * 0.72;
      shuttleMat.emissiveIntensity = 1.45 + frame.afXdpRailGlow * 1.5;

      for (let i = 0; i < SHUTTLE_COUNT; i += 1) {
        const s = shuttles[i];
        s.progress += safeDt * s.speed * shuttleSpeedMult;
        if (s.progress > 1.0) s.progress -= 1.0;

        const x = -7.0 + s.progress * 14.55;
        const z = shuttleLanes[s.laneIndex];
        let y = 1.0;
        if (isEbpfMode) {
          const bridgeT = Math.max(0, Math.min(1, (x + 5.2) / 12.2));
          y = 1.0 + Math.sin(bridgeT * Math.PI) * 1.14;
        } else if (x > -1.75 && x < 5.55) {
          const u = (x + 1.75) / 7.3;
          y = -0.45 + Math.sin(u * Math.PI) * 0.25;
        }
        dummyObj.position.set(x, y, z);
        dummyObj.rotation.set(0, 0, Math.cos(s.progress * Math.PI) * 0.14);
        dummyObj.scale.set(shuttleStretch, 1.0, 1.0);
        dummyObj.updateMatrix();
        shuttleInst.setMatrixAt(i, dummyObj.matrix);
      }
      shuttleInst.instanceMatrix.needsUpdate = true;

      // 6. Crimson SYN-Flood DDoS Packet Bursts Slamming & Deflecting at XDP Gate
      const activeShards = Math.min(
        SHARD_COUNT,
        Math.max(8, Math.round((frame.synFloodBurstScale / 1.55) * SHARD_COUNT)),
      );
      const shardSpeedMult = 0.85 + frame.synFloodBurstScale * 0.75;

      for (let i = 0; i < SHARD_COUNT; i += 1) {
        const sh = shards[i];
        if (i >= activeShards) {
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
        dummyObj.position.set(x, y, sh.laneZ);
        dummyObj.rotation.set(0, 0, 0);
        dummyObj.scale.set(1.15, 0.95, 0.95);
        dummyObj.updateMatrix();
        shardInst.setMatrixAt(i, dummyObj.matrix);
      }
      shardInst.instanceMatrix.needsUpdate = true;

      // 7. Zero-Copy AF_XDP Fast-Path Rail & Directional Chevrons
      afXdpRailMat.emissiveIntensity = 0.45 + frame.afXdpRailGlow * 1.9;
      afXdpRailMat.opacity = 0.35 + frame.afXdpRailGlow * 0.6;
      chevronMat.opacity = 0.18 + frame.afXdpRailGlow * 0.78;
      chevronPhase = (chevronPhase + safeDt * 0.38 * frame.afXdpRailSpeed) % 1.0;

      for (let i = 0; i < CHEVRON_COUNT; i += 1) {
        const half = i < CHEVRON_COUNT / 2 ? -1 : 1;
        const localIdx = i % (CHEVRON_COUNT / 2);
        const u = (localIdx / (CHEVRON_COUNT / 2) + chevronPhase) % 1.0;
        const x = -6.9 + u * 14.3;
        const bridgeT = Math.max(0, Math.min(1, (x + 5.2) / 12.2));
        const y = 0.84 + Math.sin(bridgeT * Math.PI) * 1.12;
        dummyObj.position.set(x, y, half * 1.48);
        dummyObj.rotation.set(0, 0, 0);
        const sc = 0.7 + frame.afXdpRailGlow * 0.55;
        dummyObj.scale.set(sc * 1.2, sc, sc);
        dummyObj.updateMatrix();
        chevronInst.setMatrixAt(i, dummyObj.matrix);
      }
      chevronInst.instanceMatrix.needsUpdate = true;

      // 8. Sub-us Lock Emerald Stability Halos (Crowning Pipeline & Console)
      const haloInt = frame.stabilityHaloIntensity;
      pipelineHaloMat.opacity = 0.06 + haloInt * 0.74;
      pipelineHaloOuter.rotation.z = elapsedSec * 0.45;
      pipelineHaloInner.rotation.z = -elapsedSec * 0.72;
      const haloBob = Math.sin(elapsedSec * 2.2) * 0.08;
      pipelineHaloGroup.position.y = 3.12 + haloBob;
      const haloScale = 0.88 + haloInt * 0.16;
      pipelineHaloGroup.scale.setScalar(haloScale);

      consoleHaloMat.opacity = 0.05 + haloInt * 0.68;
      consoleHalo.rotation.z = -elapsedSec * 0.6;
      consoleHalo.position.y = 0.78 + haloBob * 0.6;
    },

    dispose() {
      for (const item of trackedDisposables) {
        item.dispose();
      }
      trackedDisposables.length = 0;
    },
  };
}
