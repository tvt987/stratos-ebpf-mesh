import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import type { AttackVector, MeshMode, XdpDdosResponse } from "../engines/datapathEngine";
import type { Locale, UiDictionary } from "../i18n";
import {
  FpsTelemetryAccumulator,
  clampFrameDelta,
  expDampAlpha,
} from "../utils/studioMotion";

export type CameraPreset = "pipeline" | "xdp_edge" | "top";

interface KernelPipeline3DProps {
  mode: MeshMode;
  attackPpsMillions: number;
  floodActive: boolean;
  attackVector: AttackVector;
  xdpResult: XdpDdosResponse;
  p99Ms: number;
  t: UiDictionary;
  isPaused?: boolean;
  onTogglePause?: () => void;
  cameraResetSeq?: number;
  onResetCamera?: () => void;
  locale?: Locale;
}

interface StageMeta {
  id: string;
  title: string;
  x: number;
  ebpfHook: string;
  sidecarHook: string;
  ebpfDetail: string;
  sidecarDetail: string;
}

const STAGES: StageMeta[] = [
  {
    id: "nic_ring",
    title: "01 // 100GbE NIC RX RING",
    x: -11,
    ebpfHook: "mlx5e_napi_poll (DMA Ring)",
    sidecarHook: "mlx5e_napi_poll (DMA Ring)",
    ebpfDetail: "Zero-copy DMA frame arrival across RSS hardware queues before kernel memory allocation.",
    sidecarDetail: "NIC DMA ring feeds every packet directly into ksoftirqd and __alloc_skb slab allocator.",
  },
  {
    id: "xdp_hook",
    title: "02 // XDP DRIVER HOOK",
    x: -5.5,
    ebpfHook: "SEC(\"xdp\") -> XDP_DROP (14 ns/pkt)",
    sidecarHook: "BYPASSED (No XDP Attached)",
    ebpfDetail: "JIT-compiled eBPF drops SYN/RST flood frames inside the NIC driver with 0 sk_buff allocations.",
    sidecarDetail: "Malicious packets bypass NIC edge unchallenged and enter Linux netfilter & conntrack tables.",
  },
  {
    id: "bpf_maps",
    title: "03 // BPF MAPS vs IPTABLES",
    x: 0,
    ebpfHook: "BPF_MAP_TYPE_SOCKHASH + Per-CPU LRU",
    sidecarHook: "iptables PREROUTING + nf_conntrack",
    ebpfDetail: "O(1) lock-free per-CPU BPF hash lookups resolve socket peers and L4 policy without spinlocks.",
    sidecarDetail: "O(N) iptables rule walk and global nf_conntrack spinlock saturate CPU cores past ~1.5M pps.",
  },
  {
    id: "datapath",
    title: "04 // SOCKMAP vs SIDECAR",
    x: 5.5,
    ebpfHook: "BPF_PROG_TYPE_SK_MSG Zero-Copy Conduit",
    sidecarHook: "Envoy Userspace Detour (2x Loopback)",
    ebpfDetail: "bpf_msg_redirect_hash splices socket payloads directly between peers; 0 TCP/IP stack traversals.",
    sidecarDetail: "Packets take an elevated userspace Envoy proxy detour with 6 buffer copies and 8 context switches.",
  },
  {
    id: "k8s_pods",
    title: "05 // K8S POD MESH",
    x: 11,
    ebpfHook: "Protected Pods (0.0% Flood CPU Tax)",
    sidecarHook: "Saturated Pods (Envoy + SoftIRQ Tax)",
    ebpfDetail: "Application containers receive 100% legitimate traffic at sub-0.20ms P99 latency.",
    sidecarDetail: "Per-pod 65MB Envoy sidecars & softirq livelock starve production application handlers.",
  },
];

const CAMERA_TARGETS: Record<CameraPreset, { pos: [number, number, number]; look: [number, number, number] }> = {
  pipeline: { pos: [0, 8.6, 21.5], look: [0, 0.7, 0] },
  xdp_edge: { pos: [-7.2, 4.2, 10.6], look: [-5.2, 0.8, 0] },
  top: { pos: [0, 24.5, 4.2], look: [0, 0, 0] },
};

interface PacketState {
  mesh: THREE.Mesh;
  isAttack: boolean;
  progress: number;
  speed: number;
  laneZ: number;
  phase: number;
  deflected: boolean;
  deflectTime: number;
  deflectVel: THREE.Vector3;
}

export const KernelPipeline3D: React.FC<KernelPipeline3DProps> = ({
  mode,
  attackPpsMillions,
  floodActive,
  attackVector,
  xdpResult,
  p99Ms,
  t,
  isPaused = false,
  onTogglePause,
  cameraResetSeq = 0,
  onResetCamera,
  locale = "en",
}) => {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const fpsPillRef = useRef<HTMLSpanElement | null>(null);
  const syncLoopRef = useRef<(() => void) | null>(null);
  const resetCameraInnerRef = useRef<(() => void) | null>(null);
  const [cameraPreset, setCameraPreset] = useState<CameraPreset>("pipeline");
  const [selectedStageId, setSelectedStageId] = useState<string>("xdp_hook");
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);

  const liveStateRef = useRef({
    mode,
    attackPpsMillions,
    floodActive,
    cameraPreset,
    isPaused,
  });

  useEffect(() => {
    liveStateRef.current = { mode, attackPpsMillions, floodActive, cameraPreset, isPaused };
    syncLoopRef.current?.();
  }, [mode, attackPpsMillions, floodActive, cameraPreset, isPaused]);

  useEffect(() => {
    if (cameraResetSeq > 0) {
      setCameraPreset("pipeline");
      resetCameraInnerRef.current?.();
    }
  }, [cameraResetSeq]);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
    } catch {
      setWebglUnavailable(true);
      return;
    }

    const width = container.clientWidth || 880;
    const height = container.clientHeight || 460;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    renderer.setClearColor(0x0a0d12, 1);
    container.replaceChildren(renderer.domElement);

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x0a0d12, 0.017);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 120);
    camera.position.set(...CAMERA_TARGETS.pipeline.pos);
    const currentLook = new THREE.Vector3(...CAMERA_TARGETS.pipeline.look);
    camera.lookAt(currentLook);

    // Lighting
    scene.add(new THREE.AmbientLight(0xdbeafe, 0.65));
    const dirLight = new THREE.DirectionalLight(0xffffff, 0.9);
    dirLight.position.set(8, 16, 12);
    scene.add(dirLight);
    const limePoint = new THREE.PointLight(0x84cc16, 2.2, 24);
    limePoint.position.set(-5.5, 2.4, 2.5);
    scene.add(limePoint);
    const violetPoint = new THREE.PointLight(0xa855f7, 1.8, 22);
    violetPoint.position.set(5.5, 4.5, 2.5);
    scene.add(violetPoint);

    // Architectural grid floor
    const grid = new THREE.GridHelper(38, 38, 0x243042, 0x151e2c);
    grid.position.y = -2.2;
    scene.add(grid);

    // Clickable stage colliders & visual anchors
    const clickableMeshes: THREE.Object3D[] = [];
    const stageBaseMat = new THREE.MeshStandardMaterial({
      color: 0x111620,
      metalness: 0.35,
      roughness: 0.65,
    });
    const edgeLineMat = new THREE.LineBasicMaterial({ color: 0x2c3c54 });

    STAGES.forEach((st) => {
      const baseGeo = new THREE.BoxGeometry(3.4, 0.35, 6.2);
      const baseMesh = new THREE.Mesh(baseGeo, stageBaseMat);
      baseMesh.position.set(st.x, -1.95, 0);
      baseMesh.userData = { stageId: st.id };
      scene.add(baseMesh);
      clickableMeshes.push(baseMesh);

      const edges = new THREE.LineSegments(new THREE.EdgesGeometry(baseGeo), edgeLineMat);
      edges.position.copy(baseMesh.position);
      scene.add(edges);
    });

    // Stage 1: 100GbE NIC Ring (rotating cyan torus + ingress hub)
    const nicGroup = new THREE.Group();
    nicGroup.position.set(-11, 0.3, 0);
    const nicRingGeo = new THREE.TorusGeometry(1.55, 0.14, 16, 48);
    const nicRingMat = new THREE.MeshStandardMaterial({
      color: 0x06b6d4,
      emissive: 0x06b6d4,
      emissiveIntensity: 0.55,
      metalness: 0.6,
      roughness: 0.25,
    });
    const nicRing = new THREE.Mesh(nicRingGeo, nicRingMat);
    nicRing.rotation.y = Math.PI / 2;
    nicRing.userData = { stageId: "nic_ring" };
    nicGroup.add(nicRing);
    clickableMeshes.push(nicRing);

    const nicInnerGeo = new THREE.TorusGeometry(1.05, 0.06, 12, 32);
    const nicInner = new THREE.Mesh(
      nicInnerGeo,
      new THREE.MeshBasicMaterial({ color: 0x38bdf8, wireframe: true }),
    );
    nicInner.rotation.y = Math.PI / 2;
    nicGroup.add(nicInner);
    scene.add(nicGroup);

    // Stage 2: XDP Driver Hook Shield (Hexagonal Lime Energy Barrier)
    const xdpGroup = new THREE.Group();
    xdpGroup.position.set(-5.5, 0.45, 0);
    const shieldGeo = new THREE.CylinderGeometry(2.1, 2.1, 0.16, 6);
    const shieldMat = new THREE.MeshStandardMaterial({
      color: 0x84cc16,
      emissive: 0x84cc16,
      emissiveIntensity: 0.65,
      transparent: true,
      opacity: 0.32,
      roughness: 0.2,
    });
    const shieldMesh = new THREE.Mesh(shieldGeo, shieldMat);
    shieldMesh.rotation.z = Math.PI / 2;
    shieldMesh.userData = { stageId: "xdp_hook" };
    xdpGroup.add(shieldMesh);
    clickableMeshes.push(shieldMesh);

    const shieldRimGeo = new THREE.RingGeometry(1.82, 2.15, 6);
    const shieldRimMat = new THREE.MeshBasicMaterial({
      color: 0x84cc16,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.9,
    });
    const shieldRim = new THREE.Mesh(shieldRimGeo, shieldRimMat);
    shieldRim.rotation.y = Math.PI / 2;
    xdpGroup.add(shieldRim);
    scene.add(xdpGroup);

    // Stage 3: BPF Hash Maps (3x3 lime/cyan cube grid) vs iptables bars (congested violet walls)
    const bpfMapGroup = new THREE.Group();
    bpfMapGroup.position.set(0, 0.35, 0);
    const bpfCubeMat = new THREE.MeshStandardMaterial({
      color: 0x84cc16,
      emissive: 0x4d7c0f,
      emissiveIntensity: 0.5,
      metalness: 0.4,
      roughness: 0.3,
    });
    for (let r = -1; r <= 1; r += 1) {
      for (let c = -1; c <= 1; c += 1) {
        const cube = new THREE.Mesh(new THREE.BoxGeometry(0.65, 0.65, 0.65), bpfCubeMat);
        cube.position.set(r * 0.9, 0.1 + ((r + c) % 2) * 0.35, c * 1.1);
        cube.userData = { stageId: "bpf_maps" };
        bpfMapGroup.add(cube);
        clickableMeshes.push(cube);
      }
    }
    scene.add(bpfMapGroup);

    const iptablesGroup = new THREE.Group();
    iptablesGroup.position.set(0, 0.35, 0);
    const iptWallMat = new THREE.MeshStandardMaterial({
      color: 0xa855f7,
      emissive: 0x7e22ce,
      emissiveIntensity: 0.55,
      transparent: true,
      opacity: 0.72,
    });
    for (let i = -2; i <= 2; i += 1) {
      const bar = new THREE.Mesh(new THREE.BoxGeometry(0.28, 2.5, 4.4), iptWallMat);
      bar.position.set(i * 0.62, 0.15, 0);
      bar.userData = { stageId: "bpf_maps" };
      iptablesGroup.add(bar);
      clickableMeshes.push(bar);
    }
    scene.add(iptablesGroup);

    // Stage 4: Sockmap Fastpath (straight glowing cyan/lime rails) vs Envoy Sidecar Detour Loop (elevated violet proxy)
    const sockmapGroup = new THREE.Group();
    const fastpathMat = new THREE.MeshStandardMaterial({
      color: 0x06b6d4,
      emissive: 0x06b6d4,
      emissiveIntensity: 0.65,
      transparent: true,
      opacity: 0.78,
    });
    [-1.4, 0, 1.4].forEach((zOff) => {
      const tube = new THREE.Mesh(new THREE.CylinderGeometry(0.08, 0.08, 19.5, 10), fastpathMat);
      tube.rotation.z = Math.PI / 2;
      tube.position.set(0.2, 0.25, zOff);
      tube.userData = { stageId: "datapath" };
      sockmapGroup.add(tube);
    });
    scene.add(sockmapGroup);

    const sidecarDetourGroup = new THREE.Group();
    const envoyBoxMat = new THREE.MeshStandardMaterial({
      color: 0xa855f7,
      emissive: 0x9333ea,
      emissiveIntensity: 0.7,
      transparent: true,
      opacity: 0.85,
    });
    const envoyProxyNode = new THREE.Mesh(new THREE.BoxGeometry(2.6, 1.35, 4.2), envoyBoxMat);
    envoyProxyNode.position.set(5.5, 3.6, 0);
    envoyProxyNode.userData = { stageId: "datapath" };
    sidecarDetourGroup.add(envoyProxyNode);
    clickableMeshes.push(envoyProxyNode);

    const detourCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(1.5, 0.25, 0),
      new THREE.Vector3(3.2, 3.6, 0),
      new THREE.Vector3(5.5, 3.6, 0),
      new THREE.Vector3(7.8, 3.6, 0),
      new THREE.Vector3(9.4, 0.25, 0),
    ]);
    const detourTubeGeo = new THREE.TubeGeometry(detourCurve, 44, 0.11, 10, false);
    const detourTubeMat = new THREE.MeshStandardMaterial({
      color: 0xa855f7,
      emissive: 0xa855f7,
      emissiveIntensity: 0.65,
      transparent: true,
      opacity: 0.75,
    });
    sidecarDetourGroup.add(new THREE.Mesh(detourTubeGeo, detourTubeMat));
    scene.add(sidecarDetourGroup);

    // Stage 5: Kubernetes Pod Mesh (6 pods in 2x3 rack)
    const podMeshes: THREE.Mesh[] = [];
    const podMats: THREE.MeshStandardMaterial[] = [];
    const podGeo = new THREE.BoxGeometry(1.15, 1.15, 1.15);
    for (let row = 0; row < 2; row += 1) {
      for (let col = -1; col <= 1; col += 1) {
        const pMat = new THREE.MeshStandardMaterial({
          color: 0x162233,
          emissive: 0x06b6d4,
          emissiveIntensity: 0.45,
          metalness: 0.3,
          roughness: 0.35,
        });
        const pod = new THREE.Mesh(podGeo, pMat);
        pod.position.set(10.5 + row * 1.45, -0.45 + row * 1.45, col * 1.75);
        pod.userData = { stageId: "k8s_pods" };
        scene.add(pod);
        clickableMeshes.push(pod);
        podMeshes.push(pod);
        podMats.push(pMat);
      }
    }

    // Animated Packet Pools (Legitimate Cyan/Lime + Attack Crimson)
    const packets: PacketState[] = [];
    const legitGeo = new THREE.SphereGeometry(0.18, 10, 10);
    const attackGeo = new THREE.OctahedronGeometry(0.22, 0);

    const legitMat = new THREE.MeshBasicMaterial({ color: 0x06b6d4 });
    const legitLimeMat = new THREE.MeshBasicMaterial({ color: 0x84cc16 });
    const attackMat = new THREE.MeshBasicMaterial({ color: 0xf43f5e });

    const lanes = [-1.4, 0, 1.4];
    for (let i = 0; i < 36; i += 1) {
      const m = new THREE.Mesh(legitGeo, i % 2 === 0 ? legitMat : legitLimeMat);
      scene.add(m);
      packets.push({
        mesh: m,
        isAttack: false,
        progress: (i / 36) % 1,
        speed: 0.24 + (i % 5) * 0.025,
        laneZ: lanes[i % lanes.length],
        phase: i * 0.7,
        deflected: false,
        deflectTime: 0,
        deflectVel: new THREE.Vector3(),
      });
    }

    for (let i = 0; i < 72; i += 1) {
      const m = new THREE.Mesh(attackGeo, attackMat);
      scene.add(m);
      packets.push({
        mesh: m,
        isAttack: true,
        progress: (i / 72) % 1,
        speed: 0.34 + (i % 7) * 0.035,
        laneZ: (Math.sin(i * 1.7) * 1.85),
        phase: i * 1.13,
        deflected: false,
        deflectTime: 0,
        deflectVel: new THREE.Vector3(),
      });
    }

    // Pointer drag orbit + click raycasting
    let isDragging = false;
    let dragDistance = 0;
    let prevX = 0;
    let prevY = 0;
    let orbitYawOffset = 0;
    let orbitPitchOffset = 0;
    let zoomScale = 1.0;

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    const onPointerDown = (ev: PointerEvent) => {
      isDragging = true;
      dragDistance = 0;
      prevX = ev.clientX;
      prevY = ev.clientY;
    };
    const onPointerMove = (ev: PointerEvent) => {
      if (!isDragging) return;
      const dx = ev.clientX - prevX;
      const dy = ev.clientY - prevY;
      dragDistance += Math.abs(dx) + Math.abs(dy);
      orbitYawOffset = Math.max(-0.9, Math.min(0.9, orbitYawOffset - dx * 0.0045));
      orbitPitchOffset = Math.max(-0.4, Math.min(0.55, orbitPitchOffset + dy * 0.0035));
      prevX = ev.clientX;
      prevY = ev.clientY;
    };
    const onPointerUp = (ev: PointerEvent) => {
      if (isDragging && dragDistance < 6) {
        const rect = renderer.domElement.getBoundingClientRect();
        pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
        pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
        raycaster.setFromCamera(pointer, camera);
        const hits = raycaster.intersectObjects(clickableMeshes, false);
        if (hits.length > 0 && typeof hits[0].object.userData?.stageId === "string") {
          setSelectedStageId(hits[0].object.userData.stageId as string);
        }
      }
      isDragging = false;
    };
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault();
      zoomScale = Math.max(0.62, Math.min(1.45, zoomScale + ev.deltaY * 0.0006));
    };

    renderer.domElement.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    renderer.domElement.addEventListener("wheel", onWheel, { passive: false });

    const onResize = () => {
      if (!container) return;
      const w = container.clientWidth || 880;
      const h = container.clientHeight || 495;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener("resize", onResize);
    const resizeObs = typeof ResizeObserver !== "undefined" ? new ResizeObserver(onResize) : null;
    resizeObs?.observe(container);

    let rafId = 0;
    let lastFrameTime = 0;
    let simElapsed = 0;
    let isTabVisible = typeof document !== "undefined" ? !document.hidden : true;
    let isInViewport = true;
    const fpsTracker = new FpsTelemetryAccumulator(500);
    const reducedMotionMq =
      typeof window !== "undefined" && typeof window.matchMedia === "function"
        ? window.matchMedia("(prefers-reduced-motion: reduce)")
        : null;
    let prefersReduced = reducedMotionMq?.matches ?? false;

    const baseVec = new THREE.Vector3();
    const targetPos = new THREE.Vector3();
    const targetLook = new THREE.Vector3();

    const setFpsLabel = (text: string) => {
      if (fpsPillRef.current && fpsPillRef.current.textContent !== text) {
        fpsPillRef.current.textContent = text;
      }
    };

    const shouldRun = () => isTabVisible && isInViewport && !liveStateRef.current.isPaused;

    const stopLoop = () => {
      if (rafId !== 0) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      lastFrameTime = 0;
      fpsTracker.reset(0);
      setFpsLabel(liveStateRef.current.isPaused ? "PAUSED | 0.0 ms" : "IDLE | 0.0 ms");
    };

    const animate = (now: number) => {
      if (!shouldRun()) {
        stopLoop();
        return;
      }
      rafId = requestAnimationFrame(animate);
      const dt = lastFrameTime > 0 ? Math.min(clampFrameDelta(now, lastFrameTime, 0.05), 0.05) : 0;
      lastFrameTime = now;

      const sample = fpsTracker.recordFrame(now);
      if (sample) {
        setFpsLabel(prefersReduced ? `REDUCED | ${sample.frameMs.toFixed(1)} ms` : sample.label);
      }

      const simDt = prefersReduced ? 0 : dt;
      simElapsed += simDt;
      const elapsed = simElapsed;
      const { mode: curMode, attackPpsMillions: curPps, floodActive: curFlood, cameraPreset: curPreset } =
        liveStateRef.current;

      const isEbpf = curMode === "ebpf_sockmap";
      const activeAttackCount = curFlood ? Math.min(72, Math.max(12, Math.round((curPps / 40) * 72))) : 0;

      // Smooth frame-rate independent exponential camera transition + orbit offset
      const targetCfg = CAMERA_TARGETS[curPreset];
      baseVec.set(...targetCfg.pos).multiplyScalar(zoomScale);
      const cosY = Math.cos(orbitYawOffset);
      const sinY = Math.sin(orbitYawOffset);
      const rotX = baseVec.x * cosY - baseVec.z * sinY;
      const rotZ = baseVec.x * sinY + baseVec.z * cosY;
      targetPos.set(rotX, Math.max(1.5, baseVec.y + orbitPitchOffset * 8), rotZ);
      targetLook.set(...targetCfg.look);

      const camAlpha = dt > 0 ? expDampAlpha(5.2, dt) : 0.08;
      camera.position.lerp(targetPos, camAlpha);
      currentLook.lerp(targetLook, camAlpha);
      camera.lookAt(currentLook);

      // Animate stage architecture
      nicRing.rotation.x += simDt * (curFlood ? 2.6 : 0.9);
      nicInner.rotation.x -= simDt * 1.4;

      shieldMesh.rotation.x = elapsed * 0.55;
      shieldMat.opacity = isEbpf ? (curFlood ? 0.42 + Math.sin(elapsed * 14) * 0.14 : 0.3) : 0.06;
      shieldMat.emissiveIntensity = isEbpf ? (curFlood ? 1.25 : 0.6) : 0.08;
      shieldRimMat.opacity = isEbpf ? 0.95 : 0.18;
      limePoint.intensity = isEbpf ? (curFlood ? 3.8 : 2.1) : 0.35;

      bpfMapGroup.visible = isEbpf;
      iptablesGroup.visible = !isEbpf;
      sockmapGroup.visible = isEbpf;
      sidecarDetourGroup.visible = !isEbpf;
      violetPoint.intensity = isEbpf ? 0.25 : 2.4;

      if (isEbpf) {
        bpfMapGroup.rotation.y = Math.sin(elapsed * 0.6) * 0.18;
      } else {
        envoyProxyNode.position.y = 3.6 + Math.sin(elapsed * 2.5) * 0.12;
      }

      // Pod health glow (cyan/lime in eBPF, crimson saturation flash in Sidecar under flood)
      podMats.forEach((pm, idx) => {
        if (!isEbpf && curFlood) {
          const pulse = 0.6 + 0.4 * Math.sin(elapsed * 10 + idx);
          pm.emissive.setHex(0xf43f5e);
          pm.emissiveIntensity = 0.55 + pulse * 0.75;
        } else if (isEbpf) {
          pm.emissive.setHex(0x84cc16);
          pm.emissiveIntensity = 0.45 + 0.15 * Math.sin(elapsed * 2.2 + idx);
        } else {
          pm.emissive.setHex(0xa855f7);
          pm.emissiveIntensity = 0.45;
        }
      });

      // Animate packets
      let attackSeen = 0;
      for (const pkt of packets) {
        if (pkt.isAttack) {
          attackSeen += 1;
          if (attackSeen > activeAttackCount) {
            pkt.mesh.visible = false;
            continue;
          }
          pkt.mesh.visible = true;

          if (pkt.deflected) {
            pkt.deflectTime += simDt;
            pkt.mesh.position.addScaledVector(pkt.deflectVel, simDt);
            pkt.deflectVel.y -= 14.0 * simDt;
            pkt.mesh.rotation.x += simDt * 9;
            pkt.mesh.rotation.y += simDt * 7;
            const s = Math.max(0.01, 1.0 - pkt.deflectTime * 1.9);
            pkt.mesh.scale.setScalar(s);
            if (pkt.deflectTime > 0.52) {
              pkt.deflected = false;
              pkt.progress = 0;
              pkt.mesh.scale.setScalar(1);
            }
            continue;
          }

          const speedMult = 1.0 + (curPps / 40) * 0.9;
          pkt.progress += simDt * pkt.speed * speedMult;

          if (isEbpf && pkt.progress >= 0.25) {
            // Slam into XDP lime shield at x = -5.5 and shatter downward!
            pkt.deflected = true;
            pkt.deflectTime = 0;
            pkt.mesh.position.set(-5.65, 0.35 + Math.sin(pkt.phase) * 1.1, pkt.laneZ);
            pkt.deflectVel.set(
              -3.5 - Math.abs(Math.sin(pkt.phase)) * 3.5,
              1.6 + Math.cos(pkt.phase) * 2.6,
              Math.sin(pkt.phase * 2.3) * 4.5,
            );
            continue;
          }

          if (pkt.progress > 1.0) pkt.progress -= 1.0;

          const x = -11.0 + pkt.progress * 22.0;
          let y = 0.35 + Math.sin(pkt.progress * 10 + pkt.phase) * 0.35;
          if (!isEbpf && x > 1.5 && x < 9.4) {
            // Sidecar mode: attack floods up into Envoy detour too!
            const u = (x - 1.5) / 7.9;
            y = 0.35 + Math.sin(u * Math.PI) * 3.25;
          }
          pkt.mesh.position.set(x, y, pkt.laneZ);
          pkt.mesh.rotation.z += simDt * 6;
        } else {
          // Legitimate RPC packets
          const speedScale = isEbpf ? 1.25 : curFlood ? 0.28 : 0.55;
          pkt.progress += simDt * pkt.speed * speedScale;
          if (pkt.progress > 1.0) pkt.progress -= 1.0;

          const x = -11.0 + pkt.progress * 22.0;
          let y = 0.25;
          let z = pkt.laneZ;
          if (!isEbpf && x > 1.5 && x < 9.4) {
            const u = (x - 1.5) / 7.9;
            y = 0.25 + Math.sin(u * Math.PI) * 3.35;
            z = pkt.laneZ * (1.0 - 0.55 * Math.sin(u * Math.PI));
          }
          pkt.mesh.position.set(x, y, z);
        }
      }

      renderer.render(scene, camera);
    };

    const startLoop = () => {
      if (rafId !== 0 || !shouldRun()) return;
      lastFrameTime = 0;
      fpsTracker.reset(0);
      rafId = requestAnimationFrame(animate);
    };

    syncLoopRef.current = () => {
      if (shouldRun()) {
        startLoop();
      } else {
        stopLoop();
        renderer.render(scene, camera);
      }
    };

    resetCameraInnerRef.current = () => {
      orbitYawOffset = 0;
      orbitPitchOffset = 0;
      zoomScale = 1.0;
      if (!shouldRun()) {
        camera.position.set(...CAMERA_TARGETS.pipeline.pos);
        currentLook.set(...CAMERA_TARGETS.pipeline.look);
        camera.lookAt(currentLook);
        renderer.render(scene, camera);
      }
    };

    const onVisibilityChange = () => {
      isTabVisible = !document.hidden;
      if (isTabVisible) {
        startLoop();
      } else {
        stopLoop();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);

    const onReducedMotionChange = (ev: MediaQueryListEvent) => {
      prefersReduced = ev.matches;
    };
    reducedMotionMq?.addEventListener?.("change", onReducedMotionChange);

    const intersectionObs =
      typeof IntersectionObserver !== "undefined"
        ? new IntersectionObserver(
            (entries) => {
              const visible = entries.some(
                (entry) => entry.isIntersecting && entry.intersectionRatio >= 0.05,
              );
              isInViewport = visible;
              if (visible) {
                startLoop();
              } else {
                stopLoop();
              }
            },
            { threshold: 0.05 },
          )
        : null;
    intersectionObs?.observe(container);

    // Render initial frame and start visibility/viewport-guarded rAF loop
    renderer.render(scene, camera);
    if (shouldRun()) {
      startLoop();
    } else {
      stopLoop();
    }

    return () => {
      syncLoopRef.current = null;
      resetCameraInnerRef.current = null;
      stopLoop();
      renderer.domElement.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      renderer.domElement.removeEventListener("wheel", onWheel);
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      reducedMotionMq?.removeEventListener?.("change", onReducedMotionChange);
      resizeObs?.disconnect();
      intersectionObs?.disconnect();

      // P0 FIX: Complete recursive Three.js geometry, material & texture disposal
      const disposedGeos = new Set<THREE.BufferGeometry>();
      const disposedMats = new Set<THREE.Material>();
      const disposedTexs = new Set<THREE.Texture>();
      scene.traverse((obj) => {
        const meshLike = obj as {
          geometry?: THREE.BufferGeometry;
          material?: THREE.Material | THREE.Material[];
        };
        if (meshLike.geometry && !disposedGeos.has(meshLike.geometry)) {
          meshLike.geometry.dispose();
          disposedGeos.add(meshLike.geometry);
        }
        if (meshLike.material) {
          const mats = Array.isArray(meshLike.material) ? meshLike.material : [meshLike.material];
          for (const mat of mats) {
            for (const val of Object.values(mat)) {
              if (val && typeof val === "object" && "isTexture" in val) {
                const tex = val as THREE.Texture;
                if (!disposedTexs.has(tex)) {
                  tex.dispose();
                  disposedTexs.add(tex);
                }
              }
            }
            if (!disposedMats.has(mat)) {
              mat.dispose();
              disposedMats.add(mat);
            }
          }
        }
      });
      renderer.dispose();
    };
  }, []);

  const activeStage = STAGES.find((s) => s.id === selectedStageId) ?? STAGES[1];
  const xdpLayer = xdpResult.layers.find((l) => l.layer === "xdp_native")!;
  const iptLayer = xdpResult.layers.find((l) => l.layer === "iptables_raw")!;

  return (
    <div className="plate">
      <div className="plate-header">
        <span className="plate-title">
          {t.scene.titlePrefix} // {mode === "ebpf_sockmap" ? t.scene.fastpathSuffix : t.scene.sidecarSuffix}
        </span>
        <div className="scene-hud-group">
          <span
            className={`fps-telemetry-pill mono ${isPaused ? "paused" : ""}`}
            title={locale === "vi" ? "Tần số khung hình 3D trực tiếp" : "Live 3D Frame Telemetry"}
          >
            <span className="fps-dot" aria-hidden="true" />
            <span ref={fpsPillRef}>{isPaused ? "PAUSED | 0.0 ms" : "60 FPS | 16.7 ms"}</span>
          </span>
          <button
            type="button"
            className={`mini-btn ${cameraPreset === "pipeline" ? "active" : ""}`}
            onClick={() => setCameraPreset("pipeline")}
          >
            {t.scene.camPipeline}
          </button>
          <button
            type="button"
            className={`mini-btn ${cameraPreset === "xdp_edge" ? "active" : ""}`}
            onClick={() => setCameraPreset("xdp_edge")}
          >
            {t.scene.camXdpEdge}
          </button>
          <button
            type="button"
            className={`mini-btn ${cameraPreset === "top" ? "active" : ""}`}
            onClick={() => setCameraPreset("top")}
          >
            {t.scene.camTop}
          </button>
          {onTogglePause && (
            <button
              type="button"
              className={`mini-btn ${isPaused ? "active" : ""}`}
              onClick={onTogglePause}
              title="Space"
              aria-pressed={isPaused}
            >
              {isPaused ? (locale === "vi" ? "CHẠY" : "PLAY") : locale === "vi" ? "DỪNG" : "PAUSE"}
            </button>
          )}
          {onResetCamera && (
            <button
              type="button"
              className="mini-btn"
              onClick={onResetCamera}
              title="R"
            >
              {locale === "vi" ? "ĐẶT LẠI" : "RESET"}
            </button>
          )}
        </div>
      </div>

      <div className="scene-wrapper">
        <div className="scene-hud-top">
          <div className="scene-hud-group">
            {STAGES.map((st) => (
              <button
                key={st.id}
                type="button"
                className={`mini-btn ${selectedStageId === st.id ? "active" : ""}`}
                onClick={() => setSelectedStageId(st.id)}
              >
                {st.title.split(" // ")[0]}
              </button>
            ))}
          </div>
          <div className={`status-chip ${floodActive ? (mode === "ebpf_sockmap" ? "lime" : "crimson") : "cyan"}`}>
            <span className="pulse-dot" />
            {floodActive
              ? mode === "ebpf_sockmap"
                ? `${t.scene.xdpShattered}: ${xdpLayer.dropped_attack_mpps.toFixed(1)}M PPS (${attackVector.toUpperCase()})`
                : `${t.scene.iptablesLeaked}: ${iptLayer.leaked_attack_mpps.toFixed(1)}M PPS`
              : `${t.scene.steadyState} // P99 ${p99Ms.toFixed(2)} ms`}
          </div>
        </div>

        {webglUnavailable ? (
          <div style={{ padding: 24, height: "100%", display: "flex", flexDirection: "column", justifyContent: "center" }}>
            <div className="mono" style={{ fontSize: 12, color: "#84CC16", marginBottom: 12 }}>
              WEBGL FALLBACK TELEMETRY VIEW // {mode.toUpperCase()}
            </div>
            <svg viewBox="0 0 900 220" width="100%" className="responsive-svg" role="img" aria-label="Kernel packet pipeline diagram">
              {STAGES.map((st, i) => {
                const cx = 90 + i * 180;
                const active = st.id === selectedStageId;
                return (
                  <g key={st.id} onClick={() => setSelectedStageId(st.id)} style={{ cursor: "pointer" }}>
                    <rect
                      x={cx - 72}
                      y={65}
                      width={144}
                      height={76}
                      fill="#111620"
                      stroke={active ? "#84CC16" : "#243042"}
                      strokeWidth={active ? 2 : 1}
                    />
                    <text x={cx} y={96} textAnchor="middle" fill="#EEF2F7" fontSize="10" fontFamily="JetBrains Mono">
                      {st.title.split("// ")[1]}
                    </text>
                    <text x={cx} y={118} textAnchor="middle" fill="#AEBFD4" fontSize="9" fontFamily="JetBrains Mono">
                      {mode === "ebpf_sockmap" ? "O(1) BPF" : "NETFILTER"}
                    </text>
                    {i < STAGES.length - 1 && (
                      <line
                        x1={cx + 72}
                        y1={103}
                        x2={cx + 108}
                        y2={103}
                        stroke={mode === "ebpf_sockmap" ? "#06B6D4" : "#A855F7"}
                        strokeWidth={2}
                      />
                    )}
                  </g>
                );
              })}
            </svg>
          </div>
        ) : (
          <div ref={hostRef} className="scene-canvas-host" />
        )}

        <div className="scene-hud-bottom">
          <div className="scene-inspector">
            <div className="mono" style={{ fontSize: 11, color: "#84CC16", fontWeight: 700, marginBottom: 3 }}>
              {activeStage.title}
            </div>
            <div className="mono" style={{ fontSize: 11, color: "#06B6D4", marginBottom: 4 }}>
              {t.scene.hookLabel}: {mode === "ebpf_sockmap" ? activeStage.ebpfHook : activeStage.sidecarHook}
            </div>
            <div style={{ fontSize: 12, color: "#AEBFD4" }}>
              {mode === "ebpf_sockmap" ? activeStage.ebpfDetail : activeStage.sidecarDetail}
            </div>
          </div>

          <div className="scene-legend">
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "#84CC16" }} />
              {t.scene.legendXdp}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "#06B6D4" }} />
              {t.scene.legendLegit}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "#F43F5E" }} />
              {t.scene.legendAttack}
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: "#A855F7" }} />
              {t.scene.legendSidecar}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
