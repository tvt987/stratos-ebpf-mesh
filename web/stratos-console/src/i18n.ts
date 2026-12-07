export type Locale = "en" | "vi";

export interface UiDictionary {
  eyebrow: string;
  subtitle: string;
  modeChipEbpf: string;
  modeChipSidecar: string;
  floodActivePrefix: string;
  ingressNominal: string;
  parityBadge: string;
  tabs: {
    datapathShort: string;
    verifierShort: string;
    profilerShort: string;
    tetragonShort: string;
    maglevShort: string;
  };
  loadingModule: string;
  kpi: {
    activeP99: string;
    clusterMemSaved: string;
    pktCost: string;
    podCpuUnderFlood: string;
    ebpfVsSidecar: string;
    memCut: string;
    skBuffZero: string;
    skBuffChurn: string;
    legitDelivery: string;
    podsUnit: string;
  };
  controls: {
    panelTitle: string;
    serviceMeshMode: string;
    ciliumEbpf: string;
    istioSidecar: string;
    haltAttackPrefix: string;
    launchSynFlood: string;
    attackVector: string;
    ddosFloodRate: string;
    clusterPods: string;
    rpcLoadPerPod: string;
    nicLineRateCrypto: string;
    mtlsOn: string;
    mtlsOff: string;
    nodesUnit: string;
    cameraViews: string;
    lightingModes: string;
    openWorkbench: string;
    closeWorkbench: string;
    printAuditPdf: string;
  };
  scene: {
    titlePrefix: string;
    fastpathSuffix: string;
    sidecarSuffix: string;
    camHero: string;
    camXdpCutaway: string;
    camSockmapMacro: string;
    camTopDown: string;
    lightObsidian: string;
    lightNoon: string;
    lightDusk: string;
    xdpShattered: string;
    iptablesLeaked: string;
    steadyState: string;
    hookLabel: string;
    legendXdp: string;
    legendCopper: string;
    legendAttack: string;
    legendSidecar: string;
    ctrlZoomHint: string;
  };
  living: {
    barLabel: string;
    autoOn: string;
    autoOff: string;
    turretTitle: string;
    turretSub: string;
    turretBadge: string;
    tourIdle: string;
    tourActivePrefix: string;
    tourPrev: string;
    tourNext: string;
    tourStop: string;
    tourAria: string;
    soundOff: string;
    soundOn: string;
    soundAria: string;
  };
  waterfall: {
    titleWaterfall: string;
    titleMemory: string;
    btnWaterfall: string;
    btnMemory: string;
    fasterP99: string;
    saved: string;
    hoverHint: string;
    stagePrefix: string;
    copiesCtx: string;
    activeCluster: string;
    ramSaved: string;
    reduction: string;
  };
  matrix: {
    titlePrefix: string;
    xdpCapacityPrefix: string;
    colLayer: string;
    colSkBuff: string;
    colCost: string;
    colCycles: string;
    colCollapse: string;
    colLegit: string;
    colPodCpu: string;
    colState: string;
    wireMax: string;
    tokenBucketTitle: string;
    refillRate: string;
    burstTokens: string;
    dropRatio: string;
    slabSaved: string;
    cycleAdvantage: string;
  };
  verifier: {
    sourceTitle: string;
    verdictPrefix: string;
    invariantsTitle: string;
    maxStackDepth: string;
    estimatedInsns: string;
    helpersDetected: string;
    none: string;
    diagnostics: string;
    traceTitle: string;
  };
  policy: {
    profilerTitle: string;
    ebpfModeBtn: string;
    sidecarModeBtn: string;
    workloadRpsLabel: string;
    attackFloodLabel: string;
    generatorTitle: string;
    generatedCVerifier: string;
    namespaceLabel: string;
    serviceLabel: string;
    clientLabel: string;
    portCapLabel: string;
    copyYaml: string;
    copied: string;
    exportYaml: string;
    copyC: string;
    exportBpfC: string;
    flameTitle: string;
    appCpuChip: string;
    proxyTaxChip: string;
    framePrefix: string;
    samplesUnit: string;
  };
  tetragon: {
    kpiPosture: string;
    kpiBlocked: string;
    kpiLatency: string;
    kpiBlastRadius: string;
    preReturnYes: string;
    preReturnNo: string;
    threatsSuffix: string;
    benignSafe: string;
    policyControlsTitle: string;
    enforcementModeLabel: string;
    modeSigkill: string;
    modeAuditOnly: string;
    modeFalco: string;
    guardSwitchesLabel: string;
    guardShell: string;
    guardSensitiveFiles: string;
    guardEgressCidr: string;
    guardPtrace: string;
    namespaceLabel: string;
    podSelectorLabel: string;
    allowedCidrsLabel: string;
    probeLabTitle: string;
    customProbeTitle: string;
    syscallLabel: string;
    binaryPathLabel: string;
    targetResourceLabel: string;
    killChainTitle: string;
    killChainSub: string;
    auditMatrixTitle: string;
    colScenario: string;
    colSyscall: string;
    colMitre: string;
    colDecision: string;
    colPreReturn: string;
    colVerdict: string;
    yamlPanelTitle: string;
    copyTracingYaml: string;
    exportTracingYaml: string;
    exportAuditJson: string;
  };
  maglev: {
    kpiDisruption: string;
    kpiSkew: string;
    kpiWgThroughput: string;
    kpiWgP99: string;
    fewerResets: string;
    vsModulo: string;
    tableSkewSub: string;
    vsEnvoyMtls: string;
    fasterThanMtls: string;
    controlsTitle: string;
    simulateDrainBtn: string;
    restoreHealthyBtn: string;
    backendPodsLabel: string;
    failedPodsLabel: string;
    primeTableLabel: string;
    mtuLabel: string;
    cpuCoresLabel: string;
    distributionChartTitle: string;
    disruptionCompareTitle: string;
    maglevLabel: string;
    moduloLabel: string;
    idealTargetLabel: string;
    drainedLabel: string;
    healthyLabel: string;
    hoverPodHint: string;
    cryptoCompareTitle: string;
    throughputAxis: string;
    p99Axis: string;
    colProfile: string;
    colCipher: string;
    colGbpsCore: string;
    colClusterGbps: string;
    colP99: string;
    colCpuTax: string;
    colCopies: string;
    configYamlTitle: string;
    copyConfigYaml: string;
    exportConfigYaml: string;
  };
  workbench: {
    sectionEyebrow: string;
    sectionTitle: string;
    scrollPrompt: string;
  };
  footerLeft: string;
  footerRight: string;
}

export const DICTIONARIES: Record<Locale, UiDictionary> = {
  en: {
    eyebrow: "LINUX KERNEL 6.8 // 400GBE XDP & EBPF MESH",
    subtitle: "400GbE QSFP-DD NIC Cutaway, XDP_DROP Prism, Sockmap Fastpath, Static Verifier, Tetragon & Maglev L4",
    modeChipEbpf: "CILIUM EBPF",
    modeChipSidecar: "ISTIO SIDECAR",
    floodActivePrefix: "SYN-FLOOD",
    ingressNominal: "NOMINAL",
    parityBadge: "DETERMINISTIC TWIN",
    tabs: {
      datapathShort: "01 Datapath & XDP",
      verifierShort: "02 BPF Verifier",
      profilerShort: "03 99Hz & Export",
      tetragonShort: "04 Tetragon Guard",
      maglevShort: "05 Maglev & WG",
    },
    loadingModule: "LOADING KERNEL WORKBENCH...",
    kpi: {
      activeP99: "ACTIVE P99",
      clusterMemSaved: "RAM CUT",
      pktCost: "PKT COST",
      podCpuUnderFlood: "POD CPU",
      ebpfVsSidecar: "eBPF vs Sidecar",
      memCut: "cut",
      skBuffZero: "0 sk_buff",
      skBuffChurn: "sk_buff churn",
      legitDelivery: "Legit",
      podsUnit: "PODS",
    },
    controls: {
      panelTitle: "KERNEL BENCH CONTROLS",
      serviceMeshMode: "SERVICE MESH DATAPATH",
      ciliumEbpf: "Cilium eBPF",
      istioSidecar: "Istio Sidecar",
      haltAttackPrefix: "Halt",
      launchSynFlood: "Launch 25M SYN-Flood",
      attackVector: "ATTACK VECTOR",
      ddosFloodRate: "DDOS RATE",
      clusterPods: "CLUSTER PODS",
      rpcLoadPerPod: "RPC / POD",
      nicLineRateCrypto: "NIC LINE RATE & CRYPTO",
      mtlsOn: "mTLS: ON (WireGuard)",
      mtlsOff: "mTLS: Plaintext",
      nodesUnit: "NODES",
      cameraViews: "CAMERA CUTAWAY",
      lightingModes: "BENCH LIGHTING",
      openWorkbench: "Kernel Workbench",
      closeWorkbench: "Close Lab Drawer",
      printAuditPdf: "A4 Kernel Audit PDF",
    },
    scene: {
      titlePrefix: "400GBE NIC-TO-KERNEL BENCH",
      fastpathSuffix: "EBPF FASTPATH",
      sidecarSuffix: "SIDECAR DETOUR",
      camHero: "Hero Bench",
      camXdpCutaway: "XDP Cutaway",
      camSockmapMacro: "Sockmap Macro",
      camTopDown: "Top-Down",
      lightObsidian: "Obsidian Lab",
      lightNoon: "Inspection Noon",
      lightDusk: "Thermal Amber",
      xdpShattered: "XDP_DROP ACTIVE",
      iptablesLeaked: "IPTABLES COLLAPSED",
      steadyState: "STEADY STATE",
      hookLabel: "HOOK",
      legendXdp: "XDP Prism",
      legendCopper: "Sockmap Bridge",
      legendAttack: "SYN-Flood",
      legendSidecar: "Istio Trench",
      ctrlZoomHint: "Ctrl+Wheel Zoom",
    },
    living: {
      barLabel: "LIVE KERNEL",
      autoOn: "AUTO: ON",
      autoOff: "AUTO: OFF",
      turretTitle: "XDP Optical Interceptor & Verifier Console",
      turretSub: "Dual XDP_DROP Optical Turrets & Ring-Buffer Telemetry",
      turretBadge: "AUTO XDP",
      tourIdle: "Tour",
      tourActivePrefix: "Tour",
      tourPrev: "Prev",
      tourNext: "Next",
      tourStop: "Exit",
      tourAria: "Toggle 4-stop guided cinematic camera tour",
      soundOff: "Sound: OFF",
      soundOn: "Sound: ON",
      soundAria: "Toggle procedural Linux kernel pipeline audio",
    },
    waterfall: {
      titleWaterfall: "P99 LATENCY WATERFALL // SOCKMAP VS SIDECAR",
      titleMemory: "CLUSTER RAM OVERHEAD // 10 TO 2,000 PODS",
      btnWaterfall: "Latency Waterfall",
      btnMemory: "RAM Scaling",
      fasterP99: "FASTER P99",
      saved: "SAVED",
      hoverHint: "HOVER ANY SEGMENT TO INSPECT KERNEL HOP MICROSECONDS",
      stagePrefix: "STAGE",
      copiesCtx: "COPIES / CTX SW",
      activeCluster: "ACTIVE CLUSTER",
      ramSaved: "RAM SAVED",
      reduction: "REDUCTION",
    },
    matrix: {
      titlePrefix: "KERNEL DDOS & CYCLE MATRIX",
      xdpCapacityPrefix: "XDP CAPACITY",
      colLayer: "LAYER / HOOK",
      colSkBuff: "SK_BUFF",
      colCost: "NS/PKT",
      colCycles: "CYCLES",
      colCollapse: "CAP MPPS",
      colLegit: "LEGIT %",
      colPodCpu: "POD CPU",
      colState: "STATE",
      wireMax: "WIRE MAX",
      tokenBucketTitle: "XDP TOKEN-BUCKET SYN-FLOOD DEFLECTOR",
      refillRate: "REFILL RATE",
      burstTokens: "BURST BUCKET",
      dropRatio: "XDP DROP RATIO",
      slabSaved: "SK_BUFF SLAB SAVED",
      cycleAdvantage: "CYCLE SAVING VS IPTABLES",
    },
    verifier: {
      sourceTitle: "RESTRICTED C EBPF SOURCE",
      verdictPrefix: "VERDICT",
      invariantsTitle: "KERNEL BPF VERIFIER INVARIANTS",
      maxStackDepth: "MAX_BPF_STACK DEPTH",
      estimatedInsns: "ESTIMATED BPF INSNS",
      helpersDetected: "ALLOWLISTED BPF HELPERS",
      none: "NONE",
      diagnostics: "VERIFIER DIAGNOSTICS",
      traceTitle: "REGISTER STATE & BYTECODE TRACE",
    },
    policy: {
      profilerTitle: "99HZ RING-BUFFER CPU PROFILER",
      ebpfModeBtn: "Cilium eBPF",
      sidecarModeBtn: "Istio Sidecar",
      workloadRpsLabel: "CLUSTER WORKLOAD RPS",
      attackFloodLabel: "FLOOD",
      generatorTitle: "PRODUCTION ARTIFACT GENERATOR // CILIUM YAML + XDP C",
      generatedCVerifier: "GENERATED C VERIFIER",
      namespaceLabel: "NAMESPACE",
      serviceLabel: "TARGET SERVICE",
      clientLabel: "ALLOWED CLIENT",
      portCapLabel: "PORT / XDP PPS CAP",
      copyYaml: "Copy YAML",
      copied: "Copied",
      exportYaml: "Export YAML",
      copyC: "Copy C",
      exportBpfC: "Export .bpf.c",
      flameTitle: "CPU RING-BUFFER FLAMEGRAPH",
      appCpuChip: "APP CPU",
      proxyTaxChip: "PROXY TAX",
      framePrefix: "FRAME",
      samplesUnit: "samples",
    },
    tetragon: {
      kpiPosture: "ZERO-TRUST POSTURE",
      kpiBlocked: "RING-0 SIGKILL",
      kpiLatency: "INTERCEPT TIME",
      kpiBlastRadius: "BLAST RADIUS",
      preReturnYes: "BLOCKED PRE-RETURN",
      preReturnNo: "RETURNED TO USERSPACE",
      threatsSuffix: "killed in Ring-0",
      benignSafe: "0 false positives on allowlisted DB",
      policyControlsTitle: "TETRAGON TRACINGPOLICY CONTROLS",
      enforcementModeLabel: "ENFORCEMENT ENGINE",
      modeSigkill: "SIGKILL",
      modeAuditOnly: "Audit Only",
      modeFalco: "Falco Async",
      guardSwitchesLabel: "KERNEL KPROBE / LSM GUARDS",
      guardShell: "Block Shell Escape (execve)",
      guardSensitiveFiles: "Block /etc/shadow & SA Token",
      guardEgressCidr: "Block Egress CIDR (tcp_connect)",
      guardPtrace: "Block ptrace Injection",
      namespaceLabel: "NAMESPACE",
      podSelectorLabel: "POD SELECTOR",
      allowedCidrsLabel: "ALLOWLISTED CIDRS",
      probeLabTitle: "SYSCALL EXPLOIT PROBES",
      customProbeTitle: "CUSTOM SYSCALL PAYLOAD",
      syscallLabel: "SYSCALL HOOK",
      binaryPathLabel: "BINARY",
      targetResourceLabel: "TARGET RESOURCE",
      killChainTitle: "SYSCALL KILL-CHAIN TIMELINE",
      killChainSub: "SYNCHRONOUS RING-0 VS ASYNC RACE WINDOW",
      auditMatrixTitle: "ZERO-TRUST RUNTIME AUDIT MATRIX (6 PROBES)",
      colScenario: "EXPLOIT SCENARIO",
      colSyscall: "SYSCALL",
      colMitre: "MITRE ATT&CK",
      colDecision: "DECISION",
      colPreReturn: "PRE-RETURN",
      colVerdict: "VERDICT",
      yamlPanelTitle: "TracingPolicyNamespaced.yaml",
      copyTracingYaml: "Copy YAML",
      exportTracingYaml: "Export YAML",
      exportAuditJson: "Export JSON",
    },
    maglev: {
      kpiDisruption: "MAGLEV DISRUPTION",
      kpiSkew: "TABLE LOAD SKEW",
      kpiWgThroughput: "WIREGUARD TPUT",
      kpiWgP99: "WIREGUARD P99",
      fewerResets: "fewer RSTs",
      vsModulo: "vs Modulo",
      tableSkewSub: "Uniform permutation (< 1.2%)",
      vsEnvoyMtls: "Envoy mTLS",
      fasterThanMtls: "faster P99",
      controlsTitle: "MAGLEV L4 & WIREGUARD CONTROLS",
      simulateDrainBtn: "Drain Backend Node",
      restoreHealthyBtn: "Restore All Pods",
      backendPodsLabel: "BACKEND POD POOL",
      failedPodsLabel: "DRAINED PODS",
      primeTableLabel: "MAGLEV PRIME TABLE (M)",
      mtuLabel: "DATAPATH MTU",
      cpuCoresLabel: "WORKER CORES",
      distributionChartTitle: "MAGLEV BACKEND FLOW DISTRIBUTION",
      disruptionCompareTitle: "ACTIVE TCP DISRUPTION ON NODE DRAIN",
      maglevLabel: "EBPF MAGLEV CONSISTENT HASH",
      moduloLabel: "NAIVE HASH % N MODULO",
      idealTargetLabel: "IDEAL UNIFORM",
      drainedLabel: "DRAINED",
      healthyLabel: "HEALTHY",
      hoverPodHint: "HOVER POD BAR TO INSPECT MAGLEV SLOTS",
      cryptoCompareTitle: "CILIUM WIREGUARD VS ISTIO ENVOY MTLS",
      throughputAxis: "THROUGHPUT (GBPS / CORE)",
      p99Axis: "P99 LATENCY (MS)",
      colProfile: "ENCRYPTION DATAPATH",
      colCipher: "CIPHER",
      colGbpsCore: "GBPS/C",
      colClusterGbps: "CLUSTER",
      colP99: "P99",
      colCpuTax: "CPU TAX",
      colCopies: "COPIES",
      configYamlTitle: "cilium-config ConfigMap",
      copyConfigYaml: "Copy YAML",
      exportConfigYaml: "Export YAML",
    },
    workbench: {
      sectionEyebrow: "DEEP KERNEL ENGINEERING WORKBENCH // 5 LABS",
      sectionTitle: "Linux 6.8 XDP, Verifier, 99Hz Profiler, Tetragon & Maglev L4 Suite",
      scrollPrompt: "Scroll down or open a lab to inspect deterministic parity telemetry",
    },
    footerLeft: "STRATOS EBPF MESH // PRINCIPAL SYSTEMS ARCHITECTURE LAB (TRUONG VAN TINH / TVT987)",
    footerRight: "FASTAPI PYTHON 3.12 + TYPESCRIPT DETERMINISTIC TWIN // WEBGL2 PBR + GLSL",
  },
  vi: {
    eyebrow: "LINUX KERNEL 6.8 // 400GBE XDP & EBPF MESH",
    subtitle: "Mặt cắt NIC 400GbE QSFP-DD, Khiên XDP_DROP, Cầu Sockmap, Trình xác minh BPF, Tetragon & Maglev L4",
    modeChipEbpf: "CILIUM EBPF",
    modeChipSidecar: "ISTIO SIDECAR",
    floodActivePrefix: "SYN-FLOOD",
    ingressNominal: "ỔN ĐỊNH",
    parityBadge: "BẢN SAO XÁC ĐỊNH",
    tabs: {
      datapathShort: "01 Luồng & XDP",
      verifierShort: "02 Xác minh BPF",
      profilerShort: "03 99Hz & Xuất",
      tetragonShort: "04 Khiên Tetragon",
      maglevShort: "05 Maglev & WG",
    },
    loadingModule: "ĐANG TẢI PHÒNG LAB KERNEL...",
    kpi: {
      activeP99: "ĐỘ TRỄ P99",
      clusterMemSaved: "GIẢM RAM",
      pktCost: "CHI PHÍ GÓI",
      podCpuUnderFlood: "CPU POD",
      ebpfVsSidecar: "eBPF vs Sidecar",
      memCut: "giảm",
      skBuffZero: "0 sk_buff",
      skBuffChurn: "Nghẽn sk_buff",
      legitDelivery: "Sạch",
      podsUnit: "POD",
    },
    controls: {
      panelTitle: "ĐIỀU KHIỂN BÀN PHẦN CỨNG",
      serviceMeshMode: "CHẾ ĐỘ MẠNG DỊCH VỤ",
      ciliumEbpf: "Cilium eBPF",
      istioSidecar: "Istio Sidecar",
      haltAttackPrefix: "Dừng",
      launchSynFlood: "Phát 25M SYN-Flood",
      attackVector: "MŨI TẤN CÔNG",
      ddosFloodRate: "CƯỜNG ĐỘ DDOS",
      clusterPods: "SỐ POD CỤM",
      rpcLoadPerPod: "TẢI RPC/POD",
      nicLineRateCrypto: "TỐC ĐỘ NIC & MÃ HÓA",
      mtlsOn: "mTLS: Bật (WireGuard)",
      mtlsOff: "mTLS: Tắt (Plaintext)",
      nodesUnit: "NODE",
      cameraViews: "GÓC MÁY MẶT CẮT",
      lightingModes: "ÁNH SÁNG PHÒNG LAB",
      openWorkbench: "Mở Phòng Lab",
      closeWorkbench: "Đóng Ngăn Lab",
      printAuditPdf: "Xuất PDF Kiểm Toán A4",
    },
    scene: {
      titlePrefix: "BÀN MẠCH 400GBE NIC-KERNEL",
      fastpathSuffix: "LUỒNG NHANH EBPF",
      sidecarSuffix: "ĐƯỜNG VÒNG SIDECAR",
      camHero: "Toàn Cảnh",
      camXdpCutaway: "Mặt Cắt XDP",
      camSockmapMacro: "Cầu Sockmap",
      camTopDown: "Nhìn Từ Trên",
      lightObsidian: "Lab Obsidian",
      lightNoon: "Kiểm Tra Trưa",
      lightDusk: "Cảnh Báo Đỏ",
      xdpShattered: "XDP_DROP HIỆU LỰC",
      iptablesLeaked: "IPTABLES QUÁ TẢI",
      steadyState: "ỔN ĐỊNH",
      hookLabel: "ĐIỂM HOOK",
      legendXdp: "Lăng kính XDP",
      legendCopper: "Cầu Sockmap",
      legendAttack: "SYN-Flood",
      legendSidecar: "Rãnh Istio",
      ctrlZoomHint: "Ctrl+Cuộn Zoom",
    },
    living: {
      barLabel: "VẬN HÀNH",
      autoOn: "TỰ ĐỘNG: BẬT",
      autoOff: "TỰ ĐỘNG: TẮT",
      turretTitle: "Tháp Quang Chặn XDP & Trạm Verifier",
      turretSub: "Tháp Quang XDP_DROP Kép & Telemetry Ring-Buffer",
      turretBadge: "TỰ ĐỘNG XDP",
      tourIdle: "Tham Quan",
      tourActivePrefix: "Tour",
      tourPrev: "Trước",
      tourNext: "Tiếp",
      tourStop: "Thoát",
      tourAria: "Bật hoặc tắt chuyến tham quan camera 4 điểm",
      soundOff: "Âm Thanh: TẮT",
      soundOn: "Âm Thanh: BẬT",
      soundAria: "Bật hoặc tắt âm thanh mô phỏng đường ống kernel",
    },
    waterfall: {
      titleWaterfall: "PHÂN RÃ ĐỘ TRỄ P99 // SOCKMAP VS SIDECAR",
      titleMemory: "CHI PHÍ RAM CỤM // 10 ĐẾN 2,000 POD",
      btnWaterfall: "Phân Rã Độ Trễ",
      btnMemory: "Tăng Trưởng RAM",
      fasterP99: "NHANH HƠN P99",
      saved: "GIẢM",
      hoverHint: "DI CHUỘT ĐỂ XEM MICRO-GIÂY TỪNG CHẶNG KERNEL",
      stagePrefix: "CHẶNG",
      copiesCtx: "SAO CHÉP / CTX SW",
      activeCluster: "CỤM HIỆN TẠI",
      ramSaved: "RAM TIẾT KIỆM",
      reduction: "GIẢM",
    },
    matrix: {
      titlePrefix: "MA TRẬN CHẶN DDOS & CHU KỲ CPU",
      xdpCapacityPrefix: "NĂNG LỰC XDP",
      colLayer: "TẦNG / HOOK",
      colSkBuff: "SK_BUFF",
      colCost: "NS/GÓI",
      colCycles: "CHU KỲ",
      colCollapse: "NGƯỠNG",
      colLegit: "SẠCH %",
      colPodCpu: "CPU POD",
      colState: "TRẠNG THÁI",
      wireMax: "TỐI ĐA DÂY",
      tokenBucketTitle: "BỘ LỌC TOKEN-BUCKET XDP CHẶN SYN-FLOOD",
      refillRate: "TỐC ĐỘ NẠP",
      burstTokens: "DỰ TRỮ BURST",
      dropRatio: "TỶ LỆ XDP_DROP",
      slabSaved: "SLAB SK_BUFF TIẾT KIỆM",
      cycleAdvantage: "TIẾT KIỆM CHU KỲ VS IPTABLES",
    },
    verifier: {
      sourceTitle: "MÃ NGUỒN C EBPF GIỚI HẠN",
      verdictPrefix: "KẾT LUẬN",
      invariantsTitle: "BẤT BIẾN TRÌNH XÁC MINH BPF",
      maxStackDepth: "ĐỘ SÂU STACK MAX_BPF_STACK",
      estimatedInsns: "SỐ LỆNH BPF ƯỚC TÍNH",
      helpersDetected: "HÀM BPF HELPER HỢP LỆ",
      none: "KHÔNG CÓ",
      diagnostics: "CHẨN ĐOÁN VERIFIER",
      traceTitle: "VẾT THANH GHI & BYTECODE",
    },
    policy: {
      profilerTitle: "BỘ ĐO CPU RING-BUFFER 99HZ",
      ebpfModeBtn: "Cilium eBPF",
      sidecarModeBtn: "Istio Sidecar",
      workloadRpsLabel: "TẢI ỨNG DỤNG CỤM (RPS)",
      attackFloodLabel: "FLOOD",
      generatorTitle: "SINH MÃ PRODUCTION // CILIUM YAML + XDP C",
      generatedCVerifier: "XÁC MINH MÃ C",
      namespaceLabel: "NAMESPACE",
      serviceLabel: "DỊCH VỤ MỤC TIÊU",
      clientLabel: "CLIENT CHO PHÉP",
      portCapLabel: "CỔNG / NGƯỠNG PPS",
      copyYaml: "Chép YAML",
      copied: "Đã chép",
      exportYaml: "Xuất YAML",
      copyC: "Chép C",
      exportBpfC: "Xuất .bpf.c",
      flameTitle: "BIỂU ĐỒ FLAMEGRAPH CPU RING-BUFFER",
      appCpuChip: "CPU ỨNG DỤNG",
      proxyTaxChip: "THUẾ PROXY",
      framePrefix: "KHUNG HÀM",
      samplesUnit: "mẫu",
    },
    tetragon: {
      kpiPosture: "ĐIỂM ZERO-TRUST",
      kpiBlocked: "CHẶN RING-0",
      kpiLatency: "ĐỘ TRỄ CHẶN",
      kpiBlastRadius: "MỨC THIỆT HẠI",
      preReturnYes: "CHẶN TRƯỚC KHI TRẢ VỀ",
      preReturnNo: "ĐÃ TRẢ VỀ USERSPACE",
      threatsSuffix: "diệt tại Ring-0",
      benignSafe: "0 báo động giả với DB nội bộ",
      policyControlsTitle: "CHÍNH SÁCH TETRAGON TRACINGPOLICY",
      enforcementModeLabel: "CƠ CHẾ THỰC THI",
      modeSigkill: "SIGKILL",
      modeAuditOnly: "Chỉ Ghi Log",
      modeFalco: "Falco Async",
      guardSwitchesLabel: "LÁ CHẮN KPROBE / LSM",
      guardShell: "Chặn Thoát Shell (execve)",
      guardSensitiveFiles: "Chặn /etc/shadow & SA Token",
      guardEgressCidr: "Chặn CIDR Ngoài (tcp_connect)",
      guardPtrace: "Chặn Tiêm ptrace",
      namespaceLabel: "NAMESPACE",
      podSelectorLabel: "BỘ CHỌN POD",
      allowedCidrsLabel: "CIDR CHO PHÉP",
      probeLabTitle: "KỊCH BẢN KHAI THÁC SYSCALL",
      customProbeTitle: "TÙY CHỈNH SYSCALL",
      syscallLabel: "HOOK SYSCALL",
      binaryPathLabel: "TỆP THỰC THI",
      targetResourceLabel: "TÀI NGUYÊN ĐÍCH",
      killChainTitle: "DÒNG THỜI GIAN KILL-CHAIN SYSCALL",
      killChainSub: "THỰC THI ĐỒNG BỘ RING-0 VS ĐUA USERSPACE",
      auditMatrixTitle: "MA TRẬN KIỂM TOÁN ZERO-TRUST (6 PROBE)",
      colScenario: "KỊCH BẢN",
      colSyscall: "SYSCALL",
      colMitre: "MITRE ATT&CK",
      colDecision: "THỜI GIAN",
      colPreReturn: "CHẶN SỚM",
      colVerdict: "KẾT QUẢ",
      yamlPanelTitle: "TracingPolicyNamespaced.yaml",
      copyTracingYaml: "Chép YAML",
      exportTracingYaml: "Xuất YAML",
      exportAuditJson: "Xuất JSON",
    },
    maglev: {
      kpiDisruption: "GIÁN ĐOẠN MAGLEV",
      kpiSkew: "ĐỘ LỆCH BẢNG",
      kpiWgThroughput: "WIREGUARD",
      kpiWgP99: "P99 WIREGUARD",
      fewerResets: "ít RST hơn",
      vsModulo: "vs Modulo",
      tableSkewSub: "Bảng hoán vị đều (< 1.2%)",
      vsEnvoyMtls: "Envoy mTLS",
      fasterThanMtls: "nhanh hơn P99",
      controlsTitle: "ĐIỀU KHIỂN MAGLEV L4 & WIREGUARD",
      simulateDrainBtn: "Rút Node Backend",
      restoreHealthyBtn: "Khôi Phục Pod",
      backendPodsLabel: "CỤM POD BACKEND",
      failedPodsLabel: "POD ĐÃ RÚT",
      primeTableLabel: "BẢNG NGUYÊN TỐ (M)",
      mtuLabel: "MTU ĐƯỜNG TRUYỀN",
      cpuCoresLabel: "NHÂN CPU",
      distributionChartTitle: "PHÂN BỔ LUỒNG BACKEND MAGLEV",
      disruptionCompareTitle: "GIÁN ĐOẠN TCP KHI RÚT NODE",
      maglevLabel: "EBPF MAGLEV CONSISTENT HASH",
      moduloLabel: "HASH % N MODULO THƯỜNG",
      idealTargetLabel: "MỤC TIÊU ĐỀU",
      drainedLabel: "ĐÃ RÚT",
      healthyLabel: "HOẠT ĐỘNG",
      hoverPodHint: "DI CHUỘT LÊN CỘT POD ĐỂ XEM SLOT MAGLEV",
      cryptoCompareTitle: "WIREGUARD KERNEL VS ISTIO ENVOY MTLS",
      throughputAxis: "THÔNG LƯỢNG (GBPS / NHÂN)",
      p99Axis: "ĐỘ TRỄ P99 (MS)",
      colProfile: "CƠ CHẾ MÃ HÓA",
      colCipher: "THUẬT TOÁN",
      colGbpsCore: "GBPS/C",
      colClusterGbps: "TỔNG",
      colP99: "P99",
      colCpuTax: "CPU",
      colCopies: "SAO CHÉP",
      configYamlTitle: "cilium-config ConfigMap",
      copyConfigYaml: "Chép YAML",
      exportConfigYaml: "Xuất YAML",
    },
    workbench: {
      sectionEyebrow: "PHÒNG LAB KỸ THUẬT KERNEL CHUYÊN SÂU // 5 PHÂN HỆ",
      sectionTitle: "Bộ Công Cụ Linux 6.8 XDP, Verifier, Flamegraph 99Hz, Tetragon & Maglev L4",
      scrollPrompt: "Cuộn xuống hoặc mở phòng lab để kiểm tra số liệu đồng bộ backend",
    },
    footerLeft: "STRATOS EBPF MESH // PHÒNG LAB KIẾN TRÚC HỆ THỐNG (TRƯƠNG VĂN TÌNH / TVT987)",
    footerRight: "FASTAPI PYTHON 3.12 + BẢN SAO TYPESCRIPT // WEBGL2 PBR + GLSL",
  },
};
