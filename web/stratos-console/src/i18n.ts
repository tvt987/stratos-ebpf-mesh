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
    pipelineTitle: string;
    pipelineTag: string;
    verifierTitle: string;
    verifierTag: string;
    policyTitle: string;
    policyTag: string;
    tetragonTitle: string;
    tetragonTag: string;
    maglevTitle: string;
    maglevTag: string;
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
  };
  scene: {
    titlePrefix: string;
    fastpathSuffix: string;
    sidecarSuffix: string;
    camPipeline: string;
    camXdpEdge: string;
    camTop: string;
    xdpShattered: string;
    iptablesLeaked: string;
    steadyState: string;
    hookLabel: string;
    legendXdp: string;
    legendLegit: string;
    legendAttack: string;
    legendSidecar: string;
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
    colCollapse: string;
    colLegit: string;
    colPodCpu: string;
    colState: string;
    wireMax: string;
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
  footerLeft: string;
  footerRight: string;
}

export const DICTIONARIES: Record<Locale, UiDictionary> = {
  en: {
    eyebrow: "STRATOS // LINUX KERNEL 6.8 EBPF, XDP, TETRAGON & MAGLEV L4 LAB",
    subtitle:
      "Zero-Sidecar Sockmap Datapath, Pre-sk_buff XDP Shield, Static Verifier, Tetragon Guard & Kernel WireGuard + Maglev L4",
    modeChipEbpf: "CILIUM EBPF SOCKMAP",
    modeChipSidecar: "ISTIO ENVOY SIDECAR",
    floodActivePrefix: "FLOOD ACTIVE",
    ingressNominal: "INGRESS NOMINAL",
    parityBadge: "KERNEL ENGINE PARITY // v3.0",
    tabs: {
      pipelineTitle: "3D KERNEL XDP PIPELINE & DDOS SHIELD",
      pipelineTag: "WEBGL + XDP",
      verifierTitle: "EBPF VERIFIER & BYTECODE SAFETY LAB",
      verifierTag: "512B / DAG",
      policyTitle: "CILIUM POLICY & 99HZ FLAMEGRAPH",
      policyTag: "RINGBUF + C",
      tetragonTitle: "TETRAGON RUNTIME SYSCALL GUARD",
      tetragonTag: "SIGKILL / LSM",
      maglevTitle: "MAGLEV L4 & KERNEL WIREGUARD",
      maglevTag: "HASH + AEAD",
    },
    loadingModule: "LOADING KERNEL WORKBENCH CHUNK...",
    kpi: {
      activeP99: "ACTIVE DATAPATH P99 LATENCY",
      clusterMemSaved: "CLUSTER MEMORY SAVED",
      pktCost: "PACKET PROCESSING COST",
      podCpuUnderFlood: "POD CPU SATURATION UNDER FLOOD",
      ebpfVsSidecar: "eBPF vs Sidecar",
      memCut: "cut",
      skBuffZero: "sk_buff alloc: ZERO (DRIVER RING)",
      skBuffChurn: "sk_buff alloc: YES (SLAB CHURN)",
      legitDelivery: "Legit delivery",
      podsUnit: "PODS",
    },
    controls: {
      panelTitle: "KERNEL DATAPATH & DDOS CONTROLS",
      serviceMeshMode: "SERVICE MESH MODE",
      ciliumEbpf: "CILIUM EBPF",
      istioSidecar: "ISTIO SIDECAR",
      haltAttackPrefix: "HALT",
      launchSynFlood: "LAUNCH 25M PPS SYN-FLOOD",
      attackVector: "ATTACK VECTOR",
      ddosFloodRate: "DDOS FLOOD RATE",
      clusterPods: "K8S CLUSTER PODS",
      rpcLoadPerPod: "RPC LOAD PER POD",
      nicLineRateCrypto: "NIC LINE RATE & CRYPTO",
      mtlsOn: "MTLS CRYPTO: ENABLED (WIREGUARD / BORINGSSL)",
      mtlsOff: "MTLS CRYPTO: PLAINTEXT",
      nodesUnit: "NODES",
    },
    scene: {
      titlePrefix: "3D NIC-TO-POD KERNEL PACKET PIPELINE",
      fastpathSuffix: "CILIUM EBPF FASTPATH",
      sidecarSuffix: "ISTIO SIDECAR DETOUR",
      camPipeline: "PIPELINE",
      camXdpEdge: "XDP EDGE",
      camTop: "TOP",
      xdpShattered: "XDP_DROP ACTIVE",
      iptablesLeaked: "IPTABLES COLLAPSED",
      steadyState: "STEADY STATE",
      hookLabel: "HOOK",
      legendXdp: "XDP SHIELD / BPF MAP",
      legendLegit: "LEGIT RPC STREAM",
      legendAttack: "DDOS ATTACK FLOOD",
      legendSidecar: "SIDECAR DETOUR",
    },
    waterfall: {
      titleWaterfall: "P99 LATENCY WATERFALL // SOCKMAP VS SIDECAR",
      titleMemory: "CLUSTER MEMORY OVERHEAD // 10 TO 2,000 PODS",
      btnWaterfall: "LATENCY WATERFALL",
      btnMemory: "MEMORY SCALING",
      fasterP99: "FASTER P99",
      saved: "SAVED",
      hoverHint: "HOVER ANY WATERFALL SEGMENT TO INSPECT KERNEL / PROXY HOP MICROSECONDS",
      stagePrefix: "STAGE",
      copiesCtx: "COPIES / CTX SW",
      activeCluster: "ACTIVE CLUSTER",
      ramSaved: "RAM SAVED",
      reduction: "REDUCTION",
    },
    matrix: {
      titlePrefix: "KERNEL DDOS MITIGATION MATRIX",
      xdpCapacityPrefix: "XDP CAPACITY",
      colLayer: "LAYER / HOOK",
      colSkBuff: "SK_BUFF",
      colCost: "COST",
      colCollapse: "COLLAPSE",
      colLegit: "LEGIT %",
      colPodCpu: "POD CPU",
      colState: "STATE",
      wireMax: "WIRE MAX",
    },
    verifier: {
      sourceTitle: "RESTRICTED C EBPF SOURCE",
      verdictPrefix: "VERDICT",
      invariantsTitle: "KERNEL BPF VERIFIER INVARIANTS",
      maxStackDepth: "MAX_BPF_STACK DEPTH",
      estimatedInsns: "ESTIMATED BPF INSNS",
      helpersDetected: "ALLOWLISTED BPF HELPERS DETECTED",
      none: "NONE",
      diagnostics: "VERIFIER DIAGNOSTICS",
      traceTitle: "REGISTER STATE & BYTECODE VERIFIER TRACE",
    },
    policy: {
      profilerTitle: "RING-BUFFER CPU PROFILER CONTROLS",
      ebpfModeBtn: "CILIUM EBPF MODE",
      sidecarModeBtn: "ISTIO SIDECAR MODE",
      workloadRpsLabel: "CLUSTER APPLICATION WORKLOAD RPS",
      attackFloodLabel: "ATTACK FLOOD",
      generatorTitle: "PRODUCTION ARTIFACT GENERATOR // CILIUM POLICY + XDP C KERNEL PROG",
      generatedCVerifier: "GENERATED C VERIFIER",
      namespaceLabel: "K8S NAMESPACE",
      serviceLabel: "TARGET SERVICE LABEL",
      clientLabel: "ALLOWED CLIENT LABEL",
      portCapLabel: "INGRESS PORT / XDP PPS CAP",
      copyYaml: "COPY YAML",
      copied: "COPIED",
      exportYaml: "EXPORT .YAML",
      copyC: "COPY C",
      exportBpfC: "EXPORT .BPF.C",
      flameTitle: "CPU RING-BUFFER FLAMEGRAPH",
      appCpuChip: "APP CPU",
      proxyTaxChip: "PROXY TAX",
      framePrefix: "FRAME",
      samplesUnit: "samples",
    },
    tetragon: {
      kpiPosture: "ZERO-TRUST K8S POSTURE SCORE",
      kpiBlocked: "KERNEL SIGKILL PREVENTION",
      kpiLatency: "SYSCALL INTERCEPT LATENCY",
      kpiBlastRadius: "ACTIVE PROBE BLAST RADIUS",
      preReturnYes: "BLOCKED PRE-USERSPACE RETURN",
      preReturnNo: "SYSCALL RETURNED TO USERSPACE",
      threatsSuffix: "threats killed in Ring-0",
      benignSafe: "0 false positives on allowlisted DB flow",
      policyControlsTitle: "TETRAGON TRACINGPOLICY & ENFORCEMENT CONTROLS",
      enforcementModeLabel: "RUNTIME ENFORCEMENT ENGINE",
      modeSigkill: "TETRAGON SIGKILL",
      modeAuditOnly: "AUDIT ONLY (POST)",
      modeFalco: "USERSPACE FALCO",
      guardSwitchesLabel: "KERNEL KPROBE / LSM GUARDS",
      guardShell: "BLOCK SHELL BREAKOUT (execve)",
      guardSensitiveFiles: "BLOCK /etc/shadow & SA TOKEN (lsm)",
      guardEgressCidr: "BLOCK NON-ALLOWLIST CIDR (tcp_connect)",
      guardPtrace: "BLOCK PTRACE INJECTION (ptrace)",
      namespaceLabel: "K8S NAMESPACE",
      podSelectorLabel: "POD SELECTOR",
      allowedCidrsLabel: "ALLOWLISTED EGRESS CIDRS (CSV)",
      probeLabTitle: "SYSCALL EXPLOIT SCENARIOS & LIVE PROBE",
      customProbeTitle: "CUSTOM SYSCALL PAYLOAD INSPECTOR",
      syscallLabel: "SYSCALL HOOK",
      binaryPathLabel: "PROCESS BINARY",
      targetResourceLabel: "TARGET FILE / CIDR / PID",
      killChainTitle: "LIVE SYSCALL KILL-CHAIN TIMELINE",
      killChainSub: "SYNCHRONOUS RING-0 ENFORCEMENT VS ASYNC RACE WINDOW",
      auditMatrixTitle: "ZERO-TRUST K8S RUNTIME AUDIT MATRIX (6 PROBES)",
      colScenario: "EXPLOIT / PROBE SCENARIO",
      colSyscall: "SYSCALL",
      colMitre: "MITRE ATT&CK",
      colDecision: "DECISION TIME",
      colPreReturn: "PRE-RETURN",
      colVerdict: "VERDICT",
      yamlPanelTitle: "TracingPolicyNamespaced.yaml (cilium.io/v1alpha1)",
      copyTracingYaml: "COPY YAML",
      exportTracingYaml: "EXPORT TRACINGPOLICY.YAML",
      exportAuditJson: "EXPORT AUDIT JSON",
    },
    maglev: {
      kpiDisruption: "MAGLEV FLOW DISRUPTION",
      kpiSkew: "MAGLEV TABLE LOAD SKEW",
      kpiWgThroughput: "KERNEL WIREGUARD THROUGHPUT",
      kpiWgP99: "WIREGUARD VS ENVOY MTLS P99",
      fewerResets: "fewer TCP RSTs",
      vsModulo: "vs Naive Modulo",
      tableSkewSub: "Uniform permutation table (< 1.2% bound)",
      vsEnvoyMtls: "Envoy Sidecar mTLS",
      fasterThanMtls: "faster P99",
      controlsTitle: "MAGLEV L4 HASHING & WIREGUARD CONTROLS",
      simulateDrainBtn: "SIMULATE BACKEND NODE DRAIN / CRASH",
      restoreHealthyBtn: "RESTORE ALL BACKEND PODS HEALTHY",
      backendPodsLabel: "K8S BACKEND POD POOL",
      failedPodsLabel: "DRAINED / CRASHED PODS",
      primeTableLabel: "MAGLEV PRIME TABLE SIZE (M)",
      mtuLabel: "DATAPATH MTU & CRYPTO",
      cpuCoresLabel: "CLUSTER WORKER CORES",
      distributionChartTitle: "MAGLEV BACKEND FLOW DISTRIBUTION & DISRUPTION COMPARISON",
      disruptionCompareTitle: "ACTIVE TCP CONNECTION DISRUPTION ON NODE DRAIN",
      maglevLabel: "EBPF MAGLEV CONSISTENT HASH",
      moduloLabel: "NAIVE HASH % N MODULO",
      idealTargetLabel: "IDEAL UNIFORM SHARE",
      drainedLabel: "DRAINED",
      healthyLabel: "HEALTHY",
      hoverPodHint: "HOVER ANY POD BAR TO INSPECT MAGLEV LOOKUP SLOTS VS NAIVE MODULO FLOWS",
      cryptoCompareTitle: "CILIUM KERNEL WIREGUARD (CHACHA20-POLY1305) VS ISTIO ENVOY MTLS",
      throughputAxis: "THROUGHPUT (GBPS / CORE)",
      p99Axis: "P99 TAIL LATENCY (MS)",
      colProfile: "ENCRYPTION DATAPATH",
      colCipher: "CIPHER / MECHANISM",
      colGbpsCore: "GBPS/CORE",
      colClusterGbps: "AGGREGATE",
      colP99: "P99 LAT",
      colCpuTax: "CPU TAX",
      colCopies: "COPIES",
      configYamlTitle: "cilium-config ConfigMap (Maglev + WireGuard)",
      copyConfigYaml: "COPY YAML",
      exportConfigYaml: "EXPORT CILIUM-CONFIG.YAML",
    },
    footerLeft: "STRATOS EBPF MESH v3.0 // PRINCIPAL SYSTEMS ARCHITECTURE LAB (TRUONG VAN TINH / TVT987)",
    footerRight: "PYTHON 3.12 FASTAPI + TYPESCRIPT BROWSER TWIN // THREE.JS + TETRAGON + MAGLEV L4",
  },
  vi: {
    eyebrow: "STRATOS // PHÒNG LAB EBPF, XDP, TETRAGON & MAGLEV L4 KERNEL 6.8",
    subtitle:
      "Sockmap Không Sidecar, Chặn DDoS XDP, Trình Xác Minh Bytecode, Tetragon Guard & WireGuard + Maglev L4",
    modeChipEbpf: "CILIUM EBPF SOCKMAP",
    modeChipSidecar: "ISTIO ENVOY SIDECAR",
    floodActivePrefix: "TẤN CÔNG ĐANG CHẠY",
    ingressNominal: "LƯU LƯỢNG ỔN ĐỊNH",
    parityBadge: "ĐỒNG BỘ KERNEL ENGINE // v3.0",
    tabs: {
      pipelineTitle: "ỐNG DẪN GÓI TIN 3D XDP & CHẶN DDOS",
      pipelineTag: "WEBGL + XDP",
      verifierTitle: "TRÌNH XÁC MINH AN TOÀN EBPF",
      verifierTag: "512B / DAG",
      policyTitle: "CHÍNH SÁCH CILIUM & FLAMEGRAPH 99HZ",
      policyTag: "RINGBUF + C",
      tetragonTitle: "BẢO VỆ SYSCALL TETRAGON ZERO-TRUST",
      tetragonTag: "SIGKILL / LSM",
      maglevTitle: "CÂN BẰNG TẢI MAGLEV L4 & WIREGUARD",
      maglevTag: "HASH + AEAD",
    },
    loadingModule: "ĐANG TẢI PHÂN HỆ KERNEL WORKBENCH...",
    kpi: {
      activeP99: "ĐỘ TRỄ P99 LUỒNG DỮ LIỆU",
      clusterMemSaved: "BỘ NHỚ RAM TIẾT KIỆM",
      pktCost: "CHI PHÍ XỬ LÝ GÓI TIN",
      podCpuUnderFlood: "BÃO HÒA CPU POD KHI BỊ FLOOD",
      ebpfVsSidecar: "eBPF so với Sidecar",
      memCut: "giảm",
      skBuffZero: "Cấp phát sk_buff: KHÔNG (VÒNG DRIVER)",
      skBuffChurn: "Cấp phát sk_buff: CÓ (NGHẼN SLAB)",
      legitDelivery: "Lưu lượng sạch",
      podsUnit: "POD",
    },
    controls: {
      panelTitle: "ĐIỀU KHIỂN DATAPATH & TẤN CÔNG DDOS",
      serviceMeshMode: "CHẾ ĐỘ SERVICE MESH",
      ciliumEbpf: "CILIUM EBPF",
      istioSidecar: "ISTIO SIDECAR",
      haltAttackPrefix: "DỪNG",
      launchSynFlood: "KÍCH HOẠT 25M PPS SYN-FLOOD",
      attackVector: "MŨI TẤN CÔNG",
      ddosFloodRate: "CƯỜNG ĐỘ DDOS",
      clusterPods: "QUY MÔ POD K8S",
      rpcLoadPerPod: "TẢI RPC MỖI POD",
      nicLineRateCrypto: "BĂNG THÔNG NIC & MÃ HÓA",
      mtlsOn: "MÃ HÓA MTLS: BẬT (WIREGUARD / BORINGSSL)",
      mtlsOff: "MÃ HÓA MTLS: TẮT (PLAINTEXT)",
      nodesUnit: "NODE",
    },
    scene: {
      titlePrefix: "MÔ PHỎNG 3D LUỒNG GÓI TIN NIC ĐẾN POD",
      fastpathSuffix: "LUỒNG NHANH CILIUM EBPF",
      sidecarSuffix: "VÒNG QUA SIDECAR ISTIO",
      camPipeline: "TOÀN CẢNH",
      camXdpEdge: "CẠNH XDP",
      camTop: "TỪ TRÊN",
      xdpShattered: "XDP_DROP HIỆU LỰC",
      iptablesLeaked: "IPTABLES QUÁ TẢI",
      steadyState: "TRẠNG THÁI ỔN ĐỊNH",
      hookLabel: "ĐIỂM HOOK",
      legendXdp: "KHIÊN XDP / BPF MAP",
      legendLegit: "LUỒNG RPC HỢP LỆ",
      legendAttack: "LUỒNG TẤN CÔNG DDOS",
      legendSidecar: "ĐƯỜNG VÒNG SIDECAR",
    },
    waterfall: {
      titleWaterfall: "BIỂU ĐỒ PHÂN RÃ ĐỘ TRỄ P99 // SOCKMAP VS SIDECAR",
      titleMemory: "CHI PHÍ RAM TOÀN CỤM // 10 ĐẾN 2,000 POD",
      btnWaterfall: "PHÂN RÃ ĐỘ TRỄ",
      btnMemory: "TĂNG TRƯỞNG RAM",
      fasterP99: "NHANH HƠN P99",
      saved: "GIẢM",
      hoverHint: "DI CHUỘT LÊN TỪNG ĐOẠN ĐỂ XEM CHI TIẾT MICRO-GIÂY KERNEL / PROXY",
      stagePrefix: "GIAI ĐOẠN",
      copiesCtx: "SAO CHÉP / CHUYỂN NGỮ CẢNH",
      activeCluster: "CỤM HIỆN TẠI",
      ramSaved: "RAM TIẾT KIỆM",
      reduction: "GIẢM",
    },
    matrix: {
      titlePrefix: "MA TRẬN CHẶN DDOS TẦNG KERNEL",
      xdpCapacityPrefix: "NĂNG LỰC XDP",
      colLayer: "TẦNG / HOOK",
      colSkBuff: "SK_BUFF",
      colCost: "CHI PHÍ",
      colCollapse: "NGƯỠNG SẬP",
      colLegit: "SẠCH %",
      colPodCpu: "CPU POD",
      colState: "TRẠNG THÁI",
      wireMax: "TỐI ĐA DÂY",
    },
    verifier: {
      sourceTitle: "MÃ NGUỒN C EBPF GIỚI HẠN",
      verdictPrefix: "KẾT LUẬN",
      invariantsTitle: "BẤT BIẾN TRÌNH XÁC MINH KERNEL BPF",
      maxStackDepth: "ĐỘ SÂU STACK MAX_BPF_STACK",
      estimatedInsns: "SỐ LỆNH BPF ƯỚC TÍNH",
      helpersDetected: "HÀM BPF HELPER HỢP LỆ PHÁT HIỆN",
      none: "KHÔNG CÓ",
      diagnostics: "CHẨN ĐOÁN LỖI VERIFIER",
      traceTitle: "VẾT THANH GHI & BYTECODE VERIFIER",
    },
    policy: {
      profilerTitle: "ĐIỀU KHIỂN BỘ ĐO CPU RING-BUFFER",
      ebpfModeBtn: "CHẾ ĐỘ CILIUM EBPF",
      sidecarModeBtn: "CHẾ ĐỘ ISTIO SIDECAR",
      workloadRpsLabel: "TẢI ỨNG DỤNG TOÀN CỤM (RPS)",
      attackFloodLabel: "LUỒNG FLOOD",
      generatorTitle: "SINH MÃ PRODUCTION // CILIUM POLICY + CHƯƠNG TRÌNH XDP C",
      generatedCVerifier: "XÁC MINH MÃ C",
      namespaceLabel: "K8S NAMESPACE",
      serviceLabel: "NHÃN DỊCH VỤ MỤC TIÊU",
      clientLabel: "NHÃN CLIENT ĐƯỢC PHÉP",
      portCapLabel: "CỔNG INGRESS / NGƯỠNG XDP PPS",
      copyYaml: "SAO CHÉP YAML",
      copied: "ĐÃ CHÉP",
      exportYaml: "XUẤT .YAML",
      copyC: "SAO CHÉP C",
      exportBpfC: "XUẤT .BPF.C",
      flameTitle: "BIỂU ĐỒ FLAMEGRAPH CPU RING-BUFFER",
      appCpuChip: "CPU ỨNG DỤNG",
      proxyTaxChip: "THUẾ PROXY",
      framePrefix: "KHUNG HÀM",
      samplesUnit: "mẫu",
    },
    tetragon: {
      kpiPosture: "ĐIỂM AN NINH ZERO-TRUST K8S",
      kpiBlocked: "CHẶN SIGKILL TRONG KERNEL",
      kpiLatency: "ĐỘ TRỄ CHẶN SYSCALL",
      kpiBlastRadius: "MỨC ĐỘ THIỆT HẠI PROBE HIỆN TẠI",
      preReturnYes: "ĐÃ CHẶN TRƯỚC KHI TRẢ VỀ USERSPACE",
      preReturnNo: "SYSCALL ĐÃ TRẢ VỀ USERSPACE",
      threatsSuffix: "mối đe dọa bị diệt tại Ring-0",
      benignSafe: "0 cảnh báo giả với kết nối DB hợp lệ",
      policyControlsTitle: "ĐIỀU KHIỂN CHÍNH SÁCH TETRAGON TRACINGPOLICY",
      enforcementModeLabel: "CƠ CHẾ THỰC THI RUNTIME",
      modeSigkill: "TETRAGON SIGKILL",
      modeAuditOnly: "CHỈ GHI LOG (POST)",
      modeFalco: "FALCO USERSPACE",
      guardSwitchesLabel: "LÁ CHẮN KERNEL KPROBE / LSM",
      guardShell: "CHẶN THOÁT CONTAINER SHELL (execve)",
      guardSensitiveFiles: "CHẶN ĐỌC /etc/shadow & SA TOKEN (lsm)",
      guardEgressCidr: "CHẶN KẾT NỐI NGOÀI CIDR (tcp_connect)",
      guardPtrace: "CHẶN TIÊM TIẾN TRÌNH PTRACE (ptrace)",
      namespaceLabel: "K8S NAMESPACE",
      podSelectorLabel: "BỘ CHỌN POD",
      allowedCidrsLabel: "CIDR EGRESS ĐƯỢC PHÉP (CSV)",
      probeLabTitle: "KỊCH BẢN KHAI THÁC SYSCALL & KIỂM THỬ TRỰC TIẾP",
      customProbeTitle: "TÙY CHỈNH GÓI TIN SYSCALL",
      syscallLabel: "HOOK SYSCALL",
      binaryPathLabel: "TỆP THỰC THI",
      targetResourceLabel: "TÀI NGUYÊN / CIDR / PID",
      killChainTitle: "DÒNG THỜI GIAN CHẶN SYSCALL KILL-CHAIN",
      killChainSub: "THỰC THI ĐỒNG BỘ RING-0 SO VỚI CỬA SỔ ĐUA USERSPACE",
      auditMatrixTitle: "MA TRẬN KIỂM TOÁN ZERO-TRUST K8S (6 PROBE)",
      colScenario: "KỊCH BẢN KHAI THÁC / KIỂM THỬ",
      colSyscall: "SYSCALL",
      colMitre: "MITRE ATT&CK",
      colDecision: "THỜI GIAN QUYẾT ĐỊNH",
      colPreReturn: "CHẶN SỚM",
      colVerdict: "KẾT QUẢ",
      yamlPanelTitle: "TracingPolicyNamespaced.yaml (cilium.io/v1alpha1)",
      copyTracingYaml: "SAO CHÉP YAML",
      exportTracingYaml: "XUẤT TRACINGPOLICY.YAML",
      exportAuditJson: "XUẤT BÁO CÁO JSON",
    },
    maglev: {
      kpiDisruption: "TỶ LỆ GIÁN ĐOẠN LUỒNG MAGLEV",
      kpiSkew: "ĐỘ LỆCH TẢI BẢNG MAGLEV",
      kpiWgThroughput: "THÔNG LƯỢNG WIREGUARD KERNEL",
      kpiWgP99: "P99 WIREGUARD SO VỚI ENVOY MTLS",
      fewerResets: "ít ngắt TCP RST hơn",
      vsModulo: "so với Modulo thường",
      tableSkewSub: "Bảng hoán vị đều (giới hạn < 1.2%)",
      vsEnvoyMtls: "Envoy Sidecar mTLS",
      fasterThanMtls: "nhanh hơn P99",
      controlsTitle: "ĐIỀU KHIỂN MAGLEV L4 & MÃ HÓA WIREGUARD",
      simulateDrainBtn: "MÔ PHỎNG RÚT / SẬP NODE BACKEND",
      restoreHealthyBtn: "KHÔI PHỤC TẤT CẢ POD BACKEND",
      backendPodsLabel: "CỤM POD BACKEND K8S",
      failedPodsLabel: "SỐ POD BỊ RÚT / SẬP",
      primeTableLabel: "KÍCH THƯỚC BẢNG NGUYÊN TỐ MAGLEV (M)",
      mtuLabel: "MTU ĐƯỜNG TRUYỀN & MÃ HÓA",
      cpuCoresLabel: "SỐ NHÂN CPU CỤM",
      distributionChartTitle: "PHÂN BỔ LUỒNG BACKEND MAGLEV & SO SÁNH GIÁN ĐOẠN",
      disruptionCompareTitle: "GIÁN ĐOẠN KẾT NỐI TCP KHI RÚT NODE",
      maglevLabel: "EBPF MAGLEV CONSISTENT HASH",
      moduloLabel: "HASH % N MODULO THÔNG THƯỜNG",
      idealTargetLabel: "MỤC TIÊU PHÂN BỔ ĐỀU",
      drainedLabel: "ĐÃ RÚT",
      healthyLabel: "HOẠT ĐỘNG",
      hoverPodHint: "DI CHUỘT LÊN TỪNG CỘT POD ĐỂ XEM SLOT MAGLEV SO VỚI LUỒNG MODULO",
      cryptoCompareTitle: "CILIUM KERNEL WIREGUARD (CHACHA20-POLY1305) VS ISTIO ENVOY MTLS",
      throughputAxis: "THÔNG LƯỢNG (GBPS / NHÂN)",
      p99Axis: "ĐỘ TRỄ ĐUÔI P99 (MS)",
      colProfile: "CƠ CHẾ MÃ HÓA",
      colCipher: "THUẬT TOÁN / CƠ CHẾ",
      colGbpsCore: "GBPS/NHÂN",
      colClusterGbps: "TỔNG CỤM",
      colP99: "ĐỘ TRỄ P99",
      colCpuTax: "THUẾ CPU",
      colCopies: "SAO CHÉP",
      configYamlTitle: "cilium-config ConfigMap (Maglev + WireGuard)",
      copyConfigYaml: "SAO CHÉP YAML",
      exportConfigYaml: "XUẤT CILIUM-CONFIG.YAML",
    },
    footerLeft: "STRATOS EBPF MESH v3.0 // PHÒNG LAB KIẾN TRÚC HỆ THỐNG (TRƯƠNG VĂN TÌNH / TVT987)",
    footerRight: "PYTHON 3.12 FASTAPI + BẢN SAO TYPESCRIPT // THREE.JS + TETRAGON + MAGLEV L4",
  },
};
