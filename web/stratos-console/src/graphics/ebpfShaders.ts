import * as THREE from "three";

// ---------------------------------------------------------------------------
// 1. PacketStreamBusGLSL (Squadron 11G Shared Frontier Shader)
// High-speed directional optical packet & sockmap pulse beams along waveguides:
//   uMode: 0 = acid-lime/emerald fastpath, 1 = gold replay/verify,
//          2 = amethyst sidecar slowpath, 3 = ruby crimson SYN-flood
// ---------------------------------------------------------------------------

export const PACKET_STREAM_BUS_VERT = /* glsl */ `
  varying vec2 vUv;
  varying vec3 vWorldPos;
  varying vec3 vWorldNormal;

  void main() {
    vUv = uv;
    vec4 wp = modelMatrix * vec4(position, 1.0);
    vWorldPos = wp.xyz;
    vWorldNormal = normalize(mat3(modelMatrix) * normal);
    gl_Position = projectionMatrix * viewMatrix * wp;
  }
`;

export const PACKET_STREAM_BUS_FRAG = /* glsl */ `
  uniform float uTime;
  uniform float uSpeed;
  uniform float uDirection;
  uniform float uMode;
  uniform float uIntensity;

  varying vec2 vUv;
  varying vec3 vWorldPos;
  varying vec3 vWorldNormal;

  vec3 modePalette(float mode, out vec3 accent) {
    if (mode < 0.5) {
      // 0: Acid-lime / Emerald eBPF Sockmap fastpath
      accent = vec3(0.75, 1.00, 0.25);
      return vec3(0.08, 0.78, 0.52);
    } else if (mode < 1.5) {
      // 1: Burnished gold BPF map verification pulse
      accent = vec3(1.00, 0.88, 0.45);
      return vec3(0.85, 0.56, 0.14);
    } else if (mode < 2.5) {
      // 2: Amethyst Istio sidecar slowpath detour
      accent = vec3(0.82, 0.52, 1.00);
      return vec3(0.48, 0.22, 0.86);
    }
    // 3: Ruby crimson volumetric SYN-flood
    accent = vec3(1.00, 0.48, 0.58);
    return vec3(0.94, 0.14, 0.30);
  }

  void main() {
    vec3 N = normalize(vWorldNormal);
    vec3 V = normalize(cameraPosition - vWorldPos);
    float fresnel = pow(1.0 - abs(dot(N, V)), 2.2);

    float flow = fract(vUv.x * 5.0 - uTime * uSpeed * uDirection);
    float pulse1 = smoothstep(0.0, 0.72, flow) * smoothstep(1.0, 0.82, flow);
    float flow2 = fract(vUv.x * 11.0 - uTime * uSpeed * 1.45 * uDirection + 0.37);
    float pulse2 = smoothstep(0.45, 0.85, flow2) * smoothstep(1.0, 0.9, flow2);

    float ringBand = 0.75 + 0.25 * sin(vUv.y * 12.56637);
    vec3 accent;
    vec3 baseCol = modePalette(uMode, accent);

    vec3 col = mix(baseCol * 0.48, accent * 1.15, clamp(pulse1 * 0.78 + pulse2 * 0.45, 0.0, 1.0));
    col += accent * fresnel * 0.42;
    col *= ringBand * uIntensity;

    float alpha = clamp((0.36 + pulse1 * 0.44 + pulse2 * 0.18 + fresnel * 0.24) * uIntensity, 0.14, 0.92);
    gl_FragColor = vec4(col, alpha);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

export function createPacketStreamBusMaterial(opts: {
  readonly speed?: number;
  readonly direction?: number;
  readonly mode?: number;
  readonly intensity?: number;
} = {}): THREE.ShaderMaterial {
  const mat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.FrontSide,
    blending: THREE.NormalBlending,
    vertexShader: PACKET_STREAM_BUS_VERT,
    fragmentShader: PACKET_STREAM_BUS_FRAG,
    uniforms: {
      uTime: { value: 0 },
      uSpeed: { value: opts.speed ?? 1.6 },
      uDirection: { value: opts.direction ?? 1.0 },
      uMode: { value: opts.mode ?? 0.0 },
      uIntensity: { value: opts.intensity ?? 1.0 },
    },
  });
  mat.userData.tvtCustomShader = "PacketStreamBusGLSL";
  return mat;
}

// ---------------------------------------------------------------------------
// 2. AirlockGateShockwaveGLSL (XDP_DROP Emerald Optical Deflector Prism)
// Angled crystalline hex-lattice barrier with live radial shockwaves where
// 25M PPS SYN-flood packets shatter before sk_buff allocation.
// ---------------------------------------------------------------------------

export const AIRLOCK_GATE_SHOCKWAVE_VERT = /* glsl */ `
  varying vec2 vUv;
  varying vec3 vWorldPos;
  varying vec3 vWorldNormal;

  void main() {
    vUv = uv;
    vec4 wp = modelMatrix * vec4(position, 1.0);
    vWorldPos = wp.xyz;
    vWorldNormal = normalize(mat3(modelMatrix) * normal);
    gl_Position = projectionMatrix * viewMatrix * wp;
  }
`;

export const AIRLOCK_GATE_SHOCKWAVE_FRAG = /* glsl */ `
  uniform float uTime;
  uniform float uActive;
  uniform float uFloodIntensity;
  uniform vec3 uPrimaryColor;
  uniform vec3 uImpactColor;

  varying vec2 vUv;
  varying vec3 vWorldPos;
  varying vec3 vWorldNormal;

  float hexLattice(vec2 p) {
    p *= 11.0;
    vec2 r = vec2(1.0, 1.7320508);
    vec2 h = r * 0.5;
    vec2 a = mod(p, r) - h;
    vec2 b = mod(p - h, r) - h;
    vec2 gv = dot(a, a) < dot(b, b) ? a : b;
    float edge = max(abs(gv.x), dot(abs(gv), normalize(r)));
    return smoothstep(0.41, 0.49, edge);
  }

  void main() {
    vec3 N = normalize(vWorldNormal);
    vec3 V = normalize(cameraPosition - vWorldPos);
    float fresnel = pow(1.0 - abs(dot(N, V)), 2.3);

    float hex = hexLattice(vUv * vec2(1.6, 1.2));
    // Two staggered radial impact ripples across the deflector face during SYN flood
    vec2 c1 = vUv - vec2(0.48 + 0.14 * sin(uTime * 2.1), 0.52 + 0.12 * cos(uTime * 1.7));
    vec2 c2 = vUv - vec2(0.55 - 0.16 * cos(uTime * 2.7), 0.44 + 0.15 * sin(uTime * 2.3));
    float r1 = fract(uTime * 1.45) * 0.65;
    float r2 = fract(uTime * 1.45 + 0.5) * 0.65;
    float ring1 = exp(-pow((length(c1) - r1) * 14.0, 2.0)) * (1.0 - r1);
    float ring2 = exp(-pow((length(c2) - r2) * 14.0, 2.0)) * (1.0 - r2);
    float shock = (ring1 + ring2) * uFloodIntensity * uActive;

    float scan = 0.5 + 0.5 * sin(vWorldPos.y * 8.0 - uTime * 4.2);
    vec3 standbyCol = vec3(0.35, 0.28, 0.45);
    vec3 baseCol = mix(standbyCol, uPrimaryColor, uActive);
    vec3 col = baseCol * (0.55 + hex * 0.95 + scan * 0.18) + baseCol * fresnel * 1.5;
    col = mix(col, uImpactColor * 1.85, clamp(shock * 0.85, 0.0, 0.92));

    float alpha = mix(
      0.14 + fresnel * 0.22,
      clamp(0.28 + fresnel * 0.55 + hex * 0.22 + shock * 0.45, 0.18, 0.92),
      uActive
    );

    gl_FragColor = vec4(col, alpha);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

export function createAirlockGateShockwaveMaterial(): THREE.ShaderMaterial {
  const mat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
    vertexShader: AIRLOCK_GATE_SHOCKWAVE_VERT,
    fragmentShader: AIRLOCK_GATE_SHOCKWAVE_FRAG,
    uniforms: {
      uTime: { value: 0 },
      uActive: { value: 1.0 },
      uFloodIntensity: { value: 1.0 },
      uPrimaryColor: { value: new THREE.Color("#22d37a") },
      uImpactColor: { value: new THREE.Color("#fb7185") },
    },
  });
  mat.userData.tvtCustomShader = "AirlockGateShockwaveGLSL";
  return mat;
}

// ---------------------------------------------------------------------------
// 3. SectionCutawayGLSL
// Solid architectural PCB & switch-chassis cutaway walls with copper-brass
// bevel edge highlight framing the sunken legacy iptables/Istio trench.
// ---------------------------------------------------------------------------

export const SECTION_CUTAWAY_VERT = /* glsl */ `
  varying vec3 vWorldPos;
  varying vec3 vWorldNormal;
  varying vec2 vUv;

  void main() {
    vUv = uv;
    vec4 wp = modelMatrix * vec4(position, 1.0);
    vWorldPos = wp.xyz;
    vWorldNormal = normalize(mat3(modelMatrix) * normal);
    gl_Position = projectionMatrix * viewMatrix * wp;
  }
`;

export const SECTION_CUTAWAY_FRAG = /* glsl */ `
  uniform vec4 uClipPlane;
  uniform float uCutEnabled;
  uniform float uRimWidth;
  uniform vec3 uBaseColor;
  uniform vec3 uPocheColor;
  uniform vec3 uRimColor;
  uniform vec3 uLightDir;
  uniform float uAmbientBoost;

  varying vec3 vWorldPos;
  varying vec3 vWorldNormal;
  varying vec2 vUv;

  void main() {
    float clipDist = dot(vWorldPos, uClipPlane.xyz) + uClipPlane.w;
    if (uCutEnabled > 0.5 && clipDist < 0.0) {
      discard;
    }

    vec3 N = normalize(gl_FrontFacing ? vWorldNormal : -vWorldNormal);
    vec3 V = normalize(cameraPosition - vWorldPos);
    vec3 L = normalize(uLightDir);
    float rimMask = uCutEnabled > 0.5 ? (1.0 - smoothstep(0.0, max(uRimWidth, 0.03), clipDist)) : 0.0;

    vec3 col;
    if (!gl_FrontFacing && uCutEnabled > 0.5) {
      float strata = 0.92 + 0.08 * sin(vWorldPos.y * 42.0 + vWorldPos.x * 6.0);
      col = mix(uPocheColor * strata, uRimColor * 1.25, rimMask * 0.92);
    } else {
      float diff = max(dot(N, L), 0.0);
      vec3 H = normalize(V + L);
      float spec = pow(max(dot(N, H), 0.0), 42.0) * 0.28;
      float hemi = 0.45 + 0.55 * (0.5 + 0.5 * N.y);
      vec3 lit = uBaseColor * (hemi * (0.52 + uAmbientBoost * 0.42) + diff * 0.85) + vec3(0.95, 0.88, 0.78) * spec;
      // Subtle multilayer copper foil edges visible on vertical PCB cutaway walls
      float foilLayer = smoothstep(0.84, 0.98, abs(sin(vWorldPos.y * 36.0))) * (1.0 - abs(N.y));
      lit = mix(lit, uRimColor * 0.95, foilLayer * 0.55);
      col = mix(lit, uRimColor * 1.35, rimMask);
    }

    gl_FragColor = vec4(col, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

export function createSectionCutawayMaterial(opts: {
  readonly baseColorHex?: string;
  readonly pocheColorHex?: string;
  readonly rimColorHex?: string;
  readonly cutHeight?: number;
  readonly cutEnabled?: boolean;
} = {}): THREE.ShaderMaterial {
  const mat = new THREE.ShaderMaterial({
    side: THREE.DoubleSide,
    vertexShader: SECTION_CUTAWAY_VERT,
    fragmentShader: SECTION_CUTAWAY_FRAG,
    uniforms: {
      uClipPlane: { value: new THREE.Vector4(0, -1, 0, opts.cutHeight ?? 2.4) },
      uCutEnabled: { value: opts.cutEnabled ? 1.0 : 0.0 },
      uRimWidth: { value: 0.14 },
      uBaseColor: { value: new THREE.Color(opts.baseColorHex ?? "#17202e") },
      uPocheColor: { value: new THREE.Color(opts.pocheColorHex ?? "#0e1520") },
      uRimColor: { value: new THREE.Color(opts.rimColorHex ?? "#d9822b") },
      uLightDir: { value: new THREE.Vector3(0.45, 0.78, 0.42).normalize() },
      uAmbientBoost: { value: 0.25 },
    },
  });
  mat.userData.tvtCustomShader = "SectionCutawayGLSL";
  return mat;
}

// ---------------------------------------------------------------------------
// 4. BpfRingBufPlasmaGLSL
// Holographic BPF_MAP_TYPE_RINGBUF & SOCKHASH silicon telemetry disc showing
// radial lock-free descriptor slots, O(1) lookup radar sweep & CPU load ring.
// ---------------------------------------------------------------------------

export const BPF_RINGBUF_VERT = /* glsl */ `
  varying vec2 vUv;
  void main() {
    vUv = uv;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

export const BPF_RINGBUF_FRAG = /* glsl */ `
  uniform float uTime;
  uniform float uIsEbpf;
  uniform float uLoadFactor;

  varying vec2 vUv;

  void main() {
    vec2 p = vUv * 2.0 - 1.0;
    float r = length(p);
    if (r > 1.0) discard;

    float ang = atan(p.y, p.x);
    float outerRing = smoothstep(0.96, 0.90, r) * smoothstep(0.68, 0.74, r);
    float innerRing = smoothstep(0.56, 0.52, r) * smoothstep(0.32, 0.36, r);
    float slotMask = 0.5 + 0.5 * sin(ang * 24.0 - uTime * (uIsEbpf > 0.5 ? 5.2 : 1.4));
    float sweep = pow(max(0.0, cos(ang - uTime * (uIsEbpf > 0.5 ? 4.4 : 1.2))), 6.0);

    vec3 ebpfCol = mix(vec3(0.04, 0.76, 0.85), vec3(0.54, 0.84, 0.12), slotMask);
    vec3 sidecarCol = mix(vec3(0.62, 0.28, 0.94), vec3(0.96, 0.24, 0.38), uLoadFactor);
    vec3 activeCol = mix(sidecarCol, ebpfCol, uIsEbpf);

    float coreGlow = exp(-r * r * 6.5) * 0.55;
    vec3 col = activeCol * (outerRing * (0.45 + 0.85 * slotMask) + innerRing * 0.75 + sweep * 0.9 + coreGlow);
    float alpha = clamp(outerRing * 0.88 + innerRing * 0.65 + sweep * 0.32 + coreGlow * 0.5, 0.0, 0.95);

    gl_FragColor = vec4(col, alpha);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

export function createBpfRingBufMaterial(): THREE.ShaderMaterial {
  const mat = new THREE.ShaderMaterial({
    transparent: true,
    depthWrite: false,
    side: THREE.DoubleSide,
    blending: THREE.AdditiveBlending,
    vertexShader: BPF_RINGBUF_VERT,
    fragmentShader: BPF_RINGBUF_FRAG,
    uniforms: {
      uTime: { value: 0 },
      uIsEbpf: { value: 1.0 },
      uLoadFactor: { value: 0.65 },
    },
  });
  mat.userData.tvtCustomShader = "BpfRingBufPlasmaGLSL";
  return mat;
}

// ---------------------------------------------------------------------------
// 5. KernelChamberBackdropGLSL
// Architectural hardware lab chamber dome — eliminates flat black void and
// drives crisp full-frame luminance shifts across Obsidian / Noon / Dusk modes.
// ---------------------------------------------------------------------------

export const CHAMBER_BACKDROP_VERT = /* glsl */ `
  varying vec3 vDir;
  void main() {
    vDir = normalize(position);
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;

export const CHAMBER_BACKDROP_FRAG = /* glsl */ `
  uniform vec3 uZenith;
  uniform vec3 uHorizon;
  uniform vec3 uFloor;
  uniform vec3 uAccentBand;
  uniform float uBandStrength;

  varying vec3 vDir;

  void main() {
    float y = vDir.y;
    vec3 sky = y >= 0.0
      ? mix(uHorizon, uZenith, pow(clamp(y, 0.0, 1.0), 0.65))
      : mix(uHorizon * 0.86, uFloor, pow(clamp(-y, 0.0, 1.0), 0.5));

    // Subtle linear lab ceiling diffuser glow band
    float ceilingStrip = exp(-pow(abs(vDir.x) * 3.8, 2.0)) * smoothstep(0.22, 0.72, y);
    float horizonRibbon = exp(-pow((y - 0.03) * 14.0, 2.0));
    sky += uAccentBand * (ceilingStrip * 0.24 + horizonRibbon * 0.34) * uBandStrength;

    gl_FragColor = vec4(sky, 1.0);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

export function createChamberBackdropMaterial(): THREE.ShaderMaterial {
  const mat = new THREE.ShaderMaterial({
    side: THREE.BackSide,
    depthWrite: false,
    vertexShader: CHAMBER_BACKDROP_VERT,
    fragmentShader: CHAMBER_BACKDROP_FRAG,
    uniforms: {
      uZenith: { value: new THREE.Color("#070c14") },
      uHorizon: { value: new THREE.Color("#142033") },
      uFloor: { value: new THREE.Color("#090e17") },
      uAccentBand: { value: new THREE.Color("#3b8260") },
      uBandStrength: { value: 0.75 },
    },
  });
  mat.userData.tvtCustomShader = "KernelChamberBackdropGLSL";
  return mat;
}
