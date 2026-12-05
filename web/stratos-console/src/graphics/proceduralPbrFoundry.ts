import * as THREE from "three";

export interface DisposableResource {
  dispose(): void;
}

export class DisposableRegistry {
  private readonly resources = new Set<DisposableResource>();
  private trackedTextures = 0;

  public track<T extends DisposableResource>(resource: T): T {
    if (!this.resources.has(resource)) {
      this.resources.add(resource);
      if (resource instanceof THREE.Texture) {
        this.trackedTextures += 1;
      }
    }
    return resource;
  }

  public trackMany(items: readonly DisposableResource[]): void {
    for (const item of items) {
      this.track(item);
    }
  }

  public get count(): number {
    return this.resources.size;
  }

  public get textureCount(): number {
    return this.trackedTextures;
  }

  public disposeAll(): void {
    for (const res of this.resources) {
      res.dispose();
    }
    this.resources.clear();
    this.trackedTextures = 0;
  }
}

export interface PbrTextureStack {
  readonly id: string;
  readonly size: number;
  readonly map: THREE.DataTexture;
  readonly normalMap: THREE.DataTexture;
  readonly roughnessMap: THREE.DataTexture;
  readonly metalnessMap?: THREE.DataTexture;
  readonly emissiveMap?: THREE.DataTexture;
  setRepeat(rx: number, ry: number): PbrTextureStack;
  dispose(): void;
}

export interface PbrGeneratorOptions {
  readonly size?: 256 | 512;
  readonly seed?: number;
  readonly repeatX?: number;
  readonly repeatY?: number;
  readonly normalStrength?: number;
  readonly registry?: DisposableRegistry;
}

export type BrushedMetalPreset =
  | "fluted-bronze"
  | "champagne-gold"
  | "brushed-titanium"
  | "anodized-obsidian";

function hash2DPeriodic(ix: number, iy: number, period: number, seed: number): number {
  const x = ((ix % period) + period) % period;
  const y = ((iy % period) + period) % period;
  let h = (x * 374761393 + y * 668265263 + seed * 1442695041) | 0;
  h = ((h ^ (h >>> 13)) * 1274126177) | 0;
  h = h ^ (h >>> 16);
  return (h >>> 0) / 4294967295;
}

function fade(t: number): number {
  return t * t * t * (t * (t * 6 - 15) + 10);
}

function valueNoisePeriodic(u: number, v: number, freq: number, seed: number): number {
  const period = Math.max(1, Math.round(freq));
  const fx = u * period;
  const fy = v * period;
  const x0 = Math.floor(fx);
  const y0 = Math.floor(fy);
  const tx = fade(fx - x0);
  const ty = fade(fy - y0);

  const v00 = hash2DPeriodic(x0, y0, period, seed);
  const v10 = hash2DPeriodic(x0 + 1, y0, period, seed);
  const v01 = hash2DPeriodic(x0, y0 + 1, period, seed);
  const v11 = hash2DPeriodic(x0 + 1, y0 + 1, period, seed);

  const nx0 = v00 + (v10 - v00) * tx;
  const nx1 = v01 + (v11 - v01) * tx;
  return nx0 + (nx1 - nx0) * ty;
}

function fbmPeriodic(
  u: number,
  v: number,
  baseFreq: number,
  octaves: number,
  seed: number,
  gain = 0.5,
): number {
  let sum = 0;
  let amp = 0.5;
  let norm = 0;
  let freq = baseFreq;
  for (let i = 0; i < octaves; i++) {
    sum += amp * valueNoisePeriodic(u, v, freq, seed + i * 97);
    norm += amp;
    freq *= 2;
    amp *= gain;
  }
  return norm > 0 ? sum / norm : 0;
}

function clampByte(v: number): number {
  const n = Math.round(v * 255);
  return n < 0 ? 0 : n > 255 ? 255 : n;
}

function clamp01(v: number): number {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

function createRgbaBuffer(size: number): Uint8Array<ArrayBuffer> {
  return new Uint8Array(new ArrayBuffer(size * size * 4));
}

function buildNormalBufferFromHeight(
  height: Float32Array,
  size: number,
  strength: number,
): Uint8Array<ArrayBuffer> {
  // Rule 2: Cap normal strength strictly <= 0.65 for clean satin specular response
  const safeStrength = Math.min(0.65, Math.max(0.08, strength));
  const out = createRgbaBuffer(size);
  const mask = size - 1;
  const isPow2 = (size & mask) === 0;
  const sample = (x: number, y: number): number => {
    const wx = isPow2 ? x & mask : ((x % size) + size) % size;
    const wy = isPow2 ? y & mask : ((y % size) + size) % size;
    return height[wy * size + wx];
  };

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const tl = sample(x - 1, y - 1);
      const t = sample(x, y - 1);
      const tr = sample(x + 1, y - 1);
      const l = sample(x - 1, y);
      const r = sample(x + 1, y);
      const bl = sample(x - 1, y + 1);
      const b = sample(x, y + 1);
      const br = sample(x + 1, y + 1);

      const dx = (tr + 2 * r + br - (tl + 2 * l + bl)) * safeStrength;
      const dy = (bl + 2 * b + br - (tl + 2 * t + tr)) * safeStrength;
      const nx = -dx;
      const ny = -dy;
      const nz = 1.0;
      const invLen = 1.0 / Math.hypot(nx, ny, nz);

      const idx = (y * size + x) * 4;
      out[idx] = clampByte(nx * invLen * 0.5 + 0.5);
      out[idx + 1] = clampByte(ny * invLen * 0.5 + 0.5);
      out[idx + 2] = clampByte(nz * invLen * 0.5 + 0.5);
      out[idx + 3] = 255;
    }
  }
  return out;
}

function wrapDataTexture(
  data: Uint8Array<ArrayBuffer>,
  size: number,
  colorSpace: THREE.ColorSpace,
  repeatX: number,
  repeatY: number,
): THREE.DataTexture {
  const tex = new THREE.DataTexture(data, size, size, THREE.RGBAFormat, THREE.UnsignedByteType);
  tex.colorSpace = colorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(repeatX, repeatY);
  tex.magFilter = THREE.LinearFilter;
  tex.minFilter = THREE.LinearMipmapLinearFilter;
  tex.generateMipmaps = true;
  tex.anisotropy = 4;
  tex.needsUpdate = true;
  return tex;
}

function finalizePbrStack(
  id: string,
  size: number,
  albedoRgba: Uint8Array<ArrayBuffer>,
  height: Float32Array,
  roughRgba: Uint8Array<ArrayBuffer>,
  options: PbrGeneratorOptions,
  metalRgba?: Uint8Array<ArrayBuffer>,
  emissiveRgba?: Uint8Array<ArrayBuffer>,
): PbrTextureStack {
  const repeatX = options.repeatX ?? 1;
  const repeatY = options.repeatY ?? 1;
  const normalStrength = Math.min(0.65, options.normalStrength ?? 0.58);

  const normalRgba = buildNormalBufferFromHeight(height, size, normalStrength);
  const map = wrapDataTexture(albedoRgba, size, THREE.SRGBColorSpace, repeatX, repeatY);
  const normalMap = wrapDataTexture(normalRgba, size, THREE.NoColorSpace, repeatX, repeatY);
  const roughnessMap = wrapDataTexture(roughRgba, size, THREE.NoColorSpace, repeatX, repeatY);
  const metalnessMap = metalRgba
    ? wrapDataTexture(metalRgba, size, THREE.NoColorSpace, repeatX, repeatY)
    : undefined;
  const emissiveMap = emissiveRgba
    ? wrapDataTexture(emissiveRgba, size, THREE.SRGBColorSpace, repeatX, repeatY)
    : undefined;

  const allTex: THREE.DataTexture[] = [map, normalMap, roughnessMap];
  if (metalnessMap) allTex.push(metalnessMap);
  if (emissiveMap) allTex.push(emissiveMap);

  if (options.registry) {
    options.registry.trackMany(allTex);
  }

  const stack: PbrTextureStack = {
    id,
    size,
    map,
    normalMap,
    roughnessMap,
    metalnessMap,
    emissiveMap,
    setRepeat(rx: number, ry: number): PbrTextureStack {
      for (const tex of allTex) {
        tex.repeat.set(rx, ry);
      }
      return stack;
    },
    dispose(): void {
      for (const tex of allTex) {
        tex.dispose();
      }
    },
  };
  return stack;
}

/**
 * Rule 2: World-space box-UV projection normalizer for ExtrudeGeometry and beveled solids
 * so vertical bevel/apron faces match top slab texel density (zero stretched stripes).
 */
export function applyWorldBoxUvs(geo: THREE.BufferGeometry, tileSize = 2.0): THREE.BufferGeometry {
  geo.computeVertexNormals();
  const pos = geo.getAttribute("position");
  const norm = geo.getAttribute("normal");
  if (!pos || !norm) return geo;
  const uvs = new Float32Array(pos.count * 2);
  const inv = 1 / Math.max(0.1, tileSize);
  for (let i = 0; i < pos.count; i++) {
    const x = pos.getX(i);
    const y = pos.getY(i);
    const z = pos.getZ(i);
    const ax = Math.abs(norm.getX(i));
    const ay = Math.abs(norm.getY(i));
    const az = Math.abs(norm.getZ(i));
    if (ay >= ax && ay >= az) {
      uvs[i * 2] = x * inv;
      uvs[i * 2 + 1] = z * inv;
    } else if (ax >= ay && ax >= az) {
      uvs[i * 2] = z * inv;
      uvs[i * 2 + 1] = y * inv;
    } else {
      uvs[i * 2] = x * inv;
      uvs[i * 2 + 1] = y * inv;
    }
  }
  geo.setAttribute("uv", new THREE.BufferAttribute(uvs, 2));
  return geo;
}

/**
 * Multilayer Copper PCB Substrate & ENIG Gold Vias (Matte Carbon-Obsidian Solder Mask).
 */
export function createCopperPcbPbr(
  options: PbrGeneratorOptions & { readonly solderMask?: "obsidian" | "emerald" } = {},
): PbrTextureStack {
  const size = options.size ?? 256;
  const seed = options.seed ?? 808;
  const maskTone = options.solderMask ?? "obsidian";
  const maskRgb: readonly [number, number, number] =
    maskTone === "emerald" ? [0.04, 0.16, 0.11] : [0.06, 0.085, 0.125];

  const albedo = createRgbaBuffer(size);
  const rough = createRgbaBuffer(size);
  const metal = createRgbaBuffer(size);
  const emissive = createRgbaBuffer(size);
  const height = new Float32Array(size * size);

  const grid = 10;
  for (let y = 0; y < size; y++) {
    const v = y / size;
    const gy = Math.floor(v * grid);
    const lv = (v * grid) % 1;
    for (let x = 0; x < size; x++) {
      const u = x / size;
      const gx = Math.floor(u * grid);
      const lu = (u * grid) % 1;

      const cellRand = hash2DPeriodic(gx, gy, grid, seed);
      const traceH = Math.abs(lv - 0.3) < 0.045 || Math.abs(lv - 0.7) < 0.045;
      const traceV = cellRand > 0.68 && Math.abs(lu - 0.5) < 0.048;
      const diagTrace = cellRand > 0.82 && Math.abs(lu - lv) < 0.045;
      const viaDist = Math.hypot(lu - 0.5, lv - 0.5);
      const isViaPad = cellRand > 0.84 && viaDist < 0.16 && viaDist > 0.075;
      const isViaDrill = cellRand > 0.84 && viaDist <= 0.075;
      const isTrace = !isViaDrill && (traceH || traceV || diagTrace);
      const isActiveBus = cellRand > 0.91 && traceH;

      const idx = (y * size + x) * 4;
      if (isViaDrill) {
        albedo[idx] = albedo[idx + 1] = albedo[idx + 2] = clampByte(0.02);
        albedo[idx + 3] = 255;
        rough[idx] = rough[idx + 1] = rough[idx + 2] = clampByte(0.8);
        rough[idx + 3] = 255;
        metal[idx] = metal[idx + 1] = metal[idx + 2] = clampByte(0.1);
        metal[idx + 3] = 255;
        emissive[idx] = emissive[idx + 1] = emissive[idx + 2] = 0;
        emissive[idx + 3] = 255;
        height[y * size + x] = 0.08;
      } else if (isViaPad) {
        // ENIG gold via pad
        albedo[idx] = clampByte(0.85);
        albedo[idx + 1] = clampByte(0.65);
        albedo[idx + 2] = clampByte(0.28);
        albedo[idx + 3] = 255;
        rough[idx] = rough[idx + 1] = rough[idx + 2] = clampByte(0.2);
        rough[idx + 3] = 255;
        metal[idx] = metal[idx + 1] = metal[idx + 2] = clampByte(0.95);
        metal[idx + 3] = 255;
        emissive[idx] = emissive[idx + 1] = emissive[idx + 2] = 0;
        emissive[idx + 3] = 255;
        height[y * size + x] = 0.86;
      } else if (isTrace) {
        // Raised burnished copper trace under carbon mask
        albedo[idx] = clampByte(maskRgb[0] + 0.22);
        albedo[idx + 1] = clampByte(maskRgb[1] + 0.14);
        albedo[idx + 2] = clampByte(maskRgb[2] + 0.06);
        albedo[idx + 3] = 255;
        rough[idx] = rough[idx + 1] = rough[idx + 2] = clampByte(0.25);
        rough[idx + 3] = 255;
        metal[idx] = metal[idx + 1] = metal[idx + 2] = clampByte(0.76);
        metal[idx + 3] = 255;
        if (isActiveBus) {
          emissive[idx] = clampByte(0.18);
          emissive[idx + 1] = clampByte(0.36);
          emissive[idx + 2] = clampByte(0.1);
        } else {
          emissive[idx] = emissive[idx + 1] = emissive[idx + 2] = 0;
        }
        emissive[idx + 3] = 255;
        height[y * size + x] = 0.72;
      } else {
        const weave = valueNoisePeriodic(u * 32, v * 32, 4, seed + 19) * 0.025;
        albedo[idx] = clampByte(maskRgb[0] + weave);
        albedo[idx + 1] = clampByte(maskRgb[1] + weave);
        albedo[idx + 2] = clampByte(maskRgb[2] + weave);
        albedo[idx + 3] = 255;
        rough[idx] = rough[idx + 1] = rough[idx + 2] = clampByte(0.44);
        rough[idx + 3] = 255;
        metal[idx] = metal[idx + 1] = metal[idx + 2] = clampByte(0.16);
        metal[idx + 3] = 255;
        emissive[idx] = emissive[idx + 1] = emissive[idx + 2] = 0;
        emissive[idx + 3] = 255;
        height[y * size + x] = 0.42 + weave;
      }
    }
  }

  return finalizePbrStack(
    `copper-pcb-${maskTone}`,
    size,
    albedo,
    height,
    rough,
    { normalStrength: 0.6, ...options },
    metal,
    emissive,
  );
}

/**
 * Brushed Titanium, Anodized Obsidian, Fluted Copper-Bronze & Champagne Gold PBR.
 */
export function createBrushedMetalPbr(
  options: PbrGeneratorOptions & { readonly preset?: BrushedMetalPreset; readonly flutedRibs?: number } = {},
): PbrTextureStack {
  const size = options.size ?? 256;
  const seed = options.seed ?? 303;
  const preset = options.preset ?? "brushed-titanium";
  const flutedRibs = options.flutedRibs ?? (preset === "fluted-bronze" ? 20 : 0);

  const palettes: Record<
    BrushedMetalPreset,
    { base: readonly [number, number, number]; metal: number; roughBase: number }
  > = {
    "fluted-bronze": { base: [0.76, 0.46, 0.24], metal: 0.94, roughBase: 0.26 },
    "champagne-gold": { base: [0.84, 0.72, 0.48], metal: 0.95, roughBase: 0.22 },
    "brushed-titanium": { base: [0.64, 0.68, 0.73], metal: 0.92, roughBase: 0.26 },
    "anodized-obsidian": { base: [0.16, 0.19, 0.24], metal: 0.84, roughBase: 0.34 },
  };

  const cfg = palettes[preset];
  const albedo = createRgbaBuffer(size);
  const rough = createRgbaBuffer(size);
  const metal = createRgbaBuffer(size);
  const height = new Float32Array(size * size);

  for (let y = 0; y < size; y++) {
    const v = y / size;
    for (let x = 0; x < size; x++) {
      const u = x / size;
      const streak = fbmPeriodic(u * 12, v * 0.35, 6, 3, seed, 0.52);
      const fine = valueNoisePeriodic(u * 40, v * 1.5, 4, seed + 41);
      const flute = flutedRibs > 0 ? 0.5 + 0.5 * Math.cos(u * flutedRibs * Math.PI * 2) : 0.5;
      const shade = 0.87 + streak * 0.16 + (flute - 0.5) * 0.14;

      const idx = (y * size + x) * 4;
      albedo[idx] = clampByte(cfg.base[0] * shade);
      albedo[idx + 1] = clampByte(cfg.base[1] * shade);
      albedo[idx + 2] = clampByte(cfg.base[2] * shade);
      albedo[idx + 3] = 255;

      const rb = clampByte(clamp01(cfg.roughBase + (streak - 0.5) * 0.12 + (fine - 0.5) * 0.06));
      rough[idx] = rough[idx + 1] = rough[idx + 2] = rb;
      rough[idx + 3] = 255;

      const mb = clampByte(clamp01(cfg.metal));
      metal[idx] = metal[idx + 1] = metal[idx + 2] = mb;
      metal[idx + 3] = 255;

      height[y * size + x] = clamp01(0.45 + flute * 0.38 + (streak - 0.5) * 0.14);
    }
  }

  return finalizePbrStack(
    `brushed-metal-${preset}`,
    size,
    albedo,
    height,
    rough,
    { normalStrength: 0.56, ...options },
    metal,
  );
}

/**
 * Twill Carbon Composite PBR for Switch Shrouds & Pod Chassis.
 */
export function createForgedCarbonPbr(
  options: PbrGeneratorOptions & { readonly pattern?: "twill" | "forged" } = {},
): PbrTextureStack {
  const size = options.size ?? 256;
  const seed = options.seed ?? 505;
  const albedo = createRgbaBuffer(size);
  const rough = createRgbaBuffer(size);
  const metal = createRgbaBuffer(size);
  const height = new Float32Array(size * size);

  for (let y = 0; y < size; y++) {
    const v = y / size;
    for (let x = 0; x < size; x++) {
      const u = x / size;
      const tx = Math.floor(u * 40);
      const ty = Math.floor(v * 40);
      const diag = (tx + ty) % 4 < 2;
      const fx = (u * 40) % 1;
      const fy = (v * 40) % 1;
      const crown = diag ? Math.sin(fx * Math.PI) : Math.sin(fy * Math.PI);
      const noise = valueNoisePeriodic(u * 12, v * 12, 4, seed) * 0.06;
      const sheen = (diag ? 0.36 : 0.72) * (0.65 + 0.35 * crown) + noise;

      const idx = (y * size + x) * 4;
      const lum = lerp(0.08, 0.24, clamp01(sheen));
      albedo[idx] = clampByte(lum);
      albedo[idx + 1] = clampByte(lum * 1.04);
      albedo[idx + 2] = clampByte(lum * 1.1);
      albedo[idx + 3] = 255;

      const rb = clampByte(lerp(0.18, 0.42, 1 - clamp01(sheen)));
      rough[idx] = rough[idx + 1] = rough[idx + 2] = rb;
      rough[idx + 3] = 255;

      const mb = clampByte(0.28 + clamp01(sheen) * 0.32);
      metal[idx] = metal[idx + 1] = metal[idx + 2] = mb;
      metal[idx + 3] = 255;

      height[y * size + x] = clamp01(0.35 + crown * 0.5);
    }
  }

  return finalizePbrStack(
    "forged-carbon-twill",
    size,
    albedo,
    height,
    rough,
    { normalStrength: 0.55, ...options },
    metal,
  );
}

/**
 * Precision Optical Lab Breadboard Plinth PBR (Anodized Steel + M6 Counterbored Grid).
 */
export function createOpticalBreadboardPbr(
  options: PbrGeneratorOptions & { readonly holesPerTile?: number } = {},
): PbrTextureStack {
  const size = options.size ?? 256;
  const seed = options.seed ?? 707;
  const holes = options.holesPerTile ?? 8;

  const albedo = createRgbaBuffer(size);
  const rough = createRgbaBuffer(size);
  const metal = createRgbaBuffer(size);
  const height = new Float32Array(size * size);

  for (let y = 0; y < size; y++) {
    const v = y / size;
    const lv = ((v * holes) % 1) - 0.5;
    for (let x = 0; x < size; x++) {
      const u = x / size;
      const lu = ((u * holes) % 1) - 0.5;
      const dist = Math.hypot(lu, lv);
      const brush = fbmPeriodic(u * 2, v * 12, 6, 3, seed, 0.5);
      const isHole = dist < 0.125;
      const isChamfer = !isHole && dist < 0.18;

      const idx = (y * size + x) * 4;
      if (isHole) {
        albedo[idx] = clampByte(0.03);
        albedo[idx + 1] = clampByte(0.035);
        albedo[idx + 2] = clampByte(0.045);
        albedo[idx + 3] = 255;
        rough[idx] = rough[idx + 1] = rough[idx + 2] = clampByte(0.84);
        rough[idx + 3] = 255;
        metal[idx] = metal[idx + 1] = metal[idx + 2] = clampByte(0.22);
        metal[idx + 3] = 255;
        height[y * size + x] = 0.06;
      } else if (isChamfer) {
        albedo[idx] = clampByte(0.56);
        albedo[idx + 1] = clampByte(0.6);
        albedo[idx + 2] = clampByte(0.66);
        albedo[idx + 3] = 255;
        rough[idx] = rough[idx + 1] = rough[idx + 2] = clampByte(0.22);
        rough[idx + 3] = 255;
        metal[idx] = metal[idx + 1] = metal[idx + 2] = clampByte(0.94);
        metal[idx + 3] = 255;
        height[y * size + x] = 0.35 + ((dist - 0.125) / 0.055) * 0.45;
      } else {
        const tone = 0.11 + brush * 0.04;
        albedo[idx] = clampByte(tone);
        albedo[idx + 1] = clampByte(tone * 1.05);
        albedo[idx + 2] = clampByte(tone * 1.14);
        albedo[idx + 3] = 255;
        rough[idx] = rough[idx + 1] = rough[idx + 2] = clampByte(0.35 + brush * 0.1);
        rough[idx + 3] = 255;
        metal[idx] = metal[idx + 1] = metal[idx + 2] = clampByte(0.8);
        metal[idx + 3] = 255;
        height[y * size + x] = 0.82 + (brush - 0.5) * 0.04;
      }
    }
  }

  return finalizePbrStack(
    "optical-breadboard",
    size,
    albedo,
    height,
    rough,
    { normalStrength: 0.6, ...options },
    metal,
  );
}
