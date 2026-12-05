import * as THREE from "three";

export interface StudioPmremRig {
  readonly texture: THREE.Texture;
  applyToScene(scene: THREE.Scene, intensity?: number): void;
  dispose(): void;
}

interface EnvPanelSpec {
  readonly position: readonly [number, number, number];
  readonly lookAt: readonly [number, number, number];
  readonly size: readonly [number, number];
  readonly colorHex: string;
  readonly intensity: number;
}

function buildPmremFromStudioScene(
  pmrem: THREE.PMREMGenerator,
  zenithHex: string,
  horizonHex: string,
  groundHex: string,
  panels: readonly EnvPanelSpec[],
  sigma = 0.025,
): THREE.WebGLRenderTarget {
  const envScene = new THREE.Scene();
  const disposables: Array<{ dispose(): void }> = [];

  const domeGeo = new THREE.SphereGeometry(48, 28, 18);
  const domeMat = new THREE.ShaderMaterial({
    side: THREE.BackSide,
    depthWrite: false,
    uniforms: {
      uZenith: { value: new THREE.Color(zenithHex) },
      uHorizon: { value: new THREE.Color(horizonHex) },
      uGround: { value: new THREE.Color(groundHex) },
    },
    vertexShader: /* glsl */ `
      varying vec3 vWorldDir;
      void main() {
        vWorldDir = normalize(position);
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `,
    fragmentShader: /* glsl */ `
      uniform vec3 uZenith;
      uniform vec3 uHorizon;
      uniform vec3 uGround;
      varying vec3 vWorldDir;
      void main() {
        float h = vWorldDir.y;
        vec3 col = h >= 0.0
          ? mix(uHorizon, uZenith, pow(clamp(h, 0.0, 1.0), 0.55))
          : mix(uHorizon * 0.72, uGround, pow(clamp(-h, 0.0, 1.0), 0.45));
        gl_FragColor = vec4(col, 1.0);
      }
    `,
  });
  envScene.add(new THREE.Mesh(domeGeo, domeMat));
  disposables.push(domeGeo, domeMat);

  const planeGeo = new THREE.PlaneGeometry(1, 1);
  disposables.push(planeGeo);

  for (const spec of panels) {
    const col = new THREE.Color(spec.colorHex).multiplyScalar(spec.intensity);
    const panelMat = new THREE.MeshBasicMaterial({
      color: col,
      side: THREE.DoubleSide,
      toneMapped: false,
    });
    const mesh = new THREE.Mesh(planeGeo, panelMat);
    mesh.position.set(spec.position[0], spec.position[1], spec.position[2]);
    mesh.scale.set(spec.size[0], spec.size[1], 1);
    mesh.lookAt(spec.lookAt[0], spec.lookAt[1], spec.lookAt[2]);
    envScene.add(mesh);
    disposables.push(panelMat);
  }

  const target = pmrem.fromScene(envScene, sigma);
  for (const item of disposables) {
    item.dispose();
  }
  return target;
}

class SinglePresetPMREM implements StudioPmremRig {
  private readonly target: THREE.WebGLRenderTarget;
  private readonly defaultIntensity: number;
  private isDisposed = false;

  public constructor(target: THREE.WebGLRenderTarget, defaultIntensity: number) {
    this.target = target;
    this.defaultIntensity = defaultIntensity;
  }

  public get texture(): THREE.Texture {
    return this.target.texture;
  }

  public applyToScene(scene: THREE.Scene, intensity = this.defaultIntensity): void {
    if (this.isDisposed) return;
    if (scene.environment !== this.target.texture) {
      scene.environment = this.target.texture;
    }
    scene.environmentIntensity = intensity;
  }

  public dispose(): void {
    if (this.isDisposed) return;
    this.isDisposed = true;
    this.target.dispose();
  }
}

/**
 * Matte Carbon-PCB / Silicon Kernel Hardware Lab PMREM (DARK #1 Palette).
 * Cool linear laboratory overhead LEDs + acid-lime/cyan optical rim + warm copper bounce.
 */
export class ObsidianLabPMREM extends SinglePresetPMREM {
  public constructor(renderer: THREE.WebGLRenderer) {
    const pmrem = new THREE.PMREMGenerator(renderer);
    const target = buildPmremFromStudioScene(
      pmrem,
      "#070c14",
      "#111b2a",
      "#05080d",
      [
        { position: [-7, 22, 3], lookAt: [-7, 0, 0], size: [4.2, 26], colorHex: "#dff6ff", intensity: 4.8 },
        { position: [7, 22, 3], lookAt: [7, 0, 0], size: [4.2, 26], colorHex: "#c9f5e6", intensity: 4.4 },
        { position: [-20, 7, -10], lookAt: [0, 1.5, 0], size: [18, 4.5], colorHex: "#84cc16", intensity: 2.3 },
        { position: [20, 7, 12], lookAt: [0, 1.5, 0], size: [16, 4.5], colorHex: "#f59e0b", intensity: 2.4 },
        { position: [0, 10, 22], lookAt: [0, 1, 0], size: [22, 6], colorHex: "#cbd5e1", intensity: 1.9 },
      ],
      0.022,
    );
    pmrem.dispose();
    super(target, 1.05);
  }
}

/**
 * Crisp D65 Cleanroom Hardware Inspection PMREM (Inspection Noon Lighting Preset).
 */
export class ClinicalDaylightPMREM extends SinglePresetPMREM {
  public constructor(renderer: THREE.WebGLRenderer) {
    const pmrem = new THREE.PMREMGenerator(renderer);
    const target = buildPmremFromStudioScene(
      pmrem,
      "#b7c9df",
      "#dce6f2",
      "#8b95a3",
      [
        { position: [0, 24, 2], lookAt: [0, 0, 0], size: [30, 26], colorHex: "#ffffff", intensity: 3.6 },
        { position: [22, 12, 10], lookAt: [0, 2, 0], size: [18, 12], colorHex: "#f4f9ff", intensity: 3.1 },
        { position: [-22, 11, -8], lookAt: [0, 2, 0], size: [16, 10], colorHex: "#d6e9ff", intensity: 2.2 },
        { position: [0, 8, 22], lookAt: [0, 1, 0], size: [24, 9], colorHex: "#fff7ea", intensity: 2.1 },
      ],
      0.036,
    );
    pmrem.dispose();
    super(target, 1.15);
  }
}

/**
 * Dramatic Ruby-Amber Thermal DDoS Alert PMREM (Alert Dusk Lighting Preset).
 */
export class ThermalAlertPMREM extends SinglePresetPMREM {
  public constructor(renderer: THREE.WebGLRenderer) {
    const pmrem = new THREE.PMREMGenerator(renderer);
    const target = buildPmremFromStudioScene(
      pmrem,
      "#13070e",
      "#2a1019",
      "#0a0508",
      [
        { position: [-16, 14, 10], lookAt: [0, 0, 0], size: [16, 10], colorHex: "#fb7185", intensity: 3.8 },
        { position: [16, 16, -8], lookAt: [0, 0, 0], size: [16, 8], colorHex: "#f59e0b", intensity: 3.4 },
        { position: [0, 22, 4], lookAt: [0, 0, 0], size: [12, 22], colorHex: "#a3e635", intensity: 2.2 },
      ],
      0.024,
    );
    pmrem.dispose();
    super(target, 1.0);
  }
}
