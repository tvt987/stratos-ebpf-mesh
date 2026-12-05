import * as THREE from "three";

export type Vec3Tuple = readonly [number, number, number];

export interface ProjectedPoint2D {
  readonly x: number;
  readonly y: number;
  readonly visible: boolean;
  readonly behindCamera: boolean;
}

export function projectWorldToViewport(
  worldPos: Vec3Tuple,
  camera: THREE.Camera,
  viewportWidth: number,
  viewportHeight: number,
  scratch: THREE.Vector3,
  marginPx = 20,
): ProjectedPoint2D {
  scratch.set(worldPos[0], worldPos[1], worldPos[2]);
  scratch.project(camera);
  const behindCamera = scratch.z > 1 || scratch.z < -1;
  const x = (scratch.x * 0.5 + 0.5) * viewportWidth;
  const y = (-scratch.y * 0.5 + 0.5) * viewportHeight;
  const visible =
    !behindCamera &&
    x >= -marginPx &&
    x <= viewportWidth + marginPx &&
    y >= -marginPx &&
    y <= viewportHeight + marginPx;
  return { x, y, visible, behindCamera };
}

export interface CalloutAnchor {
  readonly id: string;
  readonly worldPos: Vec3Tuple;
  readonly title: string;
  readonly subtitle: string;
  readonly badge: string;
  readonly accent: "lime" | "crimson" | "cyan" | "violet" | "copper";
}

export interface ProjectedCalloutPin {
  readonly id: string;
  readonly anchorX: number;
  readonly anchorY: number;
  readonly cardX: number;
  readonly cardY: number;
  readonly title: string;
  readonly subtitle: string;
  readonly badge: string;
  readonly accent: CalloutAnchor["accent"];
}

export class HoverCalloutManager {
  private readonly scratch = new THREE.Vector3();

  public projectSingleHover(
    anchor: CalloutAnchor | null,
    camera: THREE.Camera,
    viewportWidth: number,
    viewportHeight: number,
  ): ProjectedCalloutPin | null {
    if (!anchor) return null;
    const proj = projectWorldToViewport(
      anchor.worldPos,
      camera,
      viewportWidth,
      viewportHeight,
      this.scratch,
    );
    if (!proj.visible) return null;

    const cardW = 228;
    const cardH = 56;
    const pad = 14;
    const cardX = Math.min(
      Math.max(proj.x + 16, pad),
      Math.max(pad, viewportWidth - cardW - pad),
    );
    const cardY = Math.min(
      Math.max(proj.y - cardH - 14, 52),
      Math.max(52, viewportHeight - cardH - 46),
    );

    return {
      id: anchor.id,
      anchorX: proj.x,
      anchorY: proj.y,
      cardX,
      cardY,
      title: anchor.title,
      subtitle: anchor.subtitle,
      badge: anchor.badge,
      accent: anchor.accent,
    };
  }
}
