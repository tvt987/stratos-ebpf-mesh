import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "./",
  plugins: [react()],
  build: {
    target: "es2022",
    outDir: "dist",
    sourcemap: false,
    chunkSizeWarningLimit: 700,
    modulePreload: {
      resolveDependencies(_filename, deps) {
        return deps.filter(
          (dep) =>
            !dep.includes("ProjectDocsDrawer") &&
            !dep.includes("workbench-deep") &&
            !dep.includes("postprocessing") &&
            !dep.includes("three-postprocessing"),
        );
      },
    },
    rollupOptions: {
      output: {
        manualChunks(id) {
          const n = id.split("\\").join("/");
          if (
            n.includes("vite/preload-helper") ||
            n.includes("/node_modules/react/") ||
            n.includes("/node_modules/react-dom/") ||
            n.includes("/node_modules/scheduler/")
          ) {
            return "react";
          }
          if (n.includes("/src/engines/datapathEngine")) {
            return "core-engine";
          }
          if (
            n.includes("/node_modules/three/examples/jsm/postprocessing/") ||
            n.includes("/node_modules/three/examples/jsm/shaders/")
          ) {
            return "three-postprocessing";
          }
          if (n.includes("/node_modules/three/")) {
            return "three";
          }
          if (
            n.includes("/src/graphics/") ||
            n.includes("/src/components/KernelPipeline3D") ||
            n.includes("/src/engines/kernelActivityDirector") ||
            n.includes("/src/engines/ebpfGuidedTour") ||
            n.includes("/src/engines/ebpfAudioFoley")
          ) {
            return "graphics-aaa";
          }
          if (
            n.includes("/src/components/DeepWorkbench") ||
            n.includes("/src/components/LatencyWaterfallChart") ||
            n.includes("/src/components/VerifierLab") ||
            n.includes("/src/components/PolicyAndExportPanel") ||
            n.includes("/src/components/FlamegraphChart") ||
            n.includes("/src/components/TetragonGuardLab") ||
            n.includes("/src/components/MaglevWireGuardLab") ||
            n.includes("/src/engines/ebpfEngine") ||
            n.includes("/src/engines/maglevEngine")
          ) {
            return "workbench-deep";
          }
          return undefined;
        },
      },
    },
  },
});
