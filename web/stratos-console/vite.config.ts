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
    rollupOptions: {
      output: {
        manualChunks(id) {
          const n = id.split("\\").join("/");
          if (
            n.includes("/node_modules/react/") ||
            n.includes("/node_modules/react-dom/") ||
            n.includes("/node_modules/scheduler/")
          ) {
            return "react";
          }
          if (n.includes("/node_modules/three/")) {
            return "three";
          }
          if (
            n.includes("/src/graphics/") ||
            n.includes("/src/components/KernelPipeline3D") ||
            n.includes("/src/engines/datapathEngine") ||
            n.includes("/src/engines/kernelActivityDirector")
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
