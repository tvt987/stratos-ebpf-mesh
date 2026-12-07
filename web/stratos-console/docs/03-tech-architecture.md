# 03 // Công Nghệ Bên Trong & Kiến Trúc Hệ Thống (Tech Stack & Architecture)

> Toàn bộ thông số công nghệ, cấu trúc mô-đun song sinh Python/TypeScript, đường ống đồ họa Three.js 60 FPS chống lag (SwiftShader + Real-GPU), bảo mật OWASP CSP và kỷ luật phân tách chunk của **STRATOS eBPF MESH v3.0**.

---

## 1. Ngăn Xếp Công Nghệ Chính Xác (Verified Technology Stack)

### Frontend Console (`web/stratos-console/package.json`)
| Thành phần / Package | Phiên bản thực tế | Vai trò kiến trúc |
| --- | --- | --- |
| `react` / `react-dom` | `^18.3.1` | Giao diện khai báo, `React.lazy` + `Suspense`, `createPortal` cho Docs Drawer |
| `three` / `@types/three` | `^0.169.0` | Động cơ WebGL2 3D phần cứng NIC-to-Pod, InstancedMesh, 5 GLSL shaders & PMREM IBL |
| `typescript` | `^5.6.3` | Kiểu tĩnh nghiêm ngặt (`strict: true`, `noUnusedLocals`, `noUnusedParameters`, target `ES2022`) |
| `vite` / `@vitejs/plugin-react` | `^5.4.11` / `^4.3.3` | Đóng gói `base: "./"`, tách chunk thủ công an toàn Windows (`manualChunks`), import `?raw` |
| `vitest` | `^2.1.5` | Bộ kiểm thử tự động Node/TS cho vật lý mạng, golden parity, Living World, CSP & Docs |

### Backend Kernel Physics API (`services/ebpf-kernel-python/requirements.txt`)
| Thành phần / Package | Phiên bản thực tế | Vai trò kiến trúc |
| --- | --- | --- |
| `Python` (`python:3.12-slim`) | `3.12` | Môi trường thực thi backend tốc độ cao, `Dockerfile` có sẵn `HEALTHCHECK` |
| `fastapi` | `>=0.115.0,<1.0.0` | Dịch vụ REST API OpenAPI 3.1.0 (`openapi/openapi.yaml`) gồm 12 endpoint |
| `uvicorn[standard]` | `>=0.30.0,<1.0.0` | Máy chủ ASGI hiệu năng cao chạy cổng `8080` |
| `pydantic` | `>=2.9.0,<3.0.0` | Xác thực schema chặt chẽ cho mọi request/response mô hình nhân Linux |
| `pytest` / `httpx` | `>=8.3.0` / `>=0.27.0` | Bộ kiểm thử backend (`56` unit/API tests + `15` hàm parity khóa `26` golden vectors) |

---

## 2. Kiến Trúc Song Sinh Không Lệch Bit (Modular Dual-Engine Architecture)

Hệ thống tách biệt rõ tầng tính toán thuần (pure deterministic physics) khỏi tầng trình diễn và giao diện để đảm bảo không có cold-start trên GitHub Pages mà vẫn đồng bộ 100% với REST backend sản xuất:

```text
stratos-ebpf-mesh/
├── tests/golden_vectors.json                     # 26 vector chuẩn (schema 11G.2.0) khóa parity PY == TS
├── openapi/openapi.yaml                          # Đặc tả OpenAPI 3.1.0 (v3.0.0)
├── docs/                                         # ADR-001..003 + 01..04 Engineering Dossier
├── services/ebpf-kernel-python/
│   ├── app/ebpf_engine.py                        # Động cơ Sockmap, XDP, Verifier, Flamegraph, Tetragon, Maglev
│   └── app/main.py                               # 12 FastAPI REST endpoints (/health + 11 /api/v1/*)
└── web/stratos-console/src/
    ├── App.tsx                                   # Shell trên nếp gấp + Topbar + Right Control Rail
    ├── i18n.ts                                   # Từ điển EN/VI đồng nhất 100% khóa, 0 emoji
    ├── engines/
    │   ├── datapathEngine.ts                     # Lõi nhẹ nạp sớm: Sockmap, XDP DDoS, Cycle Budget, Token Bucket
    │   ├── maglevEngine.ts                       # Bản sao 1:1 Google Maglev FNV-1a & WireGuard AEAD
    │   ├── ebpfEngine.ts                         # Static Verifier, 99Hz Flamegraph, Tetragon Guard, YAML exporters
    │   └── kernelActivityDirector.ts             # Máy trạng thái 4 pha Living World (dt <= 0.05s, smoothstep)
    ├── graphics/
    │   ├── studioStageRuntime.ts                 # Vòng lặp WebGL2 thích ứng, SwiftShader fenceSync, pause-bg-webgl
    │   ├── livingKernelActors.ts                 # Dual XDP Turrets, Verifier Gantry Head, AF_XDP DMA Shuttles & Console
    │   ├── ebpfShaders.ts                        # 5 GLSL ShaderMaterials gắn nhãn userData.tvtCustomShader
    │   ├── proceduralPbrFoundry.ts               # 7 bộ PBR procedural (29 GPU textures, fBm tuần hoàn, normal <= 0.65)
    │   ├── proceduralPmrem.ts                    # 3 môi trường PMREM IBL dựng sẵn (Obsidian / Noon / Dusk)
    │   └── spatialToolsOverlay.ts                # Chiếu tọa độ 3D -> 2D HoverCalloutManager (không rác nhãn tĩnh)
    └── components/
        ├── KernelPipeline3D.tsx                  # Sân khấu phần cứng 400GbE 3D (chunk: graphics-aaa)
        ├── DeepWorkbench.tsx                     # 5 phòng lab chuyên sâu trì hoãn nạp (chunk: workbench-deep)
        └── ProjectDocsDrawer.tsx                 # Trình đọc 4 tài liệu Markdown bằng React JSX thuần (lazy chunk)
```

### Danh mục 12 FastAPI REST Endpoints (`services/ebpf-kernel-python/app/main.py`)
- `GET /health` — Kiểm tra trạng thái & phiên bản mô hình `linux-6.8-ebpf-xdp-sockmap-tetragon-maglev`.
- `POST /api/v1/mesh/compare` — So sánh độ trễ P50/P99, số lần sao chép bộ đệm, context switch và RAM `10–2,000` Pods.
- `POST /api/v1/mesh/maglev-encryption` — Bảng hoán vị Google Maglev nguyên tố vs `hash % N` và WireGuard vs Envoy mTLS.
- `POST /api/v1/xdp/simulate-ddos` — Mô phỏng lũ SYN-Flood, `CVE-2023-44487` HTTP/2 Rapid Reset, UDP Amplification qua 4 tầng (`xdp_native`, `tc_ebpf`, `iptables_raw`, `userspace_envoy`).
- `POST /api/v1/xdp/cycle-budget` — Phân tích chu kỳ CPU/gói theo xung nhịp Xeon GHz và trần wire-rate `10G–400G`.
- `POST /api/v1/xdp/token-bucket` — Bộ giới hạn tốc độ SYN Token Bucket ở tầng XDP & tính dung lượng slab `sk_buff` tiết kiệm (`GB/s`).
- `GET /api/v1/verifier/presets` & `POST /api/v1/verifier/check` — Bộ kiểm chứng tĩnh eBPF C (stack `<= 512B`, `NULL` guard, bounds `data_end`, DAG loop, helper allowlist).
- `POST /api/v1/profile/flamegraph` — Biểu đồ lửa CPU `99 Hz` (`10,000` samples) trên `BPF_MAP_TYPE_RINGBUF`.
- `GET /api/v1/tetragon/presets`, `POST /api/v1/tetragon/evaluate`, `POST /api/v1/tetragon/audit-suite` — Đánh giá từng syscall và bộ audit Zero-Trust 6 kịch bản.

---

## 3. Đồ Họa 3D Phần Cứng, 5 GLSL Shaders & 29 PBR Textures

1. **5 Custom GLSL Shaders (`src/graphics/ebpfShaders.ts`):**
   - `PacketStreamBusGLSL`: Luồng xung quang định hướng đổi màu theo chế độ (`0` acid-lime fastpath, `1` gold verify, `2` amethyst sidecar detour, `3` crimson SYN-flood) với hiệu ứng Fresnel.
   - `AirlockGateShockwaveGLSL`: Lưới lục giác (hex-lattice) phát sóng xung kích hướng tâm tại mặt lăng kính `XDP_DROP` khi mảnh tấn công va chạm.
   - `SectionCutawayGLSL`: Mặt cắt kiến trúc `uClipPlane` soi lát cắt đồng nhiều lớp bên trong hầm `iptables + Envoy`.
   - `BpfRingBufPlasmaGLSL`: Đĩa radar trạng thái khóa không khóa (lock-free) của `BPF_MAP_TYPE_RINGBUF` & `SOCKHASH`.
   - `KernelChamberBackdropGLSL`: Vòm phòng lab kiến trúc chuyển sắc mượt giữa `Obsidian`, `Noon` và `Dusk`, loại bỏ nền đen chết.
2. **7 Procedural PBR Texture Stacks (`proceduralPbrFoundry.ts`):** Sinh hoàn toàn bằng toán học (nhiễu fBm tuần hoàn không đường nối, không tải ảnh ngoài) gồm `copperPcbPbr`, `titaniumPbr`, `obsidianMetalPbr`, `copperBronzePbr`, `goldPbr`, `carbonPbr`, `breadboardPbr` — tổng cộng `29` GPU textures với giới hạn `normalStrength <= 0.65` tránh nhiễu hạt.
3. **3 Pre-Baked PMREM IBL Rigs (`proceduralPmrem.ts`):** `ObsidianLabPMREM`, `ClinicalDaylightPMREM`, `ThermalAlertPMREM` kiểm tra dirty-check trước khi gán `scene.environment`, không dựng lại cubemap mỗi khung hình.

---

## 4. Chiến Lược 60 FPS Chống Lag (SwiftShader & Real-GPU Adaptive Runtime)

Lớp `StudioStageRuntime` (`src/graphics/studioStageRuntime.ts`) thực thi đầy đủ kỷ luật hiệu năng cấp production cho cả máy GPU rời, laptop GPU tích hợp và trình duyệt headless SwiftShader:

- **Tuyệt đối 0 `PointLight` (Zero PointLights Discipline):** Toàn cảnh chỉ sử dụng `1` `DirectionalLight` chính đổ bóng (`castShadow = true`, bản đồ bóng `512x512` trên SwiftShader / `2048x2048` trên GPU thật), `1` `DirectionalLight` tạo viền ấm (rim) và `1` `HemisphereLight`. Bắt buộc `shadowMap.autoUpdate = false` và chỉ cập nhật bóng khi camera/preset đổi (`invalidateShadows()`).
- **Tự động nhận diện năng lực GPU (`detectRenderTier`):**
  - Nhánh `balanced-swiftshader` (phát hiện `swiftshader|llvmpipe|softpipe|swrast`): khóa `maxDpr = 1.0`, đệm nhịp khung `145 ms` qua `setTimeout` để nhường main thread, đồng bộ không chặn bằng `WebGL2` `fenceSync` / `clientWaitSync`, giảm số lượng instanced shuttles (`24`) và attack shards (`34`).
  - Nhánh `high-gpu`: giới hạn DPR thông minh (`1.25x` trên Intel UHD/Iris/Radeon tích hợp, `1.5x` trên GPU rời) và tự hạ bậc `hwDprScale` (`0.85 -> 0.72`) nếu phát hiện `6` khung chậm liên tiếp (`> 24 ms`).
- **Tối ưu vòng lặp zero-allocation & 0% GPU nền:**
  - Dùng `StageScratchPool` tái sử dụng `Vector3`/`Matrix4`/`Raycaster`, kẹp `dt <= 0.05s`, bỏ qua `3` khung biên dịch shader đầu tiên (`frameCounter > 3`) khỏi EMA FPS để telemetry chính xác.
  - `preserveDrawingBuffer: false`, tạm dừng tức thì khi khuất viewport (`IntersectionObserver`), ẩn tab (`document.hidden`), đang cuộn trang (`220 ms` scroll burst), hoặc khi nhận sự kiện **`tvt:pause-bg-webgl`** từ `ProjectDocsDrawer` (0% GPU nền khi người dùng đọc tài liệu).
  - Bắt buộc `renderer.setSize(w, h, false)` + `DisposableRegistry` giải phóng 100% geometry, material, texture và PMREM target khi unmount.
- **Ngân sách tải khởi điểm `<= 4` Eager Chunks (`vite.config.ts`):**
  - T=0 chỉ nạp `4` chunk: `index`, `react`, `three`, `graphics-aaa`.
  - Toàn bộ `DeepWorkbench` (`workbench-deep`) chỉ tải khi người dùng cuộn qua sentinel hoặc bấm mở Lab.
  - Toàn bộ `ProjectDocsDrawer` cùng 4 tệp Markdown `?raw` chỉ tải động khi người dùng bấm nút **`DOCS & TECH`**.

---

## 5. Bảo Mật OWASP Strict CSP & Zero-SAST (Security Hardening)

- **Chính sách CSP nghiêm ngặt tại `index.html`:**
  ```http
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self';
  ```
- **Zero-CDN & Zero-SAST Guard tự động trong Vitest:** Không gọi bất kỳ font/script CDN bên ngoài nào; kiểm thử `ebpfEngine.test.ts` quét toàn bộ mã nguồn TypeScript đảm bảo tuyệt đối không dùng `eval`, `new Function`, tiêm HTML thô vào DOM, hay biểu tượng emoji. Trình đọc tài liệu `ProjectDocsDrawer.tsx` phân tích cú pháp Markdown hoàn toàn thành phần tử React JSX thuần và kiểm tra whitelist giao thức liên kết (`https://`, `http://`, `./`, `#`).
