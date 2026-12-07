# 04 // Ma Trận Kỹ Năng Kỹ Thuật Thực Chiến (Engineering Skills Matrix)

> Bản đối chiếu năng lực cấp **Solution Architect / Principal Full-Stack & Systems Engineer** của Trương Văn Tình được minh chứng trực tiếp bằng mã nguồn, thuật toán, tài liệu ADR và bộ kiểm thử tự động trong `stratos-ebpf-mesh`.

---

## 1. Kiến Trúc Hệ Thống & Linux Kernel Networking (Systems Architecture)

| Nhóm kỹ năng / Competency | Minh chứng trực tiếp trong dự án | Giá trị thực tế mang lại |
| --- | --- | --- |
| **Linux eBPF / XDP / Sockmap Datapath Modeling** | `services/ebpf-kernel-python/app/ebpf_engine.py`, `src/engines/datapathEngine.ts`, `docs/ADR-001` | Mô hình hóa chính xác chênh lệch `O(1)` `BPF_MAP_TYPE_SOCKHASH` (`0.18 ms` P99, `2` buffer copies, `0` TCP hops) so với `O(N)` `iptables` + Envoy (`2.41 ms` P99, `6` copies, `8` context switches) và chặn `XDP_DROP` trước cấp phát `sk_buff` (`14 ns/pkt`) |
| **Runtime Kernel Security & Zero-Trust Policy** | `evaluateTetragonSyscall`, `runTetragonAuditSuite`, `generateTetragonTracingPolicyYaml`, `docs/ADR-002` | Thiết kế kiểm soát đồng bộ Ring-0 qua `kprobe` + `LSM` (`bpf_send_signal(SIGKILL)` trong `0.35–0.51 us`), bộ so khớp IPv4 CIDR bitmask chính xác tới `/32`, ánh xạ MITRE ATT&CK (`T1611`, `T1003.008`, `T1552.007`, `T1055.008`) và xuất `cilium.io/v1alpha1` YAML |
| **Distributed Consistent Hashing & Kernel Crypto** | `src/engines/maglevEngine.ts`, `buildMaglevLookupTable`, `docs/ADR-003` | Triển khai chính xác thuật toán **Google Maglev (NSDI 2016 Algorithm 1)** với FNV-1a 32-bit avalanche trên 5 kích thước bảng nguyên tố (`251..4093`), bảo toàn chênh lệch slot `<= 1` (`0.08%` skew) và giảm `7.88x–11.57x` TCP RST khi drain pod; mô hình hóa `cilium_wg0` `ChaCha20-Poly1305` (`1500B` vs `9000B` MTU) |
| **Static Program Analysis (eBPF Verifier)** | `verifyEbpfProgram` trong `ebpfEngine.ts` & `ebpf_engine.py`, `VerifierLab.tsx` | Xây dựng bộ phân tích tĩnh kiểm tra giới hạn ngăn xếp `512B`, theo dõi trạng thái thanh ghi `R0..R10`, bắt lỗi giải tham chiếu `NULL`, truy cập vượt biên `data_end`, vòng lặp vô hạn vi phạm DAG và kiểm soát danh sách `BPF_FUNC_*` |
| **Cross-Language Bit-for-Bit Parity Design** | `tests/golden_vectors.json` (26 locked vectors), `test_golden_vectors_parity.py`, `goldenVectorsParity.test.ts` | Thiết kế hợp đồng toán học chuẩn giữa Python 3.12 FastAPI và TypeScript browser twin — giúp ứng dụng chạy không cần backend vẫn giữ kết quả chính xác tới từng chữ số thập phân |
| **Architecture Decision Records & API Contracts** | `docs/ADR-001..003`, `openapi/openapi.yaml` (OpenAPI 3.1.0), `docker-compose.yml` | Ghi chép minh bạch bối cảnh, đánh đổi kỹ thuật (trade-offs), điều kiện nhân Linux (`>= 5.15 / 6.8+`) và hợp đồng 12 REST API endpoints sẵn sàng tích hợp CI/CD |

---

## 2. Toán Học, Đồ Họa 3D & Shaders (3D Graphics, GLSL & Math Engineering)

- **Lập trình GLSL thuần (5 Custom Fragment & Vertex Shaders):** Xây dựng `PacketStreamBusGLSL`, `AirlockGateShockwaveGLSL` (lưới lục giác + sóng xung kích hàm mũ `exp`), `SectionCutawayGLSL` (cắt mặt phẳng `dot(vWorldPos, uClipPlane.xyz)` có viền lá đồng), `BpfRingBufPlasmaGLSL` (radar cực `atan`) và `KernelChamberBackdropGLSL` trong `src/graphics/ebpfShaders.ts`.
- **Sinh vật liệu PBR thuần toán học (Zero External Assets):** Thiết kế `proceduralPbrFoundry.ts` với hàm băm tuần hoàn `hash2DPeriodic` và nhiễu `fbmPeriodic` để tổng hợp `29` GPU textures (albedo, normal với `normalStrength <= 0.65`, roughness, metalness, emissive) cùng `applyWorldBoxUvs` chống méo UV.
- **Chiếu sáng dựa trên ảnh môi trường (Procedural PMREM IBL):** Dựng 3 studio box ánh sáng (`ObsidianLabPMREM`, `ClinicalDaylightPMREM`, `ThermalAlertPMREM`) bằng `THREE.PMREMGenerator` không cần tải tệp HDRI nặng từ CDN.
- **Thiết kế hình học & Hoạt cảnh Living World 3D (`livingKernelActors.ts` + `kernelActivityDirector.ts`):**
  - Thiết kế cơ khí robot phần cứng thuần bối cảnh kernel (`XdpOpticalTurretAlpha/Beta`: khớp gimbal `yawGroup -> pitchGroup -> recoilGroup` bám mục tiêu 3D theo thời gian thực + tia laser đánh chặn vector quaternion, `EbpfVerifierScannerHead` 2 trục X/Z và đoàn xe thoi `AfXdpDmaShuttles` 4 lớp `InstancedMesh` bám bảng tra quỹ đạo đường cong), kết hợp nội suy giảm chấn hàm mũ bất biến tần số quét (`dampFactor(speed, dt) = 1 - exp(-speed * dt)`) để mượt đồng nhất giữa màn hình `60Hz` và `120Hz`.
  - Chiếu tọa độ không gian 3D sang màn hình 2D (`projectWorldToViewport`) kèm chống tràn mép viewport trong `HoverCalloutManager`.
  - Tối ưu vẽ hàng loạt bằng `THREE.InstancedMesh` cho các tấm tản nhiệt, bu-lông, SMD, khung Ethernet cyan (`24–36`), mảnh SYN-Flood đỏ (`34–54`) và chevron AF_XDP (`18`).

---

## 3. Kỹ Thuật Tối Ưu Hiệu Năng & UI/UX Chống Lag (Performance & Frontend Engineering)

- **Thích ứng đa tầng GPU (SwiftShader vs Integrated GPU vs Discrete GPU):** Phân luồng phần cứng runtime trong `StudioStageRuntime` (`detectRenderTier`), kết hợp `WebGL2 fenceSync` không chặn, giãn nhịp khung `145 ms` trên SwiftShader, hạ bậc `hwDprScale` động khi GPU thật quá tải và `0 PointLight` + `shadowMap.autoUpdate = false`.
- **Kiểm soát chặt chẽ ngân sách tải trang (`<= 4` T=0 Chunks):** Tách lõi tính toán nhẹ (`datapathEngine.ts`) ra khỏi các mô-đun nặng (`DeepWorkbench` dùng `IntersectionObserver` sentinel, `ProjectDocsDrawer` dùng `React.lazy` on-demand) và cấu hình `manualChunks` an toàn đường dẫn Windows trong `vite.config.ts`.
- **Giải phóng tài nguyên GPU triệt để (`DisposableRegistry`):** Theo dõi tập trung toàn bộ geometry, material, texture, `CanvasTexture` và `WebGLRenderTarget`, kiểm thử hồi quy P0 chống rò rỉ VRAM trong `studioMotion.test.ts`.
- **Tạm dừng WebGL nền chuẩn sự kiện (`tvt:pause-bg-webgl`):** Giảm tải GPU về `0%` ngay khi người dùng mở cửa sổ tài liệu, ẩn tab hoặc cuộn qua khỏi khung 3D; giữ cuộn chuột tự nhiên (chỉ zoom 3D khi giữ `Ctrl`/`Alt`/`Cmd`); loại bỏ hoàn toàn `backdrop-filter` để không gây tụt khung hình compositor.
- **Trình đọc tài liệu React JSX thuần & Song ngữ EN/VI:** Xây dựng trình phân tích Markdown không phụ thuộc thư viện ngoài (`ProjectDocsDrawer.tsx`) hỗ trợ tiêu đề, bảng GFM, khối mã, danh sách, liên kết an toàn, mục lục nhảy nhanh (`Quick Section Jump`), sao chép Markdown, và đồng bộ 100% khóa song ngữ `EN / VI` tại `i18n.ts`.

---

## 4. Bảo Mật, Kiểm Thử Tự Động & CI/CD (Security, Testing & DevOps Rigor)

| Lớp bảo chứng / Quality Gate | Công cụ & Phạm vi | Chuẩn vượt qua |
| --- | --- | --- |
| **Backend Unit & API Tests** | `pytest` + `httpx` (`services/ebpf-kernel-python/tests/`) | `56` tests mô hình + `15` hàm parity khóa `26` golden vectors (`100%` pass) |
| **Frontend Physics, Parity & Security Tests** | `Vitest` (`web/stratos-console/src/**/*.test.ts`) | `106+` tests bao phủ vật lý mạng, parity `PY == TS`, Living World director, disposal P0, Strict OWASP CSP, Zero-SAST, Zero-CDN, Zero-Emoji và Docs Dossier |
| **Type-Safety & Production Bundle** | `tsc --noEmit && vite build` | `0` lỗi TypeScript (`strict: true`), `<= 4` eager chunks tại T=0 |
| **Visual & Responsive Browser QA** | Playwright Chromium SwiftShader (`1440x900` & `390x844`) | `0` console/page errors, `0px` tràn ngang desktop & mobile, mở Docs Drawer & chuyển trọn `4/4` tabs |
| **CI/CD Automation** | `.github/workflows/ci-and-deploy.yml` | Chạy `test-backend` (Python 3.12) -> `build-frontend` (Node 22, `npm ci`, `npm test`, `npm run build`, SPA `404.html`) -> triển khai GitHub Pages tự động |
