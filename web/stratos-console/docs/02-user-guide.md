# 02 // Hướng Dẫn Sử Dụng Tương Tác (Interactive User Guide)

> Hướng dẫn thao tác từng bước trên giao diện **STRATOS eBPF MESH Console** (song ngữ `EN / VI`), điều khiển sân khấu phần cứng 3D `400GbE`, điều phối 4 pha Living World, kích hoạt 5 mô-đun Deep Kernel Workbench và chạy kiểm chứng local qua FastAPI / Docker.

---

## 1. Bố Cục Màn Hình Chính & Thanh Tiêu Đề (Studio Topbar & Layout)

Khi mở ứng dụng, toàn bộ sân khấu phần cứng 3D và thanh điều khiển thông số đều nằm gọn trên màn hình đầu tiên (`above-the-fold`, không tràn ngang ở cả Desktop `1440x900` lẫn Mobile `390x844`):

- **Thanh tiêu đề (`studio-topbar`):**
  - Bên trái: Tên hệ thống `STRATOS EBPF MESH` cùng nhãn phân hệ kernel.
  - Bên phải: Chip trạng thái datapath (`eBPF SOCKMAP` màu xanh chanh hoặc `ISTIO SIDECAR` màu tím), chip trạng thái lũ DDoS (`SYN FLOOD 25M` hoặc `INGRESS NOMINAL`), huy hiệu đồng bộ `PY==TS PARITY`, nút chuyển ngôn ngữ **`EN | VI`** (tự lưu vào `localStorage` khóa `stratos_locale`), nút mở tài liệu **`DOCS & TECH` / `TÀI LIỆU`** và nút **`?`** mở bảng phím tắt nhanh.
- **Cột trái (Sân khấu 3D `KernelPipeline3D`):** Hiển thị toàn cảnh card mạng `400GbE QSFP-DD`, cặp tháp quang đánh chặn `XDP_DROP`, khiên lăng kính lục bảo, đầu quét `eBPF Verifier` di động, xe thoi `AF_XDP DMA`, cầu đồng `eBPF Sockmap`, hầm `iptables + Envoy`, tủ K8s Pod Socket Rack và trạm kiểm chứng eBPF.
- **Cột phải (`hero-control-rail`):** 4 ô KPI trực tiếp (`Active P99`, `Cluster RAM Saved`, `Packet Drop Cost`, `Pod CPU Under Flood`) cùng các nhóm điều khiển chế độ mesh, lưu lượng DDoS, góc máy camera, ánh sáng phòng lab và quy mô cụm Kubernetes.

---

## 2. Thao Tác Sân Khấu 3D & 6 Điểm Chạm Phần Cứng (3D Stage Controls & Raycast Picking)

### Điều khiển chuột & góc nhìn (Camera Orbit, Zoom & Presets)
1. **Xoay quỹ đạo (Orbit Drag):** Nhấn giữ chuột trái trên vùng canvas 3D và kéo để xoay góc nhìn quanh bo mạch `400GbE`.
2. **Phóng to / Thu nhỏ an toàn trang (Modifier Zoom):** Giữ phím **`Ctrl`**, **`Alt`** hoặc **`Cmd`** kết hợp cuộn con lăn chuột để zoom 3D (`0.62x – 1.42x`). Cuộn chuột thông thường không giữ phím bổ trợ sẽ cuộn trang mượt mà xuống khu vực Deep Workbench mà không bị kẹt màn hình.
3. **Thanh công cụ góc trên bên phải sân khấu 3D:** Bấm **`+`**, **`-`** để phóng to/thu nhỏ từng nấc, **`PAUSE` / `DỪNG`** để tạm dừng hoạt cảnh, và **`RESET` / `ĐẶT LẠI`** để đưa camera về góc nhìn chuẩn `Hero Bench`.
4. **4 Góc máy cài sẵn (Camera Presets):**
   - **`Hero Bench` (`hero`):** Toàn cảnh 3/4 nhìn rõ cặp tháp quang đánh chặn XDP, trạm điều khiển Verifier, xe thoi DMA AF_XDP và toàn bộ đường ống NIC-đến-Pod.
   - **`XDP Cutaway` (`xdp_cutaway`):** Cận cảnh lăng kính `XDP_DROP` và kích hoạt mặt cắt `SectionCutawayGLSL` soi sâu vòng DMA RX-Ring.
   - **`Sockmap Macro` (`sockmap_macro`):** Cận cảnh so sánh trực diện cầu đồng `eBPF Sockmap` bên trên với hầm mê cung `iptables + Envoy` chìm bên dưới.
   - **`Top-Down PCB` (`top_down`):** Góc nhìn thẳng từ trên xuống toàn bộ cấu trúc đường mạch đồng đa lớp.
5. **3 Chế độ ánh sáng phòng lab PMREM (Lighting Modes):**
   - **`Obsidian` (`ObsidianLabPMREM`):** Phòng thí nghiệm silicon tối tương phản cao.
   - **`Noon` (`ClinicalDaylightPMREM`):** Ánh sáng phòng sạch kiểm tra phần cứng ban ngày.
   - **`Dusk` (`ThermalAlertPMREM`):** Ánh sáng cảnh báo nhiệt khi mô phỏng sự cố tải đỉnh.

### Tương tác trực tiếp 6 khối phần cứng 3D (Hover Callouts & Click Actions)
Di chuột lên bất kỳ cụm phần cứng nào trên sân khấu để xem thẻ thông số động (`HoverCalloutManager`), hoặc bấm trực tiếp để kích hoạt hành động tương ứng:

| Đối tượng 3D (`PickableHardwareId`) | Hành động khi bấm chuột (Click Behavior) |
| --- | --- |
| **Dual-Port 400GbE QSFP-DD NIC (`nic_ring`)** | Chuyển camera sang `XDP Cutaway` để kiểm tra vòng DMA `rx_ring` và tốc độ wire-rate tối đa |
| **XDP_DROP Deflector Prism (`xdp_prism`)** | Bật/tắt chế độ `eBPF Sockmap + XDP_DROP` vs `Istio Sidecar` để quan sát sự khác biệt ngay tức thì |
| **eBPF Sockmap Bridge (`sockmap_bridge`)** | Kích hoạt đường nhanh Zero-Copy `sk_msg` (`0.18 ms` P99) và đưa camera tới `Sockmap Macro` |
| **Legacy iptables + Envoy Trench (`legacy_labyrinth`)** | Chuyển sang chế độ `Istio Sidecar` (`2.41 ms` P99, `6` buffer copies) và soi hầm nghẽn cổ chai |
| **K8s Pod Socket Rack (`pod_terminals`)** | Bật hoặc tắt nhanh trận lũ `25.0 Mpps` TCP SYN-Flood trên cổng 400GbE |
| **XDP Optical Turrets & Verifier Console (`xdp_turret_console`)** | Kích hoạt chế độ eBPF + chuyển camera sang `XDP Cutaway` soi cận cảnh cặp tháp quang và trạm điều khiển `eBPF Verifier` |

---

## 3. Điều Phối 4 Pha Hoạt Cảnh Living World (Activity Choreography Bar)

Ở cạnh dưới sân khấu 3D là thanh điều phối **`living-pipeline-bar`** chạy theo `kernelActivityDirector.ts` (mặc định bật `AUTO ON`, tự động chuyển tuần tự mỗi `7.5` giây một pha, trọn chu kỳ `30` giây):

1. **`01 eBPF Verify` (`ebpf_verify` — Màu hổ phách / Amber):** Cặp tháp quang hiệu chuẩn đường ngắm (`verifier_calibrate`), đầu quét laser Verifier vàng lướt 2 trục trên chip BPF Silicon Die xác nhận đồ thị DAG an toàn (`0` vòng lặp vô hạn, stack `<= 512B`).
2. **`02 XDP 40M Drop` (`xdp_40m_drop` — Màu đỏ thẫm / Crimson):** Cặp tháp quang XDP vào chế độ đánh chặn quá tải (`xdp_intercept_overdrive`), xoay nòng bắn tia laser lục bảo giật nòng tiêu diệt luồng SYN-Flood `40.0 Mpps` cùng khiên `XDP_DROP` với `0%` tải Pod CPU.
3. **`03 AF_XDP Bypass` (`af_xdp_bypass` — Màu lam / Cyan):** Cặp tháp quang giữ chế độ hộ tống biên (`af_xdp_escort`), đoàn xe thoi DMA AF_XDP lam-vàng và 18 chevron tăng vận tốc gấp `2.65x` qua DMA Zero-Copy không cấp phát `sk_buff`.
4. **`04 Sub-us Lock` (`sub_us_lock` — Màu lục bảo / Emerald):** Toàn bộ tháp quang và dàn quét khóa pha hài hòa (`sub_us_harmonic_lock`), hai vòng hào quang lục bảo sáng rực trên pipeline và console, khóa độ trễ `0.48 us` và `0%` mất gói.

- Bấm bất kỳ nút pha **`01 – 04`** nào để chuyển ngay tới pha đó và tự động tạm khóa vòng quay (tắt `AUTO`) nhằm quan sát chi tiết.
- Bấm nút **`AUTO ON / AUTO OFF`** để bật lại hoặc tạm dừng chu trình tự động.

---

## 4. Quy Trình Thực Nghiệm Với Bảng Thông Số & 5 Deep Kernel Labs

### Bước 1: So sánh Service Mesh & Giả lập DDoS trên thanh phải
- Chuyển đổi qua lại giữa **`Cilium eBPF`** và **`Istio Sidecar`** để đối chiếu tức thì P99 latency, số lần sao chép bộ đệm và mức tiết kiệm RAM.
- Kéo thanh trượt **Cluster Pods (`10 – 2,000` Pods)** và chọn tốc độ cổng mạng **`10G / 25G / 100G / 400G`** cùng công tắc **mTLS / WireGuard** để thấy `iptables` tăng độ trễ theo `O(N)` trong khi `SOCKHASH` giữ ổn định `O(1)`.
- Chọn vector tấn công **`SYN`**, **`H2 RST` (`CVE-2023-44487`)** hoặc **`UDP`** (`512B` amplification) và kéo lưu lượng từ **`1.0` tới `40.0 Mpps`**. Thử giảm cổng xuống **`10G`** với `25 Mpps` SYN-Flood để thấy ngay cả XDP cũng chạm trần vật lý wire-rate `14.88 Mpps`.

### Bước 2: Mở 5 Mô-đun Deep Kernel Workbench
Bấm nút **`Open Workbench`** trên thanh điều khiển phải, bấm phím số **`1 – 5`**, hoặc cuộn xuống phía dưới để tải động (lazy-load) phân hệ `DeepWorkbench`:

1. **Tab 1 — `Datapath` (`LatencyWaterfallChart` + XDP Matrix + Token Bucket):** Chuyển giữa biểu đồ thác độ trễ từng hop và đường cong RAM `10 – 2,000` Pods; tinh chỉnh thanh trượt `Refill Rate` (`0.1 – 5.0 Mpps`), `Burst Tokens` (`0.05 – 2.5M pkts`) và `Xeon Clock` (`2.0 – 4.5 GHz`) để tính lượng slab `sk_buff` (`GB/s`) và chu kỳ CPU tiết kiệm được.
2. **Tab 2 — `Verifier` (`VerifierLab`):** Chọn trong 5 mẫu C eBPF cài sẵn (`xdp_syn_drop_safe`, `sk_msg_sockmap_safe`, `null_deref_bug`, `stack_overflow_640b`, `unbounded_loop_bug`) hoặc tự chỉnh sửa mã nguồn trực tiếp để kiểm tra vết thanh ghi `R0..R10`, thanh đo ngăn xếp `512B` và mã vi phạm (`BPF_MAP_NULL_DEREF`, `BPF_STACK_OVERFLOW`, `BPF_UNBOUNDED_LOOP`, `BPF_PKT_OOB`).
3. **Tab 3 — `Profiler` (`FlamegraphChart` + `PolicyAndExportPanel`):** Khảo sát biểu đồ lửa CPU `99 Hz` giữa hai chế độ mesh dưới tải lũ DDoS, tùy biến namespace/service/port và sao chép hoặc tải xuống `CiliumNetworkPolicy` YAML và mã C `XDP_DROP` đã kiểm chứng.
4. **Tab 4 — `Tetragon` (`TetragonGuardLab`):** Chạy 6 kịch bản tấn công container (`execve /bin/sh`, `/etc/shadow`, reverse shell ngoài CIDR, `ptrace`, đánh cắp K8s SA token và kết nối Postgres nội bộ hợp lệ `10.96.14.22:5432`) trên 3 chế độ thực thi (`enforce_sigkill`, `audit_only`, `userspace_falco`) và xuất `TracingPolicyNamespaced` YAML hoặc Audit JSON.
5. **Tab 5 — `Maglev` (`MaglevWireGuardLab`):** Điều chỉnh số Pod backend (`4 – 16`), số Pod bị drain, kích thước bảng nguyên tố Maglev (`251 / 509 / 1021 / 2039 / 4093`), MTU (`1500B` vs `9000B` Jumbo) để so sánh tỷ lệ đứt flow Maglev vs `hash % N` và thông lượng Kernel WireGuard vs Envoy mTLS, kèm xuất `Cilium ConfigMap` YAML.

---

## 5. Phím Tắt Studio & Chạy Local (Keyboard Shortcuts & Local Run)

| Phím tắt / Shortcut | Chức năng / Action |
| --- | --- |
| `1` – `5` | Mở nhanh ngăn kéo `DeepWorkbench` tại Lab 1 đến Lab 5 |
| `Space` | Tạm dừng / Tiếp tục vòng lặp 3D (`Play / Pause`) |
| `R` | Đặt lại góc camera 3D về `Hero Bench` |
| `L` | Chuyển nhanh ngôn ngữ giao diện `EN / VI` |
| `?` | Mở / Đóng hộp thoại phím tắt Studio |
| `Esc` | Đóng bảng phím tắt, ngăn kéo Workbench hoặc cửa sổ Tài liệu |
| `Ctrl` / `Alt` / `Cmd` + Cuộn chuột | Phóng to / thu nhỏ sân khấu 3D |

### Chạy cục bộ (Local Development)

```bash
# 1. Backend Python 3.12 FastAPI + Pytest
cd services/ebpf-kernel-python
pip install -r requirements.txt
PYTHONPATH=. pytest -v
uvicorn app.main:app --reload --port 8080

# 2. Frontend React 18 + Vitest + Vite Build
cd web/stratos-console
npm ci
npm test
npm run build
npm run dev

# 3. Full Stack Docker Compose
docker compose up --build
```
