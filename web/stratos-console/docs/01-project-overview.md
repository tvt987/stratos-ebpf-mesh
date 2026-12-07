# 01 // Tổng Quan Dự Án & Kiến Trúc Giá Trị (Project Overview)

> **Dự án / Project:** `STRATOS eBPF MESH (v3.0)` — 400GbE Linux Kernel XDP Deflector, Zero-Copy eBPF Sockmap Bridge, Static Bytecode Verifier, Cilium Tetragon Syscall Guard & Google Maglev L4 + Kernel WireGuard Lab.  
> **Tác giả / Author:** Trương Văn Tình (Principal Full-Stack & Distributed Systems Architect)  
> **Kiến trúc Song Sinh / Dual-Engine Twin:** Python 3.12 FastAPI Backend (`services/ebpf-kernel-python`) + TypeScript / React 18 / Three.js Console (`web/stratos-console`) đồng bộ 1:1 qua 26 shared golden vectors (`tests/golden_vectors.json`, schema `11G.2.0`).

---

## 1. Bài Toán Thực Tế Trong Hạ Tầng Cloud-Native (Real-World Domain Problem)

### Tiếng Việt
Khi vận hành các cụm Kubernetes mật độ cao từ `250` đến `2,000+` Pods ở tốc độ đường truyền `10GbE – 400GbE`, kiến trúc Service Mesh truyền thống (như Istio gắn kèm Envoy sidecar cho từng Pod kết hợp `iptables` `REDIRECT`/`TPROXY`) bộc lộ bốn nút thắt cấu trúc nghiêm trọng:

1. **Độ trễ đuôi P99 phình to do vòng lặp TCP/IP kép & `iptables` O(N):** Mỗi yêu cầu RPC giữa hai Pod phải đi qua tầng TCP/IP của Linux kernel tới `4` lần, sao chép bộ đệm socket `6` lần, thực hiện `8` lần chuyển ngữ cảnh user/kernel (`context switches`) và duyệt tuyến tính chuỗi luật `iptables`. Kết quả là chi phí mạng nền đạt tới **~2.41 ms P99** trước cả khi ứng dụng xử lý nghiệp vụ.
2. **Thuế RAM tăng tuyến tính O(Pods):** Mỗi container Envoy sidecar chiếm khoảng `65 MB` RSS. Ở quy mô `2,000` Pods trên `40` worker nodes, riêng tầng proxy sidecar đã khóa cứng **130,960 MB (~127.9 GB RAM)** dù chưa chạy một dòng mã nghiệp vụ nào.
3. **Sụp đổ do DDoS ở tầng cấp phát `sk_buff` và khóa `nf_conntrack`:** Dưới trận lũ TCP SYN-Flood `25–40 Mpps` hoặc HTTP/2 Rapid Reset (`CVE-2023-44487`), `iptables` phải cấp phát `struct sk_buff` cho từng gói tin và tranh chấp spinlock `nf_conntrack`, làm `ksoftirqd` nghẽn chết (livelock) ngay ở ngưỡng **~1.5 Mpps**.
4. **Lỗ hổng tranh chấp TOCTOU ở tầng bảo mật runtime userspace & bão TCP RST khi drain node:** Các agent bảo mật chạy bất đồng bộ ở userspace mất **~28 ms** mới gửi `SIGKILL`, đủ để mã độc đọc trộm `/etc/shadow` hoặc Kubernetes ServiceAccount JWT. Tương tự, cân bằng tải kiểu `hash % N` làm đứt **91.47%** kết nối TCP đang sống chỉ vì rút `1/12` Pod.

### English
In high-density Kubernetes clusters (`250` to `2,000+` Pods on `10GbE – 400GbE` NICs), traditional sidecar-based service meshes (`iptables` + per-Pod Envoy proxies) hit four structural kernel bottlenecks:

1. **Tail-Latency Tax (`~2.41 ms` P99):** Pod-to-pod RPCs traverse the Linux TCP/IP stack `4` times, execute `6` socket buffer copies, trigger `8` user/kernel context switches, and scan `O(N)` netfilter rule chains.
2. **Linear `O(Pods)` Memory Overhead:** At `2,000` Pods across `40` nodes, per-Pod Envoy sidecars consume **130,960 MB (~127.9 GB)** before application workloads allocate memory.
3. **Volumetric DDoS Collapse at `sk_buff`:** Under `25–40 Mpps` SYN-Floods or `CVE-2023-44487` HTTP/2 Rapid Reset bursts, netfilter allocates kernel `sk_buff` slabs and contends on `nf_conntrack` locks, collapsing around **~1.5 Mpps**.
4. **Userspace Runtime TOCTOU Race & Modulo Load-Balancer Reset Storms:** Async userspace runtime agents react in **~28 ms** (post-exfiltration), while naive `hash(5-tuple) % N` L4 balancing disrupts **91.47%** of live TCP flows when draining just `1` of `12` backend Pods.

---

## 2. Mục Tiêu Hệ Thống & 5 Phân Hệ Năng Lực Cốt Lõi (System Goals & Flagship Capabilities)

`stratos-ebpf-mesh` được thiết kế như một bàn thí nghiệm kỹ thuật nhân Linux (`Linux 6.8` eBPF/XDP/Sockmap/Tetragon/Maglev) có thể kiểm chứng toán học trực tiếp trên trình duyệt lẫn qua REST API, gồm 5 mô-đun chuyên sâu trong `DeepWorkbench`:

| Mô-đun / Workbench | Cơ chế Linux Kernel | Chỉ số chuẩn hóa (Calibrated Baseline) |
| --- | --- | --- |
| **01 // Service Mesh & XDP Pipeline** | `BPF_PROG_TYPE_SK_MSG` + `BPF_MAP_TYPE_SOCKHASH` + `SEC("xdp")` `XDP_DROP` | **0.18 ms P99** eBPF vs **2.41 ms** Sidecar (`~13.7x` nhanh hơn); tiết kiệm **99.3% RAM** ở `2,000` Pods (`960 MB` vs `130,960 MB`); **14 ns/pkt** `XDP_DROP`, **0.0% Pod CPU** dưới bão `25–40 Mpps` |
| **02 // Static eBPF Verifier** | Mô phỏng bộ kiểm chứng tĩnh `kernel/bpf/verifier.c` | Kiểm tra ngăn xếp `MAX_BPF_STACK <= 512B`, bảo vệ `NULL` cho `PTR_TO_MAP_VALUE_OR_NULL`, kiểm tra biên gói `data_end`, vòng lặp hữu hạn DAG và danh sách `BPF_FUNC_*` hợp lệ |
| **03 // Ring-Buffer Profiler & Export** | `BPF_MAP_TYPE_RINGBUF` lấy mẫu `99 Hz` (`10,000` samples) | Flamegraph tương tác giữ **>65%** CPU hữu ích cho `k8s_app_handler` dưới lũ `25 Mpps` (so với `<30%` ở sidecar) + xuất 1-click `CiliumNetworkPolicy` YAML và mã nguồn C `XDP_DROP` vượt qua chính bộ verifier |
| **04 // Tetragon Syscall Guard** | `kprobe/__x64_sys_execve`, `lsm/file_open`, `kprobe/tcp_connect`, `kprobe/__x64_sys_ptrace` + `bpf_send_signal(SIGKILL)` | Chặn đồng bộ trong Ring-0 ở **0.35–0.51 us** trước khi trả về userspace (so với **>20 ms** TOCTOU ở chế độ userspace); chấm điểm 6-probe Zero-Trust (`100 / HARDENED`) và xuất `TracingPolicyNamespaced` YAML |
| **05 // Maglev L4 & Kernel WireGuard** | Google Maglev NSDI 2016 (`BPF_MAP_TYPE_HASH_OF_MAPS`, `M` nguyên tố) + `cilium_wg0` (`ChaCha20-Poly1305`) | Rút `1/12` Pod (`M=1021`) chỉ ảnh hưởng **11.61%** flows (**0.08%** độ lệch tải) so với **91.47%** của `hash % N` (`7.88x` ít TCP RST hơn); Kernel WireGuard đạt **10.8–17.4 Gbps/core** (**3.48x–3.55x** Envoy mTLS) |

---

## 3. Thế Giới Sống 3D & Các Nhân Vật Hoạt Cảnh (Living World 3D Stage & Actors)

Sân khấu chính `KernelPipeline3D` kết hợp `livingKernelActors.ts` và `kernelActivityDirector.ts` mô hình hóa trực quan toàn bộ đường ống phần cứng từ card mạng quang `400GbE QSFP-DD` vào tới K8s Pod Socket Rack trên nền bo mạch đồng đa lớp cắt lát (cutaway copper PCB):

- **Dual Articulated XDP-Drop Optical Interceptor Turrets (`XdpOpticalTurretAlpha` & `XdpOpticalTurretBeta`):** Cặp tháp quang đánh chặn vỏ obsidian-titanium-emerald gắn đối xứng hai bên vòng đệm DMA RX-Ring (`[-6.25, -0.74, 3.65]` và `[-6.55, -0.74, -3.65]`), tự động xoay trục azimuth/pitch bám mục tiêu mảnh tấn công SYN-Flood đỏ, bắn tia laser đánh chặn lục bảo kèm giật nòng và sóng xung kích trước khi gói chạm tới `sk_buff`, đồng bộ 4 trạng thái hoạt cảnh (`verifier_calibrate`, `xdp_intercept_overdrive`, `af_xdp_escort`, `sub_us_harmonic_lock`).
- **Illuminated XDP Interceptor & eBPF Verifier Telemetry Console (`EbpfVerifierConsole`):** Trạm điều khiển nối cặp cáp quang trực tiếp tới bo mạch PCB và tháp quang Alpha, màn hình `CanvasTexture` `512x256` hiển thị danh sách kiểm chứng DAG (`ACYCLIC CFG DAG`, `STACK <= 512B`, `TURRET A+B LOCK`), đồng hồ `RINGBUF 0.48 us` và biểu đồ cột NIC DMA Telemetry.
- **Overhead eBPF Verifier Laser-Scanner Gantry (`EbpfVerifierScannerHead`):** Dàn quét 2 trục X/Z gắn đầu cảm biến quang màu vàng champagne có 3 ống kính và vòng chuẩn trực xoay ngược chiều rà tia laser vàng qua chip BPF Silicon Die, minh họa quá trình xác minh tĩnh đồ thị DAG trước khi biên dịch JIT.
- **Emerald XDP_DROP Deflector Prism & Crimson SYN-Flood Shards:** Khiên lăng kính lục bảo tích hợp shader `AirlockGateShockwaveGLSL` và 4 cụm phát góc phối hợp cùng cặp tháp quang XDP bật dội tức thì hàng chục mảnh tấn công SYN-Flood đỏ (`InstancedMesh`) ngay tại vòng DMA RX-Ring trước khi chạm tới bộ nhớ `sk_buff`.
- **Zero-Copy AF_XDP DMA Shuttle Carts (`AfXdpDmaShuttles`):** Đoàn xe thoi DMA tự hành lam-vàng (`4` lớp `InstancedMesh`: thân vỏ titanium, lõi năng lượng cyan, ray đệm từ champagne-gold, mũi quang học) bám sát đường cong ray AF_XDP vận chuyển khung mạng tốc độ cao vượt qua hầm tối `iptables + Envoy` chìm bên dưới.
- **Sub-us Lock Emerald Stability Halos:** Vòng hào quang ổn định lục bảo xoay trên đỉnh pipeline và bảng điều khiển khi pha khóa độ trễ `<1 us` kích hoạt.

---

## 4. Giá Trị Kinh Doanh & Hiệu Quả Kỹ Thuật (Business & Engineering ROI)

| Hạng mục đo lường / Metric | Kiến trúc Legacy (Istio Sidecar + iptables) | Kiến trúc STRATOS (Cilium eBPF + XDP + Tetragon + Maglev) | Tác động ROI thực tế |
| --- | --- | --- | --- |
| **Chi phí RAM cụm `2,000` Pods / `40` Nodes** | `130,960 MB` (`~127.9 GB`) | `960 MB` (`O(Nodes)`) | Giảm **99.3%** RAM hạ tầng, tiết kiệm hàng loạt node cloud |
| **Độ trễ mạng P99 Pod-to-Pod** | `2.41 ms` (`6` copies, `8` ctx-sw) | `0.18 ms` (`2` copies, `2` ctx-sw, `0` TCP hops) | Tăng tốc **~13.7x** độ trễ đuôi cho giao dịch tài chính / RPC thời gian thực |
| **Sức chịu tải chống SYN-Flood** | Sụp đổ ở `~1.5 Mpps` (`sk_buff` churn) | Chặn `25–40 Mpps` @ `14 ns/pkt`, `0%` Pod CPU | Triệt tiêu downtime do volumetric DDoS & `CVE-2023-44487` |
| **Bảo mật Runtime Container Breakout** | Phản ứng userspace `>20 ms` (TOCTOU breach) | `SIGKILL` đồng bộ Ring-0 trong `0.35–0.51 us` | Chặn rò rỉ dữ liệu (`0/100` blast radius) trước khi syscall trả về |
| **Độ ổn định kết nối khi Rollout / Drain Pod** | Đứt `91.47%` flows (`1/12` pod drain) | Chỉ `11.61%` flows (`M=1021`, `0.08%` skew) | Giảm **7.88x** bão TCP RST khi rolling update hoặc spot preemption |
| **Thông lượng mã hóa East-West** | `~3.1 Gbps/core` (Envoy BoringSSL mTLS) | `10.8–17.4 Gbps/core` (Kernel WireGuard AEAD) | Tăng **3.48x–3.55x** throughput/core, giải phóng vCPU cho nghiệp vụ |
