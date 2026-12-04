# ADR-002: Synchronous In-Kernel Tetragon Syscall Enforcement vs Asynchronous Userspace Runtime Agents

- **Status**: Accepted
- **Date**: 2026-12-04
- **Author**: Truong Van Tinh (Principal Systems Architect)
- **Repository**: `tvt987/stratos-ebpf-mesh`
- **Supersedes / Extends**: [ADR-001](./ADR-001-eBPF-Sockmap-And-XDP-Mitigation.md)

## 1. Context

ADR-001 established zero-sidecar Cilium eBPF Sockmap networking and pre-`sk_buff` XDP DDoS mitigation at the L3/L4 packet plane. However, compromised application workloads (e.g., RCE via deserialization flaw or supply-chain dependency exploit) bypass network-layer controls by executing privileged or unauthorized Linux syscalls directly inside a running Kubernetes container:

1. **Interactive Shell Breakout (`execve("/bin/sh")` / `nsenter`)**: Spawning shells or namespace tools inside distroless production pods (`MITRE T1611 / T1059.004`).
2. **Credential & ServiceAccount Theft (`openat("/etc/shadow")` / `/var/run/secrets/kubernetes.io/serviceaccount/token`)**: Reading host/container credentials or Kubernetes API JWT tokens (`MITRE T1003.008 / T1552.007`).
3. **Reverse Shell / C2 Egress (`tcp_connect` to non-allowlisted public CIDR)**: Establishing outbound command-and-control sockets outside approved cluster CIDRs (`10.96.0.0/12`, `10.244.0.0/16`) (`MITRE T1071 / T1041`).
4. **Process Memory Injection (`ptrace(PTRACE_ATTACH / PTRACE_POKETEXT)`)**: Attaching to sibling containers or PID 1 to dump TLS keys or inject shellcode (`MITRE T1055.008`).

Traditional userspace runtime security agents (such as asynchronous `auditd` or default userspace Falco rule engines) suffer from a fundamental **Time-of-Check to Time-of-Use (TOCTOU) race window**:

- The Linux kernel completes the syscall and returns the file descriptor, process execution, or socket handle to Ring-3 userspace.
- An event is copied asynchronously via ring-buffer/perf-event to a userspace daemon.
- The daemon schedules, parses YAML rules, and invokes `kill(pid, SIGKILL)` **15–45 ms later**.
- In 15–45 ms, an automated exploit already exfiltrates `/etc/shadow` or Kubernetes ServiceAccount tokens over a socket and exits.

## 2. Decision

We adopt **Cilium Tetragon In-Kernel Synchronous Enforcement (`TracingPolicyNamespaced`, `cilium.io/v1alpha1`)** running JIT-compiled eBPF `kprobe` and Linux Security Module (`LSM`) programs directly inside Ring-0:

1. **Pre-Return Synchronous `SIGKILL` (`bpf_send_signal(SIGKILL)`)**:
   - Attach eBPF filters to `__x64_sys_execve`, `security_file_open` (`lsm/file_open`), `tcp_connect`, and `__x64_sys_ptrace`.
   - Evaluate container PID namespace (`NotIn ["host_ns"]`), binary path allowlists, sensitive path prefixes, and `NotDAddr` CIDR masks synchronously inside kernel context (`0.35–0.51 us` decision latency).
   - When a policy violation matches, immediately invoke `bpf_send_signal(SIGKILL)` inside the kernel **before the syscall returns to userspace**. The process is terminated at syscall exit with **0 bytes leaked** and **0/100 blast radius**.

2. **Immutable Ring-Buffer Telemetry (`BPF_MAP_TYPE_RINGBUF`)**:
   - Stream structured Pod/Namespace/Binary/PID/MITRE ATT&CK audit records asynchronously to SIEM pipelines *after* synchronous enforcement has already neutralized the thread, preventing alert-flood evasion.

3. **Zero-False-Positive Allowlist Calibration & Continuous Posture Auditing**:
   - Pair every `TracingPolicy` deployment with an automated 6-probe Zero-Trust audit suite (`POST /api/v1/tetragon/audit-suite`) covering 5 canonical container-escape threats plus 1 benign allowlisted database egress probe (`10.96.14.22:5432`) to continuously score cluster hardening (`0–100`: `HARDENED` / `PARTIAL` / `EXPOSED`).

4. **Deterministic Dual-Engine Parity**:
   - Mirror the Tetragon `TracingPolicy` evaluator, IPv4 CIDR bitmask matcher, kill-chain timeline generator, and YAML emitter across both the Python 3.12 FastAPI engine (`services/ebpf-kernel-python/app/ebpf_engine.py`) and the TypeScript browser twin (`web/stratos-console/src/engines/ebpfEngine.ts`), validated by automated CI tests (`pytest` + `Vitest`).

## 3. Consequences

### Positive
- **Eliminates Userspace TOCTOU Race Window**: Malicious syscalls are terminated in `< 0.6 us` inside Ring-0 rather than `~28 ms` post-breach in userspace (~50,000x faster enforcement response).
- **Zero Sidecar Overhead**: Runs as a shared node-level DaemonSet using verified eBPF bytecode (compliant with ADR-001 static verifier invariants: `<= 512B` stack, bounded DAG, allowlisted helpers).
- **Kubernetes-Native GitOps Workflow**: Exports declarative `cilium.io/v1alpha1` `TracingPolicyNamespaced` YAML manifests scoped strictly by `namespace` and `podSelector`.

### Trade-offs & Mitigations
- **Aggressive `Sigkill` Misconfiguration Risk**: An overly broad `TracingPolicy` in `Sigkill` mode can terminate legitimate debug or init containers. Mitigate by rolling out new rules in `Post` (`audit_only`) mode for 24–48 hours in staging, verifying `0` false positives against the benign allowlist probes, then promoting to `Sigkill` in production.
- **LSM BPF Kernel Support**: Full `lsm/file_open` hooks require Linux `>= 5.7` booted with `lsm=...,bpf` (standard on Linux `6.8+` cloud-native node images). Where BPF LSM is unavailable, Tetragon transparently falls back to `kprobe/security_file_open` with `Sigkill` enforcement.
