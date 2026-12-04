"""Comprehensive test suite for Stratos eBPF Mesh kernel engine & FastAPI endpoints.

Covers:
- Cilium eBPF Sockmap vs Istio Envoy Sidecar latency, buffer copies, memory & CPU scaling
- XDP_DROP vs TC eBPF vs iptables vs Envoy DDoS collapse thresholds (SYN-Flood, HTTP/2 Rapid Reset, UDP Amp)
- Static eBPF Verifier safety invariants (PASS safe XDP/Sockmap, REJECT null-deref, >512B stack, unbounded loop, packet OOB, disallowed helper)
- Ring-buffer CPU Flamegraph span distribution
- All FastAPI REST endpoints & validation errors
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.ebpf_engine import (
    EBPF_PROGRAM_PRESETS,
    TETRAGON_ATTACK_PRESETS,
    FlamegraphRequest,
    MaglevEncryptionRequest,
    MeshCompareRequest,
    TetragonEvalRequest,
    TetragonPolicyConfig,
    TetragonSyscallEvent,
    VerifierCheckRequest,
    XdpDdosRequest,
    build_maglev_lookup_table,
    compare_service_mesh,
    evaluate_tetragon_syscall,
    generate_cilium_maglev_config_yaml,
    generate_flamegraph,
    generate_tetragon_tracing_policy_yaml,
    run_tetragon_audit_suite,
    simulate_maglev_and_encryption,
    simulate_xdp_ddos,
    verify_ebpf_program,
)
from app.main import app

client = TestClient(app)


# ---------------------------------------------------------------------------
# 1. Service Mesh Datapath Physics Tests
# ---------------------------------------------------------------------------


def test_default_sockmap_vs_sidecar_latency_advantage() -> None:
    res = compare_service_mesh(MeshCompareRequest())
    # Baseline calibrated to ~0.18ms eBPF vs ~2.41ms Istio Sidecar
    assert 0.14 <= res.ebpf_sockmap.p99_latency_ms <= 0.22
    assert 2.20 <= res.istio_sidecar.p99_latency_ms <= 2.65
    assert res.p99_speedup_factor > 10.0
    assert res.ebpf_sockmap.socket_buffer_copies == 2
    assert res.istio_sidecar.socket_buffer_copies == 6
    assert res.ebpf_sockmap.tcp_ip_stack_traversals == 0
    assert res.istio_sidecar.tcp_ip_stack_traversals == 4


def test_cluster_memory_scales_linearly_for_sidecar_vs_per_node_for_ebpf() -> None:
    res = compare_service_mesh(MeshCompareRequest(pod_count=2000, node_count=40))
    # 2000 * 65MB + 40 * 24MB = 130,960 MB sidecar vs 40 * 18MB + 2000 * 0.12MB = 960 MB eBPF
    assert res.istio_sidecar.cluster_memory_mb == pytest.approx(130960.0, abs=0.1)
    assert res.ebpf_sockmap.cluster_memory_mb == pytest.approx(960.0, abs=0.1)
    assert res.memory_reduction_pct > 99.0


def test_iptables_latency_grows_with_pod_count_while_sockhash_is_o1() -> None:
    small = compare_service_mesh(MeshCompareRequest(pod_count=20, node_count=2))
    large = compare_service_mesh(MeshCompareRequest(pod_count=2000, node_count=40))
    assert large.istio_sidecar.p50_latency_us > small.istio_sidecar.p50_latency_us + 200.0
    assert large.ebpf_sockmap.p50_latency_us == pytest.approx(small.ebpf_sockmap.p50_latency_us, abs=0.01)


def test_mtls_toggle_reduces_latency_in_both_modes() -> None:
    with_mtls = compare_service_mesh(MeshCompareRequest(mtls_enabled=True))
    no_mtls = compare_service_mesh(MeshCompareRequest(mtls_enabled=False))
    assert no_mtls.istio_sidecar.p50_latency_us < with_mtls.istio_sidecar.p50_latency_us
    assert no_mtls.ebpf_sockmap.p50_latency_us < with_mtls.ebpf_sockmap.p50_latency_us


def test_scaling_curve_contains_eight_monotone_pod_tiers() -> None:
    res = compare_service_mesh(MeshCompareRequest(pod_count=500, node_count=20))
    assert len(res.scaling_curve) == 8
    pods = [p.pod_count for p in res.scaling_curve]
    assert pods == [10, 50, 100, 250, 500, 1000, 1500, 2000]
    for pt in res.scaling_curve:
        assert pt.sidecar_memory_mb > pt.ebpf_memory_mb
        assert pt.sidecar_p99_ms > pt.ebpf_p99_ms


def test_node_count_clamped_when_exceeding_pod_count() -> None:
    req = MeshCompareRequest(pod_count=12, node_count=50)
    assert req.node_count == 12


# ---------------------------------------------------------------------------
# 2. XDP DDoS Mitigation Physics Tests
# ---------------------------------------------------------------------------


def test_xdp_drops_25m_pps_syn_flood_while_iptables_collapses() -> None:
    res = simulate_xdp_ddos(
        XdpDdosRequest(attack_pps_millions=25.0, legitimate_pps_millions=0.85, attack_vector="syn_flood", cpu_cores=16)
    )
    by_layer = {l.layer: l for l in res.layers}
    xdp = by_layer["xdp_native"]
    ipt = by_layer["iptables_raw"]
    usr = by_layer["userspace_envoy"]

    assert xdp.sk_buff_allocated is False
    assert xdp.ns_per_packet == pytest.approx(14.0, abs=0.1)
    assert xdp.status == "NOMINAL"
    assert xdp.pod_cpu_saturation_pct == 0.0
    assert xdp.legitimate_delivery_pct == 100.0
    assert xdp.dropped_attack_mpps == 25.0

    assert ipt.sk_buff_allocated is True
    assert 1.2 <= ipt.collapse_threshold_mpps <= 1.8
    assert ipt.status == "COLLAPSED"
    assert ipt.legitimate_delivery_pct < 20.0
    assert ipt.pod_cpu_saturation_pct > 85.0

    assert usr.status == "COLLAPSED"
    assert res.xdp_vs_iptables_capacity_ratio > 50.0


def test_http2_rapid_reset_cve_2023_44487_destroys_envoy_while_xdp_holds() -> None:
    res = simulate_xdp_ddos(
        XdpDdosRequest(attack_pps_millions=15.0, attack_vector="http2_rapid_reset", cpu_cores=16)
    )
    assert "CVE-2023-44487" in res.cve_reference
    by_layer = {l.layer: l for l in res.layers}
    assert by_layer["xdp_native"].status == "NOMINAL"
    assert by_layer["xdp_native"].pod_cpu_saturation_pct == 0.0
    assert by_layer["userspace_envoy"].status == "COLLAPSED"
    assert by_layer["userspace_envoy"].collapse_threshold_mpps < 0.35


def test_udp_amplification_uses_512_byte_wire_framing() -> None:
    res = simulate_xdp_ddos(
        XdpDdosRequest(attack_pps_millions=10.0, attack_vector="udp_amplification", nic_speed_gbps=100)
    )
    assert res.packet_size_bytes == 512
    # 100 Gbps / ((512 + 20) * 8) = 23.496 Mpps wire rate
    assert 23.0 <= res.wire_rate_max_mpps <= 24.0


def test_10gbe_nic_caps_xdp_at_wire_rate() -> None:
    res = simulate_xdp_ddos(
        XdpDdosRequest(attack_pps_millions=25.0, attack_vector="syn_flood", nic_speed_gbps=10, cpu_cores=16)
    )
    # 10GbE wire max for 64B frames is 14.88 Mpps -> 25M pps exceeds wire rate!
    assert res.wire_rate_max_mpps == pytest.approx(14.88, abs=0.05)
    by_layer = {l.layer: l for l in res.layers}
    assert by_layer["xdp_native"].status == "COLLAPSED"


# ---------------------------------------------------------------------------
# 3. Static eBPF Verifier Safety Invariants Tests
# ---------------------------------------------------------------------------


def test_verifier_passes_safe_xdp_syn_drop_preset() -> None:
    preset = EBPF_PROGRAM_PRESETS["xdp_syn_drop_safe"]
    res = verify_ebpf_program(VerifierCheckRequest(program_name=preset["name"], source_code=preset["code"]))
    assert res.verdict == "PASS"
    assert res.program_section == "xdp"
    assert res.stack_bytes_used <= 512
    assert len([v for v in res.violations if v.severity == "ERROR"]) == 0
    assert "bpf_map_lookup_elem" in res.helpers_used


def test_verifier_passes_safe_cilium_sockmap_preset() -> None:
    preset = EBPF_PROGRAM_PRESETS["sk_msg_sockmap_safe"]
    res = verify_ebpf_program(VerifierCheckRequest(program_name=preset["name"], source_code=preset["code"]))
    assert res.verdict == "PASS"
    assert res.program_section == "sk_msg"
    assert "bpf_msg_redirect_hash" in res.helpers_used


def test_verifier_rejects_map_lookup_null_dereference() -> None:
    preset = EBPF_PROGRAM_PRESETS["null_deref_bug"]
    res = verify_ebpf_program(VerifierCheckRequest(program_name=preset["name"], source_code=preset["code"]))
    assert res.verdict == "REJECT"
    codes = {v.code for v in res.violations}
    assert "BPF_MAP_NULL_DEREF" in codes
    assert any(t.status == "FAIL" for t in res.register_trace)


def test_verifier_rejects_stack_frame_overflow_over_512_bytes() -> None:
    preset = EBPF_PROGRAM_PRESETS["stack_overflow_640b"]
    res = verify_ebpf_program(VerifierCheckRequest(program_name=preset["name"], source_code=preset["code"]))
    assert res.verdict == "REJECT"
    assert res.stack_bytes_used > 512
    codes = {v.code for v in res.violations}
    assert "BPF_STACK_OVERFLOW" in codes


def test_verifier_rejects_unbounded_loop() -> None:
    preset = EBPF_PROGRAM_PRESETS["unbounded_loop_bug"]
    res = verify_ebpf_program(VerifierCheckRequest(program_name=preset["name"], source_code=preset["code"]))
    assert res.verdict == "REJECT"
    codes = {v.code for v in res.violations}
    assert "BPF_UNBOUNDED_LOOP" in codes


def test_verifier_rejects_packet_access_without_data_end_check() -> None:
    unsafe_pkt = """
SEC("xdp")
int xdp_oob(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    struct ethhdr *eth = data;
    if (eth->h_proto == 0x0800)
        return XDP_DROP;
    return XDP_PASS;
}
"""
    res = verify_ebpf_program(VerifierCheckRequest(program_name="oob.bpf.c", source_code=unsafe_pkt))
    assert res.verdict == "REJECT"
    assert "BPF_PKT_OOB" in {v.code for v in res.violations}


def test_verifier_rejects_disallowed_helper_and_unsafe_malloc() -> None:
    bad_helper = """
SEC("xdp")
int xdp_bad_calls(struct xdp_md *ctx) {
    void *buf = malloc(128);
    bpf_evil_kernel_escape(buf);
    return XDP_PASS;
}
"""
    res = verify_ebpf_program(VerifierCheckRequest(program_name="bad.bpf.c", source_code=bad_helper))
    assert res.verdict == "REJECT"
    codes = {v.code for v in res.violations}
    assert "BPF_UNSAFE_CALL" in codes
    assert "BPF_UNKNOWN_HELPER" in codes


# ---------------------------------------------------------------------------
# 4. CPU Ring-Buffer Flamegraph Tests
# ---------------------------------------------------------------------------


def test_flamegraph_ebpf_mode_preserves_app_cpu_under_25m_pps_flood() -> None:
    res = generate_flamegraph(FlamegraphRequest(mode="ebpf_sockmap", attack_pps_millions=25.0))
    assert res.total_samples == 10_000
    assert res.proxy_overhead_cpu_pct == 0.0
    assert res.app_useful_cpu_pct > 65.0
    symbols = {s.symbol for s in res.spans}
    assert "k8s_app_handler" in symbols
    assert any("xdp_do_redirect" in s for s in symbols)


def test_flamegraph_sidecar_mode_starves_app_under_25m_pps_flood() -> None:
    res = generate_flamegraph(FlamegraphRequest(mode="istio_sidecar", attack_pps_millions=25.0))
    assert res.proxy_overhead_cpu_pct > 25.0
    assert res.kernel_network_cpu_pct > 40.0
    assert res.app_useful_cpu_pct < 30.0
    symbols = {s.symbol for s in res.spans}
    assert any("envoy_http2_parse" in s for s in symbols)
    assert any("tcp_v4_rcv" in s for s in symbols)


# ---------------------------------------------------------------------------
# 5. FastAPI HTTP Integration Tests
# ---------------------------------------------------------------------------


def test_api_health_endpoint() -> None:
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy"
    assert body["service"] == "stratos-ebpf-kernel"


def test_api_mesh_compare_endpoint() -> None:
    r = client.post(
        "/api/v1/mesh/compare",
        json={"pod_count": 400, "node_count": 16, "rps_per_pod": 2000, "payload_bytes": 4096, "mtls_enabled": True},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["ebpf_sockmap"]["p99_latency_ms"] < data["istio_sidecar"]["p99_latency_ms"]
    assert data["memory_reduction_pct"] > 95.0


def test_api_xdp_simulate_ddos_endpoint() -> None:
    r = client.post(
        "/api/v1/xdp/simulate-ddos",
        json={"attack_pps_millions": 30.0, "legitimate_pps_millions": 1.0, "attack_vector": "syn_flood"},
    )
    assert r.status_code == 200
    data = r.json()
    assert len(data["layers"]) == 4
    assert data["layers"][0]["layer"] == "xdp_native"
    assert data["layers"][0]["status"] == "NOMINAL"


def test_api_verifier_check_and_presets_endpoints() -> None:
    presets_r = client.get("/api/v1/verifier/presets")
    assert presets_r.status_code == 200
    presets = presets_r.json()
    assert "xdp_syn_drop_safe" in presets
    assert "null_deref_bug" in presets

    check_r = client.post(
        "/api/v1/verifier/check",
        json={"program_name": "test.bpf.c", "source_code": presets["null_deref_bug"]["code"]},
    )
    assert check_r.status_code == 200
    assert check_r.json()["verdict"] == "REJECT"


def test_api_profile_flamegraph_endpoint() -> None:
    r = client.post(
        "/api/v1/profile/flamegraph",
        json={"mode": "ebpf_sockmap", "attack_pps_millions": 25.0, "workload_rps": 80000},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["total_samples"] == 10000
    assert len(data["spans"]) >= 8


def test_api_validation_rejects_out_of_range_attack_pps() -> None:
    r = client.post("/api/v1/xdp/simulate-ddos", json={"attack_pps_millions": 999.0})
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# 6. Tetragon Runtime Syscall Guard & Zero-Trust K8s Audit Tests (v2.0)
# ---------------------------------------------------------------------------


def test_tetragon_blocks_container_breakout_execve_bin_sh() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["container_breakout_execve"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(enforcement_mode="enforce_sigkill"),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "SIGKILL_BLOCKED"
    assert res.matched_rule_id == "TETRAGON_RULE_EXECVE_SHELL_ESCAPE"
    assert res.kernel_hook == "kprobe/__x64_sys_execve"
    assert res.enforcement_action == "Sigkill"
    assert res.prevented_before_userspace_return is True
    assert res.blast_radius_score == 0
    assert res.kernel_decision_us < 1.0
    assert any(s.status == "TERMINATED" for s in res.kill_chain_timeline)


def test_tetragon_blocks_etc_shadow_credential_read_via_lsm() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["etc_shadow_credential_read"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(enforcement_mode="enforce_sigkill"),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "SIGKILL_BLOCKED"
    assert res.matched_rule_id == "TETRAGON_RULE_FILE_SHADOW_CRED_READ"
    assert "security_file_open" in res.kernel_hook
    assert "T1003.008" in res.mitre_attack_id
    assert res.prevented_before_userspace_return is True
    assert res.blast_radius_score == 0


def test_tetragon_blocks_reverse_shell_connect_outside_allowlisted_cidr() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["reverse_shell_egress_cidr"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(
                enforcement_mode="enforce_sigkill",
                allowed_egress_cidrs=["10.96.0.0/12", "10.244.0.0/16"],
            ),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "SIGKILL_BLOCKED"
    assert res.matched_rule_id == "TETRAGON_RULE_EGRESS_NON_ALLOWLIST_CIDR"
    assert res.kernel_hook == "kprobe/tcp_connect"
    assert res.prevented_before_userspace_return is True
    assert res.blast_radius_score == 0


def test_tetragon_allows_internal_cluster_cidr_tcp_connect() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["benign_postgres_egress"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(
                enforcement_mode="enforce_sigkill",
                allowed_egress_cidrs=["10.96.0.0/12", "10.244.0.0/16"],
            ),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "ALLOWED"
    assert res.enforcement_action == "Allow"
    assert res.severity == "INFO"
    assert res.blast_radius_score == 0


def test_tetragon_blocks_ptrace_process_injection() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["ptrace_process_injection"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(enforcement_mode="enforce_sigkill"),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "SIGKILL_BLOCKED"
    assert res.matched_rule_id == "TETRAGON_RULE_PTRACE_INJECTION"
    assert "ptrace" in res.kernel_hook
    assert "T1055.008" in res.mitre_attack_id
    assert res.prevented_before_userspace_return is True


def test_tetragon_blocks_k8s_serviceaccount_token_exfiltration() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["k8s_sa_token_exfil"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(enforcement_mode="enforce_sigkill"),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "SIGKILL_BLOCKED"
    assert res.matched_rule_id == "TETRAGON_RULE_K8S_SA_TOKEN_EXFIL"
    assert "T1552.007" in res.mitre_attack_id
    assert res.blast_radius_score == 0


def test_tetragon_audit_only_mode_emits_alert_but_leaks_syscall() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["etc_shadow_credential_read"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(enforcement_mode="audit_only"),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "AUDIT_ALERT_LEAKED"
    assert res.enforcement_action == "Post"
    assert res.prevented_before_userspace_return is False
    assert res.blast_radius_score >= 85
    assert any(s.status == "BREACHED" for s in res.kill_chain_timeline)


def test_tetragon_userspace_falco_mode_suffers_toctou_race_breach() -> None:
    preset_ev = TETRAGON_ATTACK_PRESETS["container_breakout_execve"]["event"]
    assert isinstance(preset_ev, dict)
    res = evaluate_tetragon_syscall(
        TetragonEvalRequest(
            policy=TetragonPolicyConfig(enforcement_mode="userspace_falco"),
            event=TetragonSyscallEvent(**preset_ev),
        )
    )
    assert res.verdict == "USERSPACE_RACE_BREACH"
    assert res.enforcement_action == "UserspaceKillDelayed"
    assert res.prevented_before_userspace_return is False
    assert res.kernel_decision_us > 20_000.0
    assert res.blast_radius_score >= 65


def test_tetragon_audit_suite_scores_100_hardened_under_enforce_sigkill() -> None:
    suite = run_tetragon_audit_suite(TetragonPolicyConfig(enforcement_mode="enforce_sigkill"))
    assert suite.total_probes == 6
    assert suite.threats_tested == 5
    assert suite.threats_blocked_in_kernel == 5
    assert suite.threats_leaked == 0
    assert suite.benign_allowed == 1
    assert suite.zero_trust_posture_score == 100
    assert suite.compliance_grade == "HARDENED"


def test_tetragon_audit_suite_degrades_when_guards_disabled_or_audit_only() -> None:
    audit_suite = run_tetragon_audit_suite(TetragonPolicyConfig(enforcement_mode="audit_only"))
    assert audit_suite.threats_blocked_in_kernel == 0
    assert audit_suite.threats_leaked == 5
    assert audit_suite.zero_trust_posture_score == 40
    assert audit_suite.compliance_grade == "EXPOSED"

    partial_suite = run_tetragon_audit_suite(
        TetragonPolicyConfig(enforcement_mode="enforce_sigkill", block_ptrace=False)
    )
    assert partial_suite.threats_blocked_in_kernel == 4
    assert partial_suite.zero_trust_posture_score == 82
    assert partial_suite.compliance_grade == "PARTIAL"


def test_tetragon_tracing_policy_yaml_contains_kprobes_and_sigkill_action() -> None:
    yaml_text = generate_tetragon_tracing_policy_yaml(
        TetragonPolicyConfig(
            namespace="prod-clearing",
            pod_selector="app=settlement-api",
            enforcement_mode="enforce_sigkill",
            allowed_egress_cidrs=["10.120.0.0/16"],
        )
    )
    assert "apiVersion: cilium.io/v1alpha1" in yaml_text
    assert "kind: TracingPolicyNamespaced" in yaml_text
    assert "namespace: prod-clearing" in yaml_text
    assert "app: settlement-api" in yaml_text
    assert "action: Sigkill" in yaml_text
    assert "__x64_sys_execve" in yaml_text
    assert "security_file_open" in yaml_text
    assert "tcp_connect" in yaml_text
    assert "__x64_sys_ptrace" in yaml_text
    assert "10.120.0.0/16" in yaml_text


def test_api_tetragon_presets_and_evaluate_endpoints() -> None:
    pr = client.get("/api/v1/tetragon/presets")
    assert pr.status_code == 200
    presets = pr.json()
    assert "container_breakout_execve" in presets
    assert "etc_shadow_credential_read" in presets
    assert "reverse_shell_egress_cidr" in presets
    assert "ptrace_process_injection" in presets

    ev_r = client.post(
        "/api/v1/tetragon/evaluate",
        json={
            "policy": {"namespace": "prod-payments", "enforcement_mode": "enforce_sigkill"},
            "event": presets["etc_shadow_credential_read"]["event"],
        },
    )
    assert ev_r.status_code == 200
    body = ev_r.json()
    assert body["verdict"] == "SIGKILL_BLOCKED"
    assert body["prevented_before_userspace_return"] is True
    assert len(body["kill_chain_timeline"]) == 5


def test_api_tetragon_audit_suite_endpoint() -> None:
    r = client.post(
        "/api/v1/tetragon/audit-suite",
        json={"namespace": "prod-payments", "pod_selector": "app=ledger-core", "enforcement_mode": "enforce_sigkill"},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["zero_trust_posture_score"] == 100
    assert data["compliance_grade"] == "HARDENED"
    assert len(data["results"]) == 6


def test_api_tetragon_rejects_invalid_syscall_type_422() -> None:
    r = client.post(
        "/api/v1/tetragon/evaluate",
        json={"event": {"syscall": "arbitrary_invalid_syscall"}},
    )
    assert r.status_code == 422


def test_verifier_passes_pragma_unroll_and_bpf_loop_bounded_programs() -> None:
    src = """
SEC("xdp")
int xdp_bounded_unroll(struct xdp_md *ctx) {
    __u32 acc = 0;
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        acc += i;
    }
    return acc > 0 ? XDP_PASS : XDP_DROP;
}
"""
    res = verify_ebpf_program(VerifierCheckRequest(program_name="unroll.bpf.c", source_code=src))
    assert res.verdict == "PASS"
    assert res.stack_bytes_used <= 512


# ---------------------------------------------------------------------------
# 7. Cilium Kernel WireGuard & eBPF Maglev L4 Consistent Hashing Tests (v3.0)
# ---------------------------------------------------------------------------


def test_maglev_table_is_deterministic_and_uniform_across_backends() -> None:
    backends = [f"k8s-backend-{i:02d}" for i in range(12)]
    t1 = build_maglev_lookup_table(backends, 1021)
    t2 = build_maglev_lookup_table(backends, 1021)
    assert t1 == t2
    assert len(t1) == 1021
    counts = [t1.count(i) for i in range(12)]
    # Maglev guarantees max(count) - min(count) <= 1 for any N
    assert max(counts) - min(counts) <= 1


def test_maglev_single_backend_crash_disrupts_under_20_pct_while_modulo_exceeds_60_pct() -> None:
    for n_pods in (8, 12, 16):
        res = simulate_maglev_and_encryption(
            MaglevEncryptionRequest(backend_pods=n_pods, failed_backend_count=1, table_size=1021)
        )
        assert res.healthy_backends_after == n_pods - 1
        assert len(res.drained_pods) == 1
        assert res.maglev_disruption_pct < 20.0
        assert res.modulo_disruption_pct > 60.0
        assert res.disruption_reduction_factor > 4.0
        assert res.maglev_max_load_skew_pct < 1.2


def test_maglev_4_backends_single_drain_beats_naive_modulo() -> None:
    res = simulate_maglev_and_encryption(
        MaglevEncryptionRequest(backend_pods=4, failed_backend_count=1, table_size=1021)
    )
    assert res.healthy_backends_after == 3
    assert res.maglev_disruption_pct < 32.0
    assert res.modulo_disruption_pct > 70.0
    assert res.maglev_disruption_pct < res.modulo_disruption_pct


def test_maglev_16_backends_single_drain_disrupts_under_10_pct_and_skew_under_1_2_pct() -> None:
    res = simulate_maglev_and_encryption(
        MaglevEncryptionRequest(backend_pods=16, failed_backend_count=1, table_size=2039)
    )
    assert res.maglev_disruption_pct < 10.0
    assert res.modulo_disruption_pct > 85.0
    assert res.maglev_max_load_skew_pct < 1.2
    assert res.disruption_reduction_factor > 9.0


def test_maglev_zero_failed_backends_has_zero_disruption() -> None:
    res = simulate_maglev_and_encryption(
        MaglevEncryptionRequest(backend_pods=12, failed_backend_count=0, table_size=1021)
    )
    assert res.maglev_disrupted_flows == 0
    assert res.modulo_disrupted_flows == 0
    assert res.maglev_disruption_pct == 0.0
    assert res.modulo_disruption_pct == 0.0
    assert len(res.drained_pods) == 0


def test_maglev_two_backend_crash_remains_bounded_vs_modulo() -> None:
    res = simulate_maglev_and_encryption(
        MaglevEncryptionRequest(backend_pods=12, failed_backend_count=2, table_size=1021)
    )
    assert res.healthy_backends_after == 10
    assert res.maglev_disruption_pct < 24.0
    assert res.modulo_disruption_pct > 75.0


def test_maglev_supports_all_cilium_prime_table_sizes() -> None:
    for m in (251, 509, 1021, 2039, 4093):
        res = simulate_maglev_and_encryption(
            MaglevEncryptionRequest(backend_pods=10, failed_backend_count=1, table_size=m)
        )
        assert res.request.table_size == m
        assert sum(b.maglev_slots_after for b in res.backends) == m
        assert res.maglev_max_load_skew_pct < 1.2


def test_maglev_failed_backends_clamped_below_total_backends() -> None:
    req = MaglevEncryptionRequest(backend_pods=4, failed_backend_count=4)
    assert req.failed_backend_count == 2


def test_wireguard_outperforms_istio_mtls_throughput_per_core_by_over_3x() -> None:
    res = simulate_maglev_and_encryption(MaglevEncryptionRequest(mtu_bytes=1500, cpu_cores=16))
    by_mode = {p.mode: p for p in res.encryption_profiles}
    wg = by_mode["cilium_wireguard"]
    mtls = by_mode["istio_mtls"]
    assert wg.throughput_gbps_per_core > 10.0
    assert mtls.throughput_gbps_per_core < 4.0
    assert res.wireguard_vs_mtls_throughput_ratio > 3.0
    assert wg.userspace_buffer_copies == 0
    assert mtls.userspace_buffer_copies == 6


def test_wireguard_tail_latency_beats_envoy_mtls_by_over_10x() -> None:
    res = simulate_maglev_and_encryption(MaglevEncryptionRequest(mtu_bytes=1500))
    by_mode = {p.mode: p for p in res.encryption_profiles}
    assert by_mode["cilium_wireguard"].p99_latency_ms <= 0.25
    assert by_mode["istio_mtls"].p99_latency_ms >= 2.2
    assert res.wireguard_vs_mtls_p99_speedup > 10.0


def test_jumbo_frame_9000_mtu_improves_wireguard_and_mtls_throughput() -> None:
    std = simulate_maglev_and_encryption(MaglevEncryptionRequest(mtu_bytes=1500))
    jumbo = simulate_maglev_and_encryption(MaglevEncryptionRequest(mtu_bytes=9000))
    std_wg = next(p for p in std.encryption_profiles if p.mode == "cilium_wireguard")
    jmb_wg = next(p for p in jumbo.encryption_profiles if p.mode == "cilium_wireguard")
    assert jmb_wg.throughput_gbps_per_core > std_wg.throughput_gbps_per_core * 1.5
    assert jmb_wg.p99_latency_ms < std_wg.p99_latency_ms


def test_cilium_maglev_wireguard_configmap_yaml_contains_required_keys() -> None:
    yaml_cfg = generate_cilium_maglev_config_yaml(
        MaglevEncryptionRequest(table_size=2039, mtu_bytes=9000, encryption_mode="cilium_wireguard")
    )
    assert 'bpf-lb-algorithm: "maglev"' in yaml_cfg
    assert 'bpf-lb-maglev-table-size: "2039"' in yaml_cfg
    assert 'enable-wireguard: "true"' in yaml_cfg
    assert 'mtu: "9000"' in yaml_cfg


def test_api_mesh_maglev_encryption_endpoint_default_12_pods() -> None:
    r = client.post(
        "/api/v1/mesh/maglev-encryption",
        json={"backend_pods": 12, "failed_backend_count": 1, "table_size": 1021},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["healthy_backends_after"] == 11
    assert data["maglev_disruption_pct"] < 15.0
    assert data["modulo_disruption_pct"] > 80.0
    assert data["wireguard_vs_mtls_throughput_ratio"] > 3.0
    assert len(data["backends"]) == 12


def test_api_mesh_maglev_encryption_endpoint_16_pods_jumbo_mtu() -> None:
    r = client.post(
        "/api/v1/mesh/maglev-encryption",
        json={
            "backend_pods": 16,
            "failed_backend_count": 1,
            "table_size": 2039,
            "mtu_bytes": 9000,
            "cpu_cores": 32,
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert data["healthy_backends_after"] == 15
    assert data["maglev_disruption_pct"] < 10.0
    assert data["maglev_max_load_skew_pct"] < 1.2


def test_api_mesh_maglev_encryption_rejects_non_prime_table_size_422() -> None:
    r = client.post("/api/v1/mesh/maglev-encryption", json={"table_size": 1000})
    assert r.status_code == 422


def test_api_mesh_maglev_encryption_rejects_out_of_range_backends_422() -> None:
    r = client.post("/api/v1/mesh/maglev-encryption", json={"backend_pods": 99})
    assert r.status_code == 422
