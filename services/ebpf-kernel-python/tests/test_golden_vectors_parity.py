"""Cross-language parity tests locking Python FastAPI kernel engine against shared tests/golden_vectors.json."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.ebpf_engine import (
    EBPF_PROGRAM_PRESETS,
    LayerCycleBudgetRequest,
    MaglevEncryptionRequest,
    MeshCompareRequest,
    TetragonPolicyConfig,
    VerifierCheckRequest,
    XdpDdosRequest,
    XdpTokenBucketRequest,
    compare_service_mesh,
    evaluate_layer_cycle_budget,
    evaluate_xdp_token_bucket,
    run_tetragon_audit_suite,
    simulate_maglev_and_encryption,
    simulate_xdp_ddos,
    verify_ebpf_program,
)
from app.main import app

REPO_ROOT = Path(__file__).resolve().parents[3]
GOLDEN_PATH = REPO_ROOT / "tests" / "golden_vectors.json"
GOLDEN = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
client = TestClient(app)


def test_golden_vectors_schema_present() -> None:
    assert GOLDEN["schema_version"] == "11G.2.0"
    assert GOLDEN["service"] == "stratos-ebpf-mesh"
    total_vectors = (
        len(GOLDEN["mesh_comparison_vectors"])
        + len(GOLDEN["xdp_cycle_budget_vectors"])
        + len(GOLDEN["xdp_token_bucket_vectors"])
        + len(GOLDEN["xdp_ddos_vectors"])
        + len(GOLDEN["bpf_verifier_vectors"])
        + len(GOLDEN["maglev_wireguard_vectors"])
        + len(GOLDEN["tetragon_audit_vectors"])
    )
    assert total_vectors >= 25


@pytest.mark.parametrize(
    "vec",
    GOLDEN["mesh_comparison_vectors"],
    ids=[v["id"] for v in GOLDEN["mesh_comparison_vectors"]],
)
def test_mesh_comparison_golden_parity(vec: dict) -> None:
    res = compare_service_mesh(MeshCompareRequest(**vec["input"]))
    exp = vec["expected"]
    assert res.ebpf_sockmap.p50_latency_us == pytest.approx(exp["ebpf_p50_us"], abs=0.05)
    assert res.ebpf_sockmap.p99_latency_us == pytest.approx(exp["ebpf_p99_us"], abs=0.05)
    assert res.ebpf_sockmap.p99_latency_ms == pytest.approx(exp["ebpf_p99_ms"], abs=0.002)
    assert res.istio_sidecar.p50_latency_us == pytest.approx(exp["sidecar_p50_us"], abs=0.05)
    assert res.istio_sidecar.p99_latency_us == pytest.approx(exp["sidecar_p99_us"], abs=0.05)
    assert res.istio_sidecar.p99_latency_ms == pytest.approx(exp["sidecar_p99_ms"], abs=0.002)
    assert res.p99_speedup_factor == pytest.approx(exp["p99_speedup_factor"], abs=0.05)
    assert res.p99_latency_saved_ms == pytest.approx(exp["p99_latency_saved_ms"], abs=0.005)
    assert res.ebpf_sockmap.cluster_memory_mb == pytest.approx(exp["ebpf_memory_mb"], abs=0.1)
    assert res.istio_sidecar.cluster_memory_mb == pytest.approx(exp["sidecar_memory_mb"], abs=0.1)
    assert res.memory_reduction_pct == pytest.approx(exp["memory_reduction_pct"], abs=0.05)
    assert res.ebpf_sockmap.socket_buffer_copies == exp["ebpf_buffer_copies"]
    assert res.istio_sidecar.socket_buffer_copies == exp["sidecar_buffer_copies"]
    assert res.ebpf_sockmap.tcp_ip_stack_traversals == exp["ebpf_tcp_traversals"]
    assert res.istio_sidecar.tcp_ip_stack_traversals == exp["sidecar_tcp_traversals"]


@pytest.mark.parametrize(
    "vec",
    GOLDEN["xdp_cycle_budget_vectors"],
    ids=[v["id"] for v in GOLDEN["xdp_cycle_budget_vectors"]],
)
def test_xdp_cycle_budget_golden_parity(vec: dict) -> None:
    res = evaluate_layer_cycle_budget(LayerCycleBudgetRequest(**vec["input"]))
    exp = vec["expected"]
    assert res.packet_size_bytes == exp["packet_size_bytes"]
    assert res.wire_rate_max_mpps == pytest.approx(exp["wire_rate_max_mpps"], abs=0.05)
    assert res.xdp_vs_tc_cycle_ratio == pytest.approx(exp["xdp_vs_tc_cycle_ratio"], abs=0.05)
    assert res.xdp_vs_iptables_cycle_ratio == pytest.approx(exp["xdp_vs_iptables_cycle_ratio"], abs=0.05)
    assert res.xdp_vs_envoy_cycle_ratio == pytest.approx(exp["xdp_vs_envoy_cycle_ratio"], abs=0.1)

    by_layer = {item.layer: item for item in res.layers}
    for layer_key, exp_layer in exp["layers"].items():
        actual = by_layer[layer_key]
        assert actual.ns_per_packet == pytest.approx(exp_layer["ns_per_packet"], abs=0.05)
        assert actual.cpu_cycles_per_packet == pytest.approx(exp_layer["cpu_cycles_per_packet"], abs=0.1)
        assert actual.single_core_max_mpps == pytest.approx(exp_layer["single_core_max_mpps"], abs=0.05)
        assert actual.effective_capacity_mpps == pytest.approx(exp_layer["effective_capacity_mpps"], abs=0.05)
        assert actual.wire_rate_coverage_pct == pytest.approx(exp_layer["wire_rate_coverage_pct"], abs=0.05)
        assert actual.sk_buff_allocated is exp_layer["sk_buff_allocated"]


@pytest.mark.parametrize(
    "vec",
    GOLDEN["xdp_token_bucket_vectors"],
    ids=[v["id"] for v in GOLDEN["xdp_token_bucket_vectors"]],
)
def test_xdp_token_bucket_golden_parity(vec: dict) -> None:
    res = evaluate_xdp_token_bucket(XdpTokenBucketRequest(**vec["input"]))
    exp = vec["expected"]
    assert res.total_syn_packets_m == pytest.approx(exp["total_syn_packets_m"], abs=0.01)
    assert res.available_tokens_m == pytest.approx(exp["available_tokens_m"], abs=0.01)
    assert res.passed_packets_m == pytest.approx(exp["passed_packets_m"], abs=0.01)
    assert res.dropped_packets_m == pytest.approx(exp["dropped_packets_m"], abs=0.01)
    assert res.drop_ratio_pct == pytest.approx(exp["drop_ratio_pct"], abs=0.05)
    assert res.pass_ratio_pct == pytest.approx(exp["pass_ratio_pct"], abs=0.05)
    assert res.effective_drop_mpps == pytest.approx(exp["effective_drop_mpps"], abs=0.05)
    assert res.xdp_cycles_per_drop == pytest.approx(exp["xdp_cycles_per_drop"], abs=0.1)
    assert res.iptables_cycles_per_drop == pytest.approx(exp["iptables_cycles_per_drop"], abs=0.1)
    assert res.cycle_savings_factor == pytest.approx(exp["cycle_savings_factor"], abs=0.05)
    assert res.sk_buff_slab_saved_gb_per_sec == pytest.approx(exp["sk_buff_slab_saved_gb_per_sec"], abs=0.01)
    assert res.verdict == exp["verdict"]


@pytest.mark.parametrize(
    "vec",
    GOLDEN["xdp_ddos_vectors"],
    ids=[v["id"] for v in GOLDEN["xdp_ddos_vectors"]],
)
def test_xdp_ddos_golden_parity(vec: dict) -> None:
    res = simulate_xdp_ddos(XdpDdosRequest(**vec["input"]))
    exp = vec["expected"]
    by_layer = {item.layer: item for item in res.layers}
    assert res.wire_rate_max_mpps == pytest.approx(exp["wire_rate_max_mpps"], abs=0.05)
    assert res.xdp_vs_iptables_capacity_ratio == pytest.approx(exp["xdp_vs_iptables_capacity_ratio"], abs=0.1)
    assert by_layer["xdp_native"].status == exp["xdp_status"]
    assert by_layer["xdp_native"].ns_per_packet == pytest.approx(exp["xdp_ns_per_packet"], abs=0.05)
    assert by_layer["xdp_native"].pod_cpu_saturation_pct == pytest.approx(exp["xdp_pod_cpu_pct"], abs=0.2)
    assert by_layer["xdp_native"].legitimate_delivery_pct == pytest.approx(exp["xdp_legit_delivery_pct"], abs=0.2)
    assert by_layer["tc_ebpf"].status == exp["tc_status"]
    assert by_layer["iptables_raw"].status == exp["ipt_status"]
    assert by_layer["iptables_raw"].collapse_threshold_mpps == pytest.approx(exp["ipt_collapse_mpps"], abs=0.05)
    assert by_layer["iptables_raw"].pod_cpu_saturation_pct == pytest.approx(exp["ipt_pod_cpu_pct"], abs=0.2)
    assert by_layer["userspace_envoy"].status == exp["envoy_status"]


@pytest.mark.parametrize(
    "vec",
    GOLDEN["bpf_verifier_vectors"],
    ids=[v["id"] for v in GOLDEN["bpf_verifier_vectors"]],
)
def test_bpf_verifier_golden_parity(vec: dict) -> None:
    preset = EBPF_PROGRAM_PRESETS[vec["id"]]
    res = verify_ebpf_program(
        VerifierCheckRequest(source_code=preset["code"], program_name=vec["program_name"])
    )
    exp = vec["expected"]
    assert res.verdict == exp["verdict"]
    assert res.program_section == exp["program_section"]
    assert res.stack_bytes_used == exp["stack_bytes_used"]
    assert res.max_stack_bytes == exp["max_stack_bytes"]
    assert res.estimated_insns == exp["estimated_insns"]
    assert [v.code for v in res.violations] == exp["violation_codes"]


@pytest.mark.parametrize(
    "vec",
    GOLDEN["maglev_wireguard_vectors"],
    ids=[v["id"] for v in GOLDEN["maglev_wireguard_vectors"]],
)
def test_maglev_wireguard_golden_parity(vec: dict) -> None:
    res = simulate_maglev_and_encryption(MaglevEncryptionRequest(**vec["input"]))
    exp = vec["expected"]
    assert res.healthy_backends_after == exp["healthy_backends_after"]
    assert res.maglev_disrupted_flows == exp["maglev_disrupted_flows"]
    assert res.maglev_disruption_pct == pytest.approx(exp["maglev_disruption_pct"], abs=0.05)
    assert res.modulo_disrupted_flows == exp["modulo_disrupted_flows"]
    assert res.modulo_disruption_pct == pytest.approx(exp["modulo_disruption_pct"], abs=0.05)
    assert res.disruption_reduction_factor == pytest.approx(exp["disruption_reduction_factor"], abs=0.05)
    assert res.maglev_max_load_skew_pct == pytest.approx(exp["maglev_max_load_skew_pct"], abs=0.05)
    by_mode = {m.mode: m for m in res.encryption_profiles}
    assert by_mode["cilium_wireguard"].throughput_gbps_per_core == pytest.approx(exp["wireguard_gbps_core"], abs=0.1)
    assert by_mode["istio_mtls"].throughput_gbps_per_core == pytest.approx(exp["mtls_gbps_core"], abs=0.1)
    assert res.wireguard_vs_mtls_p99_speedup == pytest.approx(exp["wireguard_vs_mtls_p99_speedup"], abs=0.05)


@pytest.mark.parametrize(
    "vec",
    GOLDEN["tetragon_audit_vectors"],
    ids=[v["id"] for v in GOLDEN["tetragon_audit_vectors"]],
)
def test_tetragon_audit_golden_parity(vec: dict) -> None:
    res = run_tetragon_audit_suite(TetragonPolicyConfig(**vec["policy"]))
    exp = vec["expected"]
    assert res.zero_trust_posture_score == exp["zero_trust_posture_score"]
    assert res.compliance_grade == exp["compliance_grade"]
    assert res.threats_blocked_in_kernel == exp["threats_blocked_in_kernel"]
    assert res.threats_leaked == exp["threats_leaked"]


# ---------------------------------------------------------------------------
# FastAPI Endpoint Integration Tests for Wave 11 Cycle Budget & Token Bucket
# ---------------------------------------------------------------------------


def test_api_xdp_cycle_budget_400gbe() -> None:
    resp = client.post(
        "/api/v1/xdp/cycle-budget",
        json={"attack_vector": "syn_flood", "nic_speed_gbps": 400, "cpu_cores": 16, "cpu_ghz": 3.0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["wire_rate_max_mpps"] == pytest.approx(595.24, abs=0.05)
    assert body["xdp_vs_iptables_cycle_ratio"] == pytest.approx(48.57, abs=0.05)
    assert len(body["layers"]) == 4


def test_api_xdp_cycle_budget_validation_422() -> None:
    resp = client.post(
        "/api/v1/xdp/cycle-budget",
        json={"attack_vector": "syn_flood", "nic_speed_gbps": 999, "cpu_cores": 16, "cpu_ghz": 3.0},
    )
    assert resp.status_code == 422


def test_api_xdp_token_bucket_shield_holding() -> None:
    resp = client.post(
        "/api/v1/xdp/token-bucket",
        json={
            "incoming_syn_mpps": 25.0,
            "refill_rate_mpps": 0.5,
            "burst_tokens_millions": 0.25,
            "window_seconds": 1.0,
            "cpu_ghz": 3.0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "XDP_SHIELD_HOLDING"
    assert body["drop_ratio_pct"] == pytest.approx(97.0, abs=0.05)
    assert body["sk_buff_slab_saved_gb_per_sec"] == pytest.approx(6.208, abs=0.01)


def test_api_xdp_token_bucket_nominal_pass_through() -> None:
    resp = client.post(
        "/api/v1/xdp/token-bucket",
        json={
            "incoming_syn_mpps": 0.3,
            "refill_rate_mpps": 0.5,
            "burst_tokens_millions": 0.25,
            "window_seconds": 1.0,
            "cpu_ghz": 3.0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "NOMINAL_PASS_THROUGH"
    assert body["dropped_packets_m"] == 0.0


def test_api_xdp_token_bucket_validation_422() -> None:
    resp = client.post(
        "/api/v1/xdp/token-bucket",
        json={"incoming_syn_mpps": -5.0, "refill_rate_mpps": 0.5, "burst_tokens_millions": 0.25},
    )
    assert resp.status_code == 422


def test_api_xdp_ddos_accepts_400gbe() -> None:
    resp = client.post(
        "/api/v1/xdp/simulate-ddos",
        json={
            "attack_pps_millions": 40.0,
            "legitimate_pps_millions": 1.0,
            "attack_vector": "syn_flood",
            "nic_speed_gbps": 400,
            "cpu_cores": 16,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["wire_rate_max_mpps"] == pytest.approx(595.24, abs=0.05)
    assert body["xdp_vs_iptables_capacity_ratio"] == pytest.approx(176.72, abs=0.1)


def test_wave11_frontend_css_anti_scroll_trap_and_zero_blur() -> None:
    css_path = REPO_ROOT / "web" / "stratos-console" / "src" / "styles" / "stratos.css"
    css_text = css_path.read_text(encoding="utf-8")
    assert "overflow-x: clip" in css_text
    assert not re.search(r"backdrop-filter\s*:", css_text, re.I)
    assert not re.search(r"overscroll-behavior\s*:\s*contain", css_text, re.I)
    assert not re.search(r"scroll-behavior\s*:\s*smooth", css_text, re.I)
