"""FastAPI Service for Stratos eBPF Mesh Kernel Observability, XDP DDoS, Tetragon & Maglev Lab."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.ebpf_engine import (
    EBPF_PROGRAM_PRESETS,
    TETRAGON_ATTACK_PRESETS,
    FlamegraphRequest,
    FlamegraphResponse,
    LayerCycleBudgetRequest,
    LayerCycleBudgetResponse,
    MaglevEncryptionRequest,
    MaglevEncryptionResponse,
    MeshCompareRequest,
    MeshCompareResponse,
    TetragonAuditSuiteResponse,
    TetragonEvalRequest,
    TetragonEvalResponse,
    TetragonPolicyConfig,
    VerifierCheckRequest,
    VerifierCheckResponse,
    XdpDdosRequest,
    XdpDdosResponse,
    XdpTokenBucketRequest,
    XdpTokenBucketResponse,
    compare_service_mesh,
    evaluate_layer_cycle_budget,
    evaluate_tetragon_syscall,
    evaluate_xdp_token_bucket,
    generate_flamegraph,
    run_tetragon_audit_suite,
    simulate_maglev_and_encryption,
    simulate_xdp_ddos,
    verify_ebpf_program,
)

app = FastAPI(
    title="Stratos eBPF Mesh Kernel API",
    version="3.0.0",
    description=(
        "Deterministic Linux kernel eBPF Sockmap service mesh model, XDP NIC-driver DDoS "
        "mitigation simulator, static eBPF bytecode verifier, ring-buffer CPU profiler, "
        "Cilium Tetragon in-kernel runtime syscall enforcement, and Maglev L4 consistent "
        "hashing + kernel WireGuard encryption simulator."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check() -> dict[str, str]:
    return {
        "status": "healthy",
        "service": "stratos-ebpf-kernel",
        "kernel_model": "linux-6.8-ebpf-xdp-sockmap-tetragon-maglev",
        "version": "3.0.0",
    }


@app.get("/api/v1/verifier/presets")
def get_verifier_presets() -> dict[str, dict[str, str]]:
    return EBPF_PROGRAM_PRESETS


@app.post("/api/v1/mesh/compare", response_model=MeshCompareResponse)
def api_compare_mesh(req: MeshCompareRequest) -> MeshCompareResponse:
    return compare_service_mesh(req)


@app.post("/api/v1/mesh/maglev-encryption", response_model=MaglevEncryptionResponse)
def api_mesh_maglev_encryption(req: MaglevEncryptionRequest) -> MaglevEncryptionResponse:
    return simulate_maglev_and_encryption(req)


@app.post("/api/v1/xdp/simulate-ddos", response_model=XdpDdosResponse)
def api_simulate_ddos(req: XdpDdosRequest) -> XdpDdosResponse:
    return simulate_xdp_ddos(req)


@app.post("/api/v1/verifier/check", response_model=VerifierCheckResponse)
def api_verifier_check(req: VerifierCheckRequest) -> VerifierCheckResponse:
    return verify_ebpf_program(req)


@app.post("/api/v1/profile/flamegraph", response_model=FlamegraphResponse)
def api_profile_flamegraph(req: FlamegraphRequest) -> FlamegraphResponse:
    return generate_flamegraph(req)


@app.get("/api/v1/tetragon/presets")
def get_tetragon_presets() -> dict[str, dict[str, object]]:
    return TETRAGON_ATTACK_PRESETS


@app.post("/api/v1/tetragon/evaluate", response_model=TetragonEvalResponse)
def api_tetragon_evaluate(req: TetragonEvalRequest) -> TetragonEvalResponse:
    return evaluate_tetragon_syscall(req)


@app.post("/api/v1/tetragon/audit-suite", response_model=TetragonAuditSuiteResponse)
def api_tetragon_audit_suite(policy: TetragonPolicyConfig) -> TetragonAuditSuiteResponse:
    return run_tetragon_audit_suite(policy)


@app.post("/api/v1/xdp/cycle-budget", response_model=LayerCycleBudgetResponse)
def api_xdp_cycle_budget(req: LayerCycleBudgetRequest) -> LayerCycleBudgetResponse:
    return evaluate_layer_cycle_budget(req)


@app.post("/api/v1/xdp/token-bucket", response_model=XdpTokenBucketResponse)
def api_xdp_token_bucket(req: XdpTokenBucketRequest) -> XdpTokenBucketResponse:
    return evaluate_xdp_token_bucket(req)
