"""FastAPI Service for Stratos eBPF Mesh Kernel Observability & XDP DDoS Lab."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.ebpf_engine import (
    EBPF_PROGRAM_PRESETS,
    FlamegraphRequest,
    FlamegraphResponse,
    MeshCompareRequest,
    MeshCompareResponse,
    VerifierCheckRequest,
    VerifierCheckResponse,
    XdpDdosRequest,
    XdpDdosResponse,
    compare_service_mesh,
    generate_flamegraph,
    simulate_xdp_ddos,
    verify_ebpf_program,
)

app = FastAPI(
    title="Stratos eBPF Mesh Kernel API",
    version="1.0.0",
    description=(
        "Deterministic Linux kernel eBPF Sockmap service mesh model, XDP NIC-driver DDoS "
        "mitigation simulator, static eBPF bytecode verifier, and ring-buffer CPU profiler."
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
        "kernel_model": "linux-6.8-ebpf-xdp-sockmap",
        "version": "1.0.0",
    }


@app.get("/api/v1/verifier/presets")
def get_verifier_presets() -> dict[str, dict[str, str]]:
    return EBPF_PROGRAM_PRESETS


@app.post("/api/v1/mesh/compare", response_model=MeshCompareResponse)
def api_compare_mesh(req: MeshCompareRequest) -> MeshCompareResponse:
    return compare_service_mesh(req)


@app.post("/api/v1/xdp/simulate-ddos", response_model=XdpDdosResponse)
def api_simulate_ddos(req: XdpDdosRequest) -> XdpDdosResponse:
    return simulate_xdp_ddos(req)


@app.post("/api/v1/verifier/check", response_model=VerifierCheckResponse)
def api_verifier_check(req: VerifierCheckRequest) -> VerifierCheckResponse:
    return verify_ebpf_program(req)


@app.post("/api/v1/profile/flamegraph", response_model=FlamegraphResponse)
def api_profile_flamegraph(req: FlamegraphRequest) -> FlamegraphResponse:
    return generate_flamegraph(req)
