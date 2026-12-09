from pathlib import Path

DEPLOYMENT_TEMPLATE = (
    Path(__file__).resolve().parents[1] / "deploy/helm/secanod-api-gateway/templates/deployment.yaml"
)
PROBE_NAMES = ("startupProbe", "readinessProbe", "livenessProbe")


def probe_block(lines: list[str], probe_name: str) -> list[str]:
    probe_index = lines.index(f"          {probe_name}:")
    block = []
    for line in lines[probe_index + 1 :]:
        indent = len(line) - len(line.lstrip(" "))
        if indent <= 10:
            break
        block.append(line)
    return block


def test_kubernetes_probes_use_dependency_free_liveness_endpoint():
    lines = DEPLOYMENT_TEMPLATE.read_text(encoding="utf-8").splitlines()

    for probe_name in PROBE_NAMES:
        stripped = {line.strip() for line in probe_block(lines, probe_name)}
        assert "path: /livez" in stripped
        assert "path: /v1/health" not in stripped
        assert "path: /v1/config" not in stripped
