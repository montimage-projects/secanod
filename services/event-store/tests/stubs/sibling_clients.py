"""Small sibling-component stubs used only by the POC end-to-end test."""

import httpx


class EngineClientStub:
    """LLM Detection Engine stand-in for the documented windows contract."""

    def __init__(self, base_url: str):
        self.base_url = base_url

    def put_windows(self, entity: str, body: dict) -> dict:
        response = httpx.put(f"{self.base_url}/v1/windows/{entity}", json=body, timeout=5)
        response.raise_for_status()
        return response.json()

    def get_windows(self, entity: str) -> dict:
        response = httpx.get(f"{self.base_url}/v1/windows/{entity}", timeout=5)
        response.raise_for_status()
        return response.json()

    def put_baseline(self, entity: str, signal: str, body: dict) -> dict:
        response = httpx.put(f"{self.base_url}/v1/baselines/{entity}/{signal}", json=body, timeout=5)
        response.raise_for_status()
        return response.json()

    def get_baseline(self, entity: str, signal: str, **params) -> dict:
        response = httpx.get(f"{self.base_url}/v1/baselines/{entity}/{signal}", params=params, timeout=5)
        response.raise_for_status()
        return response.json()


class XaiClientStub:
    """XAI Module stand-in for the documented related-alerts contract."""

    def __init__(self, base_url: str):
        self.base_url = base_url

    def related(self, alert_id: str, window_seconds: int) -> dict:
        response = httpx.get(
            f"{self.base_url}/v1/related/{alert_id}", params={"window": window_seconds}, timeout=5
        )
        response.raise_for_status()
        return response.json()


class GatewayClientStub:
    """API Gateway stand-in for the documented search and stats contracts."""

    def __init__(self, base_url: str):
        self.base_url = base_url

    def alerts(self, **params) -> dict:
        response = httpx.get(f"{self.base_url}/v1/alerts", params=params, timeout=5)
        response.raise_for_status()
        return response.json()

    def stats(self, **params) -> dict:
        response = httpx.get(f"{self.base_url}/v1/stats", params=params, timeout=5)
        response.raise_for_status()
        return response.json()

    def submit_feedback(self, body: dict) -> dict:
        response = httpx.post(f"{self.base_url}/v1/feedback", json=body, timeout=5)
        response.raise_for_status()
        return response.json()

    def rule_feedback(self, rule_id: str, **params) -> dict:
        response = httpx.get(f"{self.base_url}/v1/rules/{rule_id}/feedback", params=params, timeout=5)
        response.raise_for_status()
        return response.json()
