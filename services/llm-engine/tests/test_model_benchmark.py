import pytest

from secanod_llm_engine.model_benchmark import benchmark_registered_model, extract_label


def test_extract_label_accepts_json_and_unusual_text():
    assert extract_label('{"label":"heartbeat_flood","note":"é"}') == "heartbeat_flood"
    assert extract_label('prefix {"label":"normal"} suffix') == "normal"
    assert extract_label("not json") is None


def test_extract_label_scores_non_object_json_as_unparseable():
    assert extract_label('"normal"') is None
    assert extract_label("[]") is None
    assert extract_label('[{"label":"normal"}]') is None
    assert extract_label("42") is None
    assert extract_label("null") is None


def test_benchmark_scores_predictions_and_records_card(monkeypatch, tmp_path):
    from secanod_llm_engine.model_registry import ModelRegistry

    artifact = tmp_path / "artifact"
    artifact.write_text("x", encoding="utf-8")
    data = tmp_path / "train.jsonl"
    data.write_text('{"prompt":"p","response":"{}"}\n', encoding="utf-8")
    registry = ModelRegistry(tmp_path / "registry")
    registry.register(
        name="m",
        artifact=artifact,
        base_model="b",
        framework="llm-finetune",
        training_data=data,
        inference={"model": "ollama-m"},
    )
    test = tmp_path / "test.jsonl"
    test.write_text(
        '{"prompt":"p1","ground_truth_label":"normal"}\n'
        '{"prompt":"p2","ground_truth_label":"attack"}\n',
        encoding="utf-8",
    )
    answers = iter(['{"label":"normal"}', '{"label":"normal"}'])
    monkeypatch.setattr(
        "secanod_llm_engine.model_benchmark.generate_ollama", lambda *a, **k: next(answers)
    )
    report = benchmark_registered_model(
        registry_dir=tmp_path / "registry",
        name="m",
        version="v1",
        test_jsonl=test,
        output_dir=tmp_path / "reports",
        endpoint_url="http://127.0.0.1:11434",
    )
    assert report["accuracy"] == 0.5
    assert registry.get("m", "v1")["benchmarks"][0]["correct"] == 1
    assert (tmp_path / "reports" / report["run_id"] / "benchmark.json").exists()


def test_generate_ollama_wraps_http_failure(monkeypatch):
    import httpx

    from secanod_llm_engine.model_benchmark import generate_ollama

    def fail(*args, **kwargs):
        raise httpx.ConnectError("refused", request=httpx.Request("POST", "http://127.0.0.1"))

    monkeypatch.setattr(httpx, "post", fail)
    with pytest.raises(RuntimeError, match="check that Ollama is running"):
        generate_ollama("p", model="m", url="http://127.0.0.1:11434")
