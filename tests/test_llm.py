"""Unit tests for soc_agent.agent.llm (mocked Gemini/Ollama, cache, RPM, retry, FakeLLM)."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from google.genai import errors as genai_errors

from soc_agent.agent.llm import DiskLLMCache, FakeLLM, LLMClient, LLMClientProtocol, LLMError
from soc_agent.agent.prompts import PROMPT_VERSION
from soc_agent.config import Settings, get_settings


def _make_settings(tmp_path: Path, **overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "llm_backend": "gemini",
        "gemini_api_key": "fake-gemini-key",
        "gemini_model": "gemini-2.5-flash",
        "gemini_model_alt": "gemma-3-27b-it",
        "ollama_host": "http://localhost:11434",
        "ollama_model": None,
        "llm_cache_dir": tmp_path / "llm_cache",
        "llm_rpm": 15,
        "llm_max_retries": 3,
    }
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


class _FakeGeminiModels:
    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[dict] = []

    def generate_content(self, *, model: str, contents: object, config: object = None):
        self.calls.append({"model": model, "contents": contents, "config": config})
        return self._handler(model=model, contents=contents, config=config)


class _FakeGeminiSDKClient:
    def __init__(self, handler) -> None:
        self.models = _FakeGeminiModels(handler)


def test_config_reads_phase5a_env_vars(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("LLM_BACKEND", "ollama")
    monkeypatch.setenv("GEMINI_API_KEY", "test-gem-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_MODEL_ALT", "gemma-3-27b-it")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11434/")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.1:8b")
    monkeypatch.setenv("LLM_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LLM_RPM", "20")
    monkeypatch.setenv("LLM_MAX_RETRIES", "4")
    monkeypatch.setenv("LLM_TIMEOUT_S", "45.5")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse-key")

    settings = get_settings(env_file=tmp_path / "nonexistent.env")
    assert settings.llm_backend == "ollama"
    assert settings.gemini_api_key == "test-gem-key"
    assert settings.gemini_model == "gemini-2.5-flash"
    assert settings.gemini_model_alt == "gemma-3-27b-it"
    assert settings.ollama_host == "http://127.0.0.1:11434"
    assert settings.ollama_model == "llama3.1:8b"
    assert settings.llm_cache_dir == tmp_path / "cache"
    assert settings.llm_rpm == 20
    assert settings.llm_max_retries == 4
    assert settings.llm_timeout_s == 45.5
    assert settings.abuseipdb_api_key == "abuse-key"

    client = LLMClient(settings=settings)
    assert client.timeout_seconds == 45.5

    # Invalid/non-positive LLM_TIMEOUT_S falls back to default 60.0
    monkeypatch.setenv("LLM_TIMEOUT_S", "0")
    assert get_settings(env_file=tmp_path / "nonexistent.env").llm_timeout_s == 60.0
    monkeypatch.setenv("LLM_TIMEOUT_S", "not-a-number")
    assert get_settings(env_file=tmp_path / "nonexistent.env").llm_timeout_s == 60.0


def test_prompt_version_changes_cache_key_and_invalidates_old_entries(tmp_path: Path) -> None:
    k_default = DiskLLMCache.make_key("gemini-2.5-flash", "sys", "usr")
    k_v1 = DiskLLMCache.make_key("gemini-2.5-flash", "sys", "usr", prompt_version=PROMPT_VERSION)
    k_v2 = DiskLLMCache.make_key("gemini-2.5-flash", "sys", "usr", prompt_version="v2.0")
    assert k_default == k_v1
    assert k_v1 != k_v2

    calls = 0

    def handler(model: str, contents: object, config: object):
        nonlocal calls
        calls += 1
        return SimpleNamespace(text=f"resp-{calls}", usage_metadata=None)

    sdk = _FakeGeminiSDKClient(handler)
    c1 = LLMClient(settings=_make_settings(tmp_path), gemini_client=sdk, prompt_version="v1.0")
    c2 = LLMClient(settings=_make_settings(tmp_path), gemini_client=sdk, prompt_version="v2.0")
    assert c1.complete("sys", "usr").text == "resp-1"
    assert c1.complete("sys", "usr").cache_hit is True
    r_v2 = c2.complete("sys", "usr")
    assert r_v2.cache_hit is False
    assert r_v2.text == "resp-2"


def test_gemini_complete_metadata_gemma_alt_and_disk_cache(tmp_path: Path) -> None:
    def handler(model: str, contents: object, config: object):
        return SimpleNamespace(
            text=f'{{"model": "{model}"}}',
            usage_metadata=SimpleNamespace(
                prompt_token_count=120,
                candidates_token_count=30,
                total_token_count=150,
            ),
        )

    sdk = _FakeGeminiSDKClient(handler)
    client = LLMClient(settings=_make_settings(tmp_path), gemini_client=sdk)

    # First call misses cache and hits mocked Gemini SDK
    r1 = client.complete("system rule", "user payload")
    assert r1.text == '{"model": "gemini-2.5-flash"}'
    assert r1.model == "gemini-2.5-flash"
    assert r1.backend == "gemini"
    assert r1.input_tokens == 120
    assert r1.output_tokens == 30
    assert r1.total_tokens == 150
    assert r1.cache_hit is False
    assert r1.latency_ms >= 0.0
    assert len(sdk.models.calls) == 1
    assert sdk.models.calls[0]["config"].system_instruction == "system rule"

    # Second identical call hits disk cache (no extra SDK call)
    r2 = client.complete("system rule", "user payload")
    assert r2.cache_hit is True
    assert r2.text == r1.text
    assert r2.total_tokens == 150
    assert len(sdk.models.calls) == 1

    # Gemma alt model embeds system instruction into contents and uses a distinct cache key
    r3 = client.complete("system rule", "user payload", model="alt")
    assert r3.cache_hit is False
    assert r3.model == "gemma-3-27b-it"
    assert len(sdk.models.calls) == 2
    gemma_call = sdk.models.calls[1]
    assert gemma_call["config"].system_instruction is None
    assert "system rule" in str(gemma_call["contents"])
    assert "user payload" in str(gemma_call["contents"])


def test_gemini_retries_on_429_and_5xx_with_exponential_backoff(tmp_path: Path) -> None:
    attempts = 0
    sleeps: list[float] = []

    def handler(model: str, contents: object, config: object):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise genai_errors.APIError(429, {"error": {"message": "rate limited"}})
        if attempts == 2:
            raise genai_errors.APIError(503, {"error": {"message": "unavailable"}})
        return SimpleNamespace(text="ok after retry", usage_metadata=None)

    sdk = _FakeGeminiSDKClient(handler)
    client = LLMClient(
        settings=_make_settings(tmp_path, llm_max_retries=3, llm_rpm=0),
        gemini_client=sdk,
        base_backoff_seconds=0.5,
        sleep_fn=sleeps.append,
    )
    resp = client.complete("sys", "usr")
    assert resp.text == "ok after retry"
    assert attempts == 3
    assert sleeps == [0.5, 1.0]


def test_gemini_does_not_retry_400_and_raises_after_exhausting_retries(tmp_path: Path) -> None:
    sleeps: list[float] = []

    def bad_request_handler(model: str, contents: object, config: object):
        raise genai_errors.APIError(400, {"error": {"message": "bad request"}})

    client_400 = LLMClient(
        settings=_make_settings(tmp_path, llm_max_retries=3, llm_rpm=0),
        gemini_client=_FakeGeminiSDKClient(bad_request_handler),
        sleep_fn=sleeps.append,
    )
    with pytest.raises(LLMError):
        client_400.complete("sys", "usr")
    assert sleeps == []

    def always_429_handler(model: str, contents: object, config: object):
        raise genai_errors.APIError(429, {"error": {"message": "quota exceeded"}})

    sdk_429 = _FakeGeminiSDKClient(always_429_handler)
    client_429 = LLMClient(
        settings=_make_settings(tmp_path, llm_max_retries=2, llm_rpm=0),
        gemini_client=sdk_429,
        base_backoff_seconds=0.25,
        sleep_fn=sleeps.append,
    )
    with pytest.raises(LLMError):
        client_429.complete("sys", "usr")
    assert len(sdk_429.models.calls) == 3  # initial + 2 retries
    assert sleeps == [0.25, 0.5]


def test_rate_limiter_enforces_rpm_limit(tmp_path: Path) -> None:
    clock = [0.0]
    sleeps: list[float] = []

    def fake_time() -> float:
        return clock[0]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock[0] += seconds

    sdk = _FakeGeminiSDKClient(lambda **_: SimpleNamespace(text="ok", usage_metadata=None))
    client = LLMClient(
        settings=_make_settings(tmp_path, llm_rpm=2),
        use_cache=False,
        gemini_client=sdk,
        time_fn=fake_time,
        sleep_fn=fake_sleep,
    )

    client.complete("s", "1")
    client.complete("s", "2")
    client.complete("s", "3")

    assert sleeps == [60.0]


def test_ollama_requires_model_and_calls_chat_api(tmp_path: Path) -> None:
    with pytest.raises(LLMError, match="OLLAMA_MODEL"):
        LLMClient(settings=_make_settings(tmp_path, llm_backend="ollama", ollama_model=None))

    seen_payloads: list[dict] = []
    call_count = 0

    def transport_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        assert request.url.path == "/api/chat"
        import json

        seen_payloads.append(json.loads(request.content.decode("utf-8")))
        if call_count == 1:
            return httpx.Response(502, json={"error": "bad gateway"})
        return httpx.Response(
            200,
            json={
                "message": {"role": "assistant", "content": '{"verdict": "false_positive"}'},
                "prompt_eval_count": 40,
                "eval_count": 12,
            },
        )

    sleeps: list[float] = []
    http_client = httpx.Client(transport=httpx.MockTransport(transport_handler))
    client = LLMClient(
        settings=_make_settings(
            tmp_path,
            llm_backend="ollama",
            ollama_model="qwen2.5:7b",
            llm_rpm=0,
            llm_max_retries=2,
        ),
        http_client=http_client,
        base_backoff_seconds=0.1,
        sleep_fn=sleeps.append,
    )

    resp = client.complete("sys", "usr")
    assert resp.backend == "ollama"
    assert resp.model == "qwen2.5:7b"
    assert resp.text == '{"verdict": "false_positive"}'
    assert resp.input_tokens == 40
    assert resp.output_tokens == 12
    assert resp.total_tokens == 52
    assert sleeps == [0.1]
    assert seen_payloads[0]["model"] == "qwen2.5:7b"


def test_fake_llm_records_calls_and_supports_sequences_and_callables() -> None:
    fake = FakeLLM(["first", "second"])
    assert isinstance(fake, LLMClientProtocol)

    r1 = fake.complete("sys1", "usr1")
    r2 = fake.complete("sys2", "usr2", model="custom-model")
    assert r1.text == "first"
    assert r2.text == "second"
    assert r2.model == "custom-model"
    assert len(fake.calls) == 2

    callable_fake = FakeLLM(lambda s, u, m: f"{m}:{len(s)}:{len(u)}")
    r3 = callable_fake.complete("ab", "cde")
    assert r3.text == "fake-llm:2:3"
