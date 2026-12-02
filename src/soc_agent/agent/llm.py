"""
soc_agent.agent.llm
===================
Unified LLM client with disk caching, RPM rate limiting, exponential backoff
retries, Gemini/Gemma + conditional Ollama backends, and ``FakeLLM`` for tests.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

import httpx
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types
from pydantic import BaseModel, Field

from soc_agent.agent.prompts import PROMPT_VERSION
from soc_agent.config import Settings, get_settings


class LLMError(RuntimeError):
    """Raised when an LLM backend is misconfigured or fails unrecoverably."""


class LLMResponse(BaseModel):
    """Structured response and telemetry metadata returned by ``complete``."""

    text: str
    model: str
    backend: str
    latency_ms: float = Field(ge=0.0)
    input_tokens: int | None = Field(default=None, ge=0)
    output_tokens: int | None = Field(default=None, ge=0)
    total_tokens: int | None = Field(default=None, ge=0)
    cache_hit: bool = False


@runtime_checkable
class LLMClientProtocol(Protocol):
    """Common interface implemented by live LLM clients and ``FakeLLM``."""

    def complete(self, system: str, user: str, model: str | None = None) -> LLMResponse:
        """Return a completion for ``(system, user)`` using ``model`` or the configured default."""
        ...


class RateLimiter:
    """Thread-safe sliding-window requests-per-minute (RPM) rate limiter."""

    def __init__(
        self,
        rpm: int,
        *,
        window_seconds: float = 60.0,
        time_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.rpm = rpm
        self.window_seconds = window_seconds
        self._time_fn = time_fn
        self._sleep_fn = sleep_fn
        self._timestamps: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        """Block until a request slot is available under the configured RPM limit."""
        if self.rpm <= 0:
            return

        while True:
            sleep_for = 0.0
            with self._lock:
                now = self._time_fn()
                cutoff = now - self.window_seconds
                while self._timestamps and self._timestamps[0] <= cutoff:
                    self._timestamps.popleft()
                if len(self._timestamps) < self.rpm:
                    self._timestamps.append(now)
                    return
                oldest = self._timestamps[0]
                sleep_for = max(0.0, (oldest + self.window_seconds) - now)
            if sleep_for > 0:
                self._sleep_fn(sleep_for)


class DiskLLMCache:
    """JSON disk cache keyed by ``(prompt_version, model, sha256(system, user))``."""

    def __init__(self, cache_dir: Path | str) -> None:
        self.cache_dir = Path(cache_dir)

    @staticmethod
    def make_key(
        model: str,
        system: str,
        user: str,
        *,
        prompt_version: str = PROMPT_VERSION,
    ) -> str:
        """Compute deterministic SHA-256 key over prompt version, model, system, and user prompt."""
        payload = json.dumps(
            {
                "prompt_version": prompt_version,
                "model": model,
                "system": system,
                "user": user,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def get(
        self,
        model: str,
        system: str,
        user: str,
        *,
        prompt_version: str = PROMPT_VERSION,
    ) -> LLMResponse | None:
        """Return cached ``LLMResponse`` with ``cache_hit=True`` if present, else ``None``."""
        key = self.make_key(model, system, user, prompt_version=prompt_version)
        path = self.cache_dir / f"{key}.json"
        if not path.exists():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            resp = LLMResponse.model_validate(raw)
            return resp.model_copy(update={"cache_hit": True})
        except Exception:
            return None

    def put(
        self,
        model: str,
        system: str,
        user: str,
        response: LLMResponse,
        *,
        prompt_version: str = PROMPT_VERSION,
    ) -> Path:
        """Persist ``response`` to disk under the deterministic key for ``(prompt_version, model, system, user)``."""
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        key = self.make_key(model, system, user, prompt_version=prompt_version)
        path = self.cache_dir / f"{key}.json"
        data = response.model_copy(update={"cache_hit": False}).model_dump(mode="json")
        tmp_path = path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp_path.replace(path)
        return path


def _extract_status_code(exc: BaseException) -> int | None:
    """Return HTTP status code for known SDK/HTTP exceptions if available."""
    if isinstance(exc, genai_errors.APIError):
        code = getattr(exc, "code", None)
        if isinstance(code, int):
            return code
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code
    code = getattr(exc, "status_code", None)
    if isinstance(code, int):
        return code
    code = getattr(exc, "code", None)
    if isinstance(code, int):
        return code
    return None


def _is_retryable_error(exc: BaseException) -> bool:
    """Return True for HTTP 429, 5xx errors, or transient HTTP transport timeouts."""
    if isinstance(exc, (httpx.TimeoutException, httpx.ConnectError)):
        return True
    status_code = _extract_status_code(exc)
    if status_code is None:
        return False
    return status_code == 429 or 500 <= status_code < 600


class LLMClient:
    """
    Unified LLM client supporting Gemini/Gemma (via ``google-genai``) and
    conditional Ollama (via HTTP ``/api/chat``), with disk caching, RPM rate
    limiting, and exponential-backoff retries on 429/5xx errors.
    """

    def __init__(
        self,
        *,
        backend: Literal["gemini", "ollama"] | None = None,
        settings: Settings | None = None,
        cache_dir: Path | str | None = None,
        use_cache: bool = True,
        rpm: int | None = None,
        max_retries: int | None = None,
        base_backoff_seconds: float = 1.0,
        timeout_seconds: float | None = None,
        prompt_version: str = PROMPT_VERSION,
        gemini_client: Any | None = None,
        http_client: httpx.Client | None = None,
        time_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings or get_settings()
        self.backend: Literal["gemini", "ollama"] = backend or self.settings.llm_backend

        if self.backend == "ollama" and not self.settings.ollama_model:
            raise LLMError(
                "OLLAMA_MODEL must be set in .env or environment to use the ollama backend."
            )

        resolved_cache_dir = Path(cache_dir) if cache_dir is not None else self.settings.llm_cache_dir
        self.cache: DiskLLMCache | None = DiskLLMCache(resolved_cache_dir) if use_cache else None

        resolved_rpm = self.settings.llm_rpm if rpm is None else rpm
        self.rate_limiter = RateLimiter(
            resolved_rpm,
            time_fn=time_fn,
            sleep_fn=sleep_fn,
        )
        self.max_retries = self.settings.llm_max_retries if max_retries is None else max(0, max_retries)
        self.base_backoff_seconds = max(0.0, base_backoff_seconds)
        resolved_timeout = self.settings.llm_timeout_s if timeout_seconds is None else float(timeout_seconds)
        self.timeout_seconds = max(1.0, resolved_timeout)
        self.prompt_version = prompt_version
        self._gemini_client = gemini_client
        self._http_client = http_client
        self._time_fn = time_fn
        self._sleep_fn = sleep_fn

    def resolve_model(self, model: str | None = None) -> str:
        """Resolve an explicit model name, ``'alt'`` alias, or backend default."""
        if model == "alt":
            if self.backend == "gemini" and self.settings.gemini_model_alt:
                return self.settings.gemini_model_alt
            raise LLMError("GEMINI_MODEL_ALT is not configured.")
        if model is not None and model.strip():
            return model.strip()
        if self.backend == "gemini":
            return self.settings.gemini_model
        if self.settings.ollama_model:
            return self.settings.ollama_model
        raise LLMError("OLLAMA_MODEL is not configured.")

    def _get_gemini_client(self) -> Any:
        if self._gemini_client is None:
            if not self.settings.gemini_api_key:
                raise LLMError("GEMINI_API_KEY is required for the gemini backend.")
            self._gemini_client = genai.Client(
                api_key=self.settings.gemini_api_key,
                http_options=genai_types.HttpOptions(
                    timeout=int(max(1.0, self.timeout_seconds) * 1000),
                    retry_options=genai_types.HttpRetryOptions(attempts=1),
                ),
            )
        return self._gemini_client

    def _call_gemini(self, system: str, user: str, model: str) -> tuple[str, int | None, int | None, int | None]:
        client = self._get_gemini_client()
        # Gemma models served on Gemini API do not accept developer/system instructions
        # separately, so embed system instructions in contents when targeting Gemma.
        if "gemma" in model.lower():
            contents = f"System instructions:\n{system}\n\n{user}" if system.strip() else user
            config = genai_types.GenerateContentConfig(temperature=0.0)
        else:
            contents = user
            config = genai_types.GenerateContentConfig(
                system_instruction=system or None,
                temperature=0.0,
            )

        response = client.models.generate_content(
            model=model,
            contents=contents,
            config=config,
        )
        text = getattr(response, "text", None)
        if text is None:
            text = ""
        usage = getattr(response, "usage_metadata", None)
        in_tok = getattr(usage, "prompt_token_count", None) if usage is not None else None
        out_tok = getattr(usage, "candidates_token_count", None) if usage is not None else None
        tot_tok = getattr(usage, "total_token_count", None) if usage is not None else None
        return str(text), in_tok, out_tok, tot_tok

    def _call_ollama(self, system: str, user: str, model: str) -> tuple[str, int | None, int | None, int | None]:
        if not self.settings.ollama_model:
            raise LLMError("OLLAMA_MODEL must be set to use the ollama backend.")
        url = f"{self.settings.ollama_host.rstrip('/')}/api/chat"
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "options": {"temperature": 0.0},
        }
        if self._http_client is not None:
            resp = self._http_client.post(url, json=payload, timeout=self.timeout_seconds)
        else:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
        message = data.get("message") or {}
        text = str(message.get("content", ""))
        in_tok = data.get("prompt_eval_count")
        out_tok = data.get("eval_count")
        tot_tok = (
            (int(in_tok) + int(out_tok))
            if isinstance(in_tok, int) and isinstance(out_tok, int)
            else None
        )
        return text, in_tok if isinstance(in_tok, int) else None, out_tok if isinstance(out_tok, int) else None, tot_tok

    def _invoke_backend(self, system: str, user: str, model: str) -> tuple[str, int | None, int | None, int | None]:
        if self.backend == "gemini":
            return self._call_gemini(system, user, model)
        if self.backend == "ollama":
            return self._call_ollama(system, user, model)
        raise LLMError(f"Unsupported LLM backend: {self.backend}")

    def complete(self, system: str, user: str, model: str | None = None) -> LLMResponse:
        """
        Complete ``(system, user)`` via the configured backend with caching,
        rate limiting, and exponential-backoff retries on 429/5xx errors.
        """
        resolved_model = self.resolve_model(model)
        started = self._time_fn()

        if self.cache is not None:
            cached = self.cache.get(
                resolved_model,
                system,
                user,
                prompt_version=self.prompt_version,
            )
            if cached is not None:
                elapsed_ms = max(0.0, (self._time_fn() - started) * 1000.0)
                return cached.model_copy(update={"cache_hit": True, "latency_ms": round(elapsed_ms, 3)})

        last_exc: BaseException | None = None
        for attempt in range(self.max_retries + 1):
            self.rate_limiter.acquire()
            try:
                text, in_tok, out_tok, tot_tok = self._invoke_backend(system, user, resolved_model)
                elapsed_ms = max(0.0, (self._time_fn() - started) * 1000.0)
                result = LLMResponse(
                    text=text,
                    model=resolved_model,
                    backend=self.backend,
                    latency_ms=round(elapsed_ms, 3),
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    total_tokens=tot_tok,
                    cache_hit=False,
                )
                if self.cache is not None:
                    self.cache.put(
                        resolved_model,
                        system,
                        user,
                        result,
                        prompt_version=self.prompt_version,
                    )
                return result
            except LLMError:
                raise
            except Exception as exc:
                last_exc = exc
                if attempt < self.max_retries and _is_retryable_error(exc):
                    delay = self.base_backoff_seconds * (2**attempt)
                    if delay > 0:
                        self._sleep_fn(delay)
                    continue
                raise LLMError(f"{self.backend} completion failed for {resolved_model}: {exc}") from exc

        raise LLMError(f"{self.backend} completion failed after retries: {last_exc}")


class FakeLLM:
    """Deterministic in-memory mock LLM implementing ``complete(system, user, model=None)``."""

    def __init__(
        self,
        responses: str | Iterable[str | BaseException] | Callable[[str, str, str], str] | None = None,
        *,
        default_model: str = "fake-llm",
        backend: str = "fake",
        latency_ms: float = 1.0,
    ) -> None:
        self.default_model = default_model
        self.backend = backend
        self.latency_ms = latency_ms
        self.calls: list[dict[str, str]] = []
        self._callable: Callable[[str, str, str], str] | None = None
        self._queue: list[str | BaseException] = []
        self._fallback_text = '{"verdict": "needs_review", "severity": "low", "confidence": 0.5, "mitre_technique": null, "reasoning": "FakeLLM default response", "evidence": [], "recommended_actions": ["Review alert manually"], "needs_human": true}'

        if callable(responses):
            self._callable = responses
        elif isinstance(responses, str):
            self._queue = [responses]
        elif responses is not None:
            self._queue = list(responses)

    def complete(self, system: str, user: str, model: str | None = None) -> LLMResponse:
        """Record the prompt call and return the scripted or computed fake response."""
        resolved_model = (model or self.default_model).strip() or self.default_model
        self.calls.append({"system": system, "user": user, "model": resolved_model})

        if self._callable is not None:
            text = self._callable(system, user, resolved_model)
        elif self._queue:
            item = self._queue.pop(0) if len(self._queue) > 1 else self._queue[0]
            if isinstance(item, BaseException):
                raise item
            text = str(item)
        else:
            text = self._fallback_text

        in_tokens = max(1, (len(system) + len(user)) // 4)
        out_tokens = max(1, len(text) // 4)
        return LLMResponse(
            text=text,
            model=resolved_model,
            backend=self.backend,
            latency_ms=self.latency_ms,
            input_tokens=in_tokens,
            output_tokens=out_tokens,
            total_tokens=in_tokens + out_tokens,
            cache_hit=False,
        )


def create_llm_client(settings: Settings | None = None, **kwargs: Any) -> LLMClient:
    """Create a configured ``LLMClient`` from ``Settings``."""
    return LLMClient(settings=settings, **kwargs)
