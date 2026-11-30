"""OpenAI-compatible JSON client used by agent nodes.

Orchestration, persistence and budgets live outside this module.  It only
performs one chat completion, validates the JSON against a Pydantic schema, and
allows at most one repair attempt.  Prompts and raw responses are hashed, never
logged.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from ..config import Settings

T = TypeVar("T", bound=BaseModel)
ChatCall = Callable[[list[dict[str, str]], bool], tuple[str, dict[str, Any]]]

_RETRYABLE_NAMES = frozenset(
    {
        "APITimeoutError",
        "APIConnectionError",
        "RateLimitError",
        "InternalServerError",
        "TimeoutError",
        "ConnectionError",
        "ReadTimeout",
        "ConnectTimeout",
    }
)


def _retryable_error(exc: Exception) -> bool:
    if type(exc).__name__ in _RETRYABLE_NAMES:
        return True
    status = getattr(exc, "status_code", None)
    if isinstance(status, int):
        return status == 429 or status >= 500
    return False


class LlmError(RuntimeError):
    pass


class LlmNotConfigured(LlmError):
    pass


class LlmSchemaError(LlmError):
    def __init__(self, message: str, usages: list["LlmUsage"] | None = None) -> None:
        super().__init__(message)
        self.usages = usages or []


@dataclass(frozen=True)
class LlmUsage:
    call_id: str
    model: str
    prompt_hash: str
    response_hash: str
    input_tokens: int
    output_tokens: int
    latency_ms: int
    finish_reason: str | None
    raw_text: str


@dataclass(frozen=True)
class LlmResult:
    output: BaseModel
    usages: list[LlmUsage]


class LlmClient(Protocol):
    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: type[T],
        agent: str,
    ) -> LlmResult: ...


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _messages_hash(messages: list[dict[str, str]]) -> str:
    return _hash(
        json.dumps(messages, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    )


def _extract_json(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("response contains no JSON object")
    return cleaned[start : end + 1]


class OpenAICompatibleClient:
    def __init__(
        self,
        settings: Settings,
        chat: ChatCall | None = None,
    ) -> None:
        self.settings = settings
        self._chat = chat
        self._client: Any = None

    def _openai_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise LlmNotConfigured("openai package is not installed") from exc
        self._client = OpenAI(
            api_key=self.settings.llm_api_key,
            base_url=self.settings.llm_base_url or None,
            timeout=self.settings.llm_timeout,
            max_retries=0,
        )
        return self._client

    def _chat_once(
        self, messages: list[dict[str, str]]
    ) -> tuple[str, dict[str, Any]]:
        if self._chat is not None:
            return self._chat(messages, self.settings.llm_json_mode)

        client = self._openai_client()
        kwargs: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": messages,
            "temperature": self.settings.llm_temperature,
            "max_tokens": self.settings.llm_max_tokens,
        }
        if self.settings.llm_json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        for attempt in range(3):
            try:
                response = client.chat.completions.create(**kwargs)
                break
            except Exception as exc:
                if attempt == 2 or not _retryable_error(exc):
                    raise LlmError(f"{type(exc).__name__}: {exc}") from exc
                time.sleep(0.5 * (2**attempt))
        else:
            raise LlmError("chat completion failed after retries")

        choice = response.choices[0]
        text = choice.message.content or ""
        usage = response.usage
        return text, {
            "model": getattr(response, "model", None) or self.settings.llm_model,
            "input_tokens": int(getattr(usage, "prompt_tokens", 0) or 0),
            "output_tokens": int(getattr(usage, "completion_tokens", 0) or 0),
            "finish_reason": getattr(choice, "finish_reason", None),
        }

    def _usage(
        self,
        text: str,
        raw: dict[str, Any],
        messages: list[dict[str, str]],
        latency_ms: int,
    ) -> LlmUsage:
        return LlmUsage(
            call_id=str(uuid.uuid4()),
            model=str(raw.get("model") or self.settings.llm_model),
            prompt_hash=_messages_hash(messages),
            response_hash=_hash(text),
            input_tokens=int(raw.get("input_tokens") or 0),
            output_tokens=int(raw.get("output_tokens") or 0),
            latency_ms=latency_ms,
            finish_reason=raw.get("finish_reason"),
            raw_text=text,
        )

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: type[T],
        agent: str,
    ) -> LlmResult:
        if self._chat is None and not self.settings.llm_api_key:
            raise LlmNotConfigured("SOC_LLM_API_KEY is not set")

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        usages: list[LlmUsage] = []
        last_error: str = ""

        for attempt in (1, 2):
            started = time.monotonic()
            text, raw = self._chat_once(messages)
            latency_ms = max(int((time.monotonic() - started) * 1000), 1)
            usage = self._usage(text, raw, messages, latency_ms)
            usages.append(usage)

            try:
                output = schema.model_validate_json(_extract_json(text))
            except (ValidationError, ValueError) as exc:
                last_error = str(exc)[:1200]
                if attempt == 2:
                    break
                messages = [
                    *messages,
                    {"role": "assistant", "content": text},
                    {
                        "role": "user",
                        "content": (
                            "上一次输出未通过 JSON Schema 校验：\n"
                            f"{last_error}\n"
                            "请只输出一个合法的 JSON 对象，不要解释，不要 Markdown。"
                        ),
                    },
                ]
                continue

            return LlmResult(output=output, usages=usages)

        raise LlmSchemaError(
            f"model output failed schema validation: {last_error}", usages
        )


def build_llm(settings: Settings) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(settings)
