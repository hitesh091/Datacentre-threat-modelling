"""Unified LangChain/LangGraph Gemini model factory with rate limiting & cost telemetry.

Overview
--------
Powers every LangGraph agent across `exp1`..`exp5` and lets Google AI Pro
subscribers run experiments seamlessly via EITHER:
  1. `google_ai_studio`: Standard `ChatGoogleGenerativeAI` (`GEMINI_API_KEY` from AI Studio)
  2. `gemini_cli`: Custom `GeminiCLIChatModel(BaseChatModel)` calling `@google/gemini-cli`
     in headless JSON mode (`gemini -m <model> -p <prompt> --output-format json`) using
     your Google Account OAuth session.

Key Classes, Constants & Functions
----------------------------------
- `MODEL_PRICING_PER_1M`: Reference USD/1M token rates for normalized Bake-Off cost plots.
- `CallTelemetry` & `UsageTracker`: Thread-safe call logger tracking tokens, latency,
  and normalized USD cost (`record()`, `summary()`).
- `RateLimiter`: Thread-safe RPM spacing guard preventing 429 bursts on free/OAuth tiers.
- `GeminiCLIChatModel`: LangChain `BaseChatModel` adapter wrapping `@google/gemini-cli`.
- `_TrackerCallback`: LangChain callback recording token usage & call latency.
- `build_chat_model(model_name, provider, temperature)`: Factory returning the configured LLM.
- `invoke_structured(llm, schema, system_prompt, user_prompt, ...)`: Uses native
  `with_structured_output()` where supported, falling back to JSON-Schema prompting,
  exponential backoff (`tenacity`), Pydantic validation, and 1 automatic self-repair pass.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
import warnings
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, List, Optional, Type, TypeVar

from dotenv import load_dotenv
from langchain_core.callbacks import BaseCallbackHandler, CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import BaseModel
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

load_dotenv()

TModel = TypeVar("TModel", bound=BaseModel)


# Reference public API pricing (USD per 1M tokens) for cost-vs-quality comparisons.
# Even when running on free tier or Google AI Pro OAuth, tracking equivalent token-cost
# lets the Architecture Bake-Off plot quality vs normalized compute cost fairly.
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "gemini-3.8-flash": (0.75, 3.75),
    "gemini-4-hydrogen": (1.50, 7.50),
    "gemini-2.5-flash": (0.30, 2.50),
    "gemini-2.5-pro": (1.25, 10.00),
}


@dataclass
class CallTelemetry:
    experiment: str
    setup: str
    model: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    latency_s: float
    estimated_cost_usd: float


class UsageTracker:
    """Thread-safe token, latency, and normalized-cost tracker across LangGraph nodes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.calls: list[CallTelemetry] = []
        self._warned_unknown_models: set[str] = set()

    def record(
        self,
        *,
        experiment: str,
        setup: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        latency_s: float,
    ) -> None:
        if model not in MODEL_PRICING_PER_1M:
            with self._lock:
                if model not in self._warned_unknown_models:
                    self._warned_unknown_models.add(model)
                    warnings.warn(
                        f"Model '{model}' not in MODEL_PRICING_PER_1M; falling back to default (0.30, 1.20) USD/1M.",
                        stacklevel=2,
                    )
        in_rate, out_rate = MODEL_PRICING_PER_1M.get(model, (0.30, 1.20))
        cost = (input_tokens * in_rate + output_tokens * out_rate) / 1_000_000.0
        entry = CallTelemetry(
            experiment=experiment,
            setup=setup,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=input_tokens + output_tokens,
            latency_s=round(latency_s, 3),
            estimated_cost_usd=round(cost, 6),
        )
        with self._lock:
            self.calls.append(entry)

    def summary(self, experiment: str | None = None, setup: str | None = None) -> dict[str, Any]:
        with self._lock:
            rows = [
                c
                for c in self.calls
                if (experiment is None or c.experiment == experiment)
                and (setup is None or c.setup == setup)
            ]
        return {
            "num_calls": len(rows),
            "input_tokens": sum(r.input_tokens for r in rows),
            "output_tokens": sum(r.output_tokens for r in rows),
            "total_tokens": sum(r.total_tokens for r in rows),
            "total_latency_s": round(sum(r.latency_s for r in rows), 3),
            "estimated_cost_usd": round(sum(r.estimated_cost_usd for r in rows), 6),
            "raw_calls": [asdict(r) for r in rows],
        }


class RateLimiter:
    """Simple spacing throttle so free-tier / Google AI Pro OAuth calls stay under RPM caps."""

    def __init__(self, rpm: int = 8) -> None:
        self.min_interval = 60.0 / max(1, rpm)
        self._lock = threading.Lock()
        self._last_ts = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_ts
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last_ts = time.monotonic()


class _RateLimitExceeded(Exception):
    pass


def _messages_to_text(messages: list[BaseMessage]) -> str:
    parts: list[str] = []
    for m in messages:
        role = m.type.upper()
        content = m.content if isinstance(m.content, str) else json.dumps(m.content)
        parts.append(f"[{role}]\n{content}")
    return "\n\n".join(parts)


class GeminiCLIChatModel(BaseChatModel):
    """LangChain BaseChatModel adapter invoking `@google/gemini-cli` in headless JSON mode.

    Designed for users who hold a Google AI Pro subscription and authenticate via
    `gemini` OAuth login ("Login with Google") instead of paid Cloud billing.
    """

    model_name: str = "gemini-3.8-flash"
    rpm_limit: int = 3
    timeout_s: int = 180

    @property
    def _llm_type(self) -> str:
        return "gemini-cli-oauth"

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> ChatResult:
        exe = shutil.which("gemini")
        if not exe:
            raise RuntimeError(
                "Gemini CLI (`gemini`) was not found on PATH. Install Node.js and "
                "`npm install -g @google/gemini-cli`, run `gemini` once to complete Google OAuth login, "
                "or switch TM_PROVIDER=google_ai_studio with GEMINI_API_KEY."
            )
        prompt_text = _messages_to_text(messages)
        # Avoid Windows cmd.exe 8191-char command-line truncation by piping long prompts via stdin
        if len(prompt_text) > 7000:
            cmd = [exe, "-m", self.model_name, "-p", "Follow the instructions and input provided on stdin.", "--output-format", "json"]
            stdin_payload: Optional[str] = prompt_text
        else:
            cmd = [exe, "-m", self.model_name, "-p", prompt_text, "--output-format", "json"]
            stdin_payload = None
        t0 = time.monotonic()
        proc = subprocess.run(
            cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=self.timeout_s,
            check=False,
        )
        latency = time.monotonic() - t0
        if proc.returncode != 0:
            stderr = proc.stderr.strip()
            if "429" in stderr or "RESOURCE_EXHAUSTED" in stderr:
                raise _RateLimitExceeded(stderr)
            raise RuntimeError(f"Gemini CLI exited with {proc.returncode}: {stderr[:400]}")

        raw = proc.stdout.strip()
        text_out = raw
        usage_meta = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
        try:
            payload = json.loads(raw)
            text_out = payload.get("response") or payload.get("text") or raw
            stats = payload.get("stats", {}).get("models", {})
            for model_stats in stats.values():
                tokens = model_stats.get("tokens", {})
                usage_meta["input_tokens"] += int(tokens.get("prompt", 0))
                usage_meta["output_tokens"] += int(tokens.get("candidates", 0))
                usage_meta["total_tokens"] += int(tokens.get("total", 0))
        except json.JSONDecodeError:
            pass

        msg = AIMessage(
            content=text_out,
            usage_metadata=usage_meta,
            response_metadata={"latency_s": latency, "provider": "gemini_cli"},
        )
        return ChatResult(generations=[ChatGeneration(message=msg)])


class _TrackerCallback(BaseCallbackHandler):
    def __init__(self, tracker: UsageTracker, experiment: str, setup: str, model_name: str) -> None:
        self.tracker = tracker
        self.experiment = experiment
        self.setup = setup
        self.model_name = model_name
        self._start = 0.0

    def on_llm_start(self, *args: Any, **kwargs: Any) -> None:
        self._start = time.monotonic()

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        latency = time.monotonic() - self._start if self._start else 0.0
        in_tok = out_tok = 0
        for gen_list in getattr(response, "generations", []):
            for gen in gen_list:
                msg = getattr(gen, "message", None)
                um = getattr(msg, "usage_metadata", None) or {}
                in_tok += int(um.get("input_tokens", 0))
                out_tok += int(um.get("output_tokens", 0))
                if not um:
                    rm = getattr(msg, "response_metadata", None) or {}
                    tu = rm.get("token_usage") or rm.get("usage_metadata") or {}
                    in_tok += int(tu.get("prompt_tokens", tu.get("prompt_token_count", 0)))
                    out_tok += int(tu.get("completion_tokens", tu.get("candidates_token_count", 0)))
        if in_tok > 0 or out_tok > 0:
            self.tracker.record(
                experiment=self.experiment,
                setup=self.setup,
                model=self.model_name,
                input_tokens=in_tok,
                output_tokens=out_tok,
                latency_s=latency,
            )


def build_chat_model(
    model_name: str = "gemini-3.8-flash",
    provider: Optional[str] = None,
    temperature: float = 0.2,
) -> BaseChatModel:
    """Create a LangChain BaseChatModel for either Google AI Studio API or Gemini CLI OAuth."""
    chosen = (provider or os.getenv("TM_PROVIDER", "google_ai_studio")).strip().lower()
    if chosen == "gemini_cli":
        return GeminiCLIChatModel(
            model_name=model_name,
            rpm_limit=int(os.getenv("TM_RPM_LIMIT", "3")),
        )

    from langchain_google_genai import ChatGoogleGenerativeAI

    api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not api_key or api_key == "your_gemini_api_key_here":
        raise EnvironmentError(
            "GEMINI_API_KEY is not set. Create a free key at https://aistudio.google.com/apikey "
            "(using your Google account) and put it in TM/.env, OR set TM_PROVIDER=gemini_cli."
        )
    return ChatGoogleGenerativeAI(
        model=model_name,
        google_api_key=api_key,
        temperature=temperature,
        max_retries=int(os.getenv("TM_MAX_RETRIES", "3")),
    )


def prepare_doc_context(text: str, max_chars: int = 60000, label: str = "document") -> str:
    """Return text bounded to `max_chars`, emitting a warning instead of silent truncation."""
    if len(text) <= max_chars:
        return text
    warnings.warn(
        f"Truncated {label} from {len(text):,} to {max_chars:,} chars.",
        stacklevel=2,
    )
    return text[:max_chars]


def load_checkpoint(path: Path) -> dict[str, Any] | None:
    """Read a JSON checkpoint file if present and valid."""
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_checkpoint(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write a JSON checkpoint file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(path)


def _extract_json_block(text: str) -> str:
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if fenced:
        return fenced.group(1).strip()
    start_obj = text.find("{")
    end_obj = text.rfind("}")
    if start_obj != -1 and end_obj > start_obj:
        return text[start_obj : end_obj + 1]
    return text.strip()


@retry(
    retry=retry_if_exception_type(_RateLimitExceeded),
    wait=wait_exponential(multiplier=2, min=4, max=60),
    stop=stop_after_attempt(5),
)
def _invoke_with_backoff(
    llm: BaseChatModel,
    messages: list[BaseMessage],
    rate_limiter: RateLimiter,
    callbacks: list[BaseCallbackHandler] | None = None,
) -> AIMessage:
    rate_limiter.wait()
    try:
        res = llm.invoke(messages, config={"callbacks": callbacks or []})
        return res  # type: ignore[return-value]
    except Exception as exc:
        msg = str(exc)
        if "429" in msg or "RESOURCE_EXHAUSTED" in msg or "quota" in msg.lower():
            raise _RateLimitExceeded(msg) from exc
        raise


def invoke_structured(
    llm: BaseChatModel,
    schema: Type[TModel],
    system_prompt: str,
    user_prompt: str,
    *,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
    experiment: str,
    setup: str,
    model_name: str,
) -> TModel:
    """Invoke any LangChain BaseChatModel and reliably validate into a Pydantic schema.

    Uses native `with_structured_output` for ChatGoogleGenerativeAI first, falling back
    to explicit JSON-Schema prompting + validation + one repair attempt if needed
    (necessary for Gemini CLI OAuth or complex nested outputs).
    """
    cb = _TrackerCallback(tracker, experiment, setup, model_name)

    if not isinstance(llm, GeminiCLIChatModel):
        calls_before = len(tracker.calls)
        try:
            structured_llm = llm.with_structured_output(schema)
            rate_limiter.wait()
            t0 = time.monotonic()
            parsed = structured_llm.invoke(
                [SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)],
                config={"callbacks": [cb]},
            )
            if isinstance(parsed, schema):
                # Ensure telemetry is logged even if structured wrapper omits usage metadata
                if len(tracker.calls) == calls_before:
                    schema_len = len(json.dumps(schema.model_json_schema()))
                    tracker.record(
                        experiment=experiment,
                        setup=setup,
                        model=model_name,
                        input_tokens=max(1, (len(system_prompt) + len(user_prompt) + schema_len) // 4),
                        output_tokens=max(1, len(parsed.model_dump_json()) // 4),
                        latency_s=time.monotonic() - t0,
                    )
                return parsed
        except Exception as exc:
            if "429" in str(exc) or "RESOURCE_EXHAUSTED" in str(exc):
                time.sleep(8)

    schema_json = json.dumps(schema.model_json_schema(), indent=2)
    json_sys = (
        f"{system_prompt}\n\n"
        "CRITICAL OUTPUT FORMAT: Return ONLY valid JSON conforming strictly to this JSON Schema. "
        "Do not include commentary outside the JSON object.\n"
        f"```json\n{schema_json}\n```"
    )
    messages: list[BaseMessage] = [SystemMessage(content=json_sys), HumanMessage(content=user_prompt)]
    calls_before = len(tracker.calls)
    t0 = time.monotonic()
    reply = _invoke_with_backoff(llm, messages, rate_limiter, callbacks=[cb])
    raw_text = reply.content if isinstance(reply.content, str) else json.dumps(reply.content)
    if len(tracker.calls) == calls_before:
        tracker.record(
            experiment=experiment,
            setup=setup,
            model=model_name,
            input_tokens=max(1, (len(json_sys) + len(user_prompt)) // 4),
            output_tokens=max(1, len(raw_text) // 4),
            latency_s=time.monotonic() - t0,
        )

    try:
        return schema.model_validate_json(_extract_json_block(raw_text))
    except Exception as first_err:
        repair_prompt = (
            f"Your previous JSON failed Pydantic validation:\n{first_err}\n\n"
            f"Original output:\n{raw_text[:4000]}\n\n"
            "Fix and return ONLY valid JSON matching the schema."
        )
        calls_before_repair = len(tracker.calls)
        t_rep = time.monotonic()
        reply2 = _invoke_with_backoff(
            llm,
            [SystemMessage(content=json_sys), HumanMessage(content=repair_prompt)],
            rate_limiter,
            callbacks=[cb],
        )
        raw2 = reply2.content if isinstance(reply2.content, str) else json.dumps(reply2.content)
        if len(tracker.calls) == calls_before_repair:
            tracker.record(
                experiment=experiment,
                setup=setup,
                model=model_name,
                input_tokens=max(1, (len(json_sys) + len(repair_prompt)) // 4),
                output_tokens=max(1, len(raw2) // 4),
                latency_s=time.monotonic() - t_rep,
            )
        return schema.model_validate_json(_extract_json_block(raw2))
