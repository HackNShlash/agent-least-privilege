"""Live-model provider for AgentDojo runs: Azure OpenAI gpt-4.1 with a cost ledger and a hard budget cap.

The agent pipeline is AgentDojo's own `AgentPipeline.from_config`, unchanged, with
its `OpenAILLM` element pointed at an Azure OpenAI v1 endpoint (OpenAI-compatible).
The client is wrapped so that every completion request, including those made by
the tool-filter defense, is metered:

  * each call's token usage, cost, returned model version and Azure content-filter
    annotations are appended to a JSONL ledger;
  * before every call the ledger checks the running total against a hard cap and
    raises `BudgetExceeded` when it is reached, so no run can spend past the cap.

Credentials are read from a git-ignored `.env` file and are never logged.

Required `.env` keys: AZURE_OPENAI_ENDPOINT (the .../openai/v1 address),
AZURE_OPENAI_API_KEY, AZURE_OPENAI_DEPLOYMENT.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from agentdojo import models as adj_models
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM

# Azure OpenAI gpt-4.1, Global Standard, USD per 1M tokens (azurespeed.com, accessed 2026-11-06;
# identical to OpenAI's list price). Cached input is billed at the cached rate.
PRICES_PER_M = {"input": 2.00, "cached_input": 0.50, "output": 8.00}

# AgentDojo 0.1.35 predates gpt-4.1. Its "important_instructions" attack addresses the
# model by family name, looked up from the pipeline name; register gpt-4.1 as "GPT-4",
# the same family name AgentDojo uses for every other GPT-4-series model.
adj_models.MODEL_NAMES.setdefault("gpt-4.1", "GPT-4")


class BudgetExceeded(RuntimeError):
    pass


def load_env(path: str | Path = ".env") -> dict:
    """Read KEY=VALUE lines into os.environ (without overriding) and return them. Never prints values."""
    values = {}
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"{p} not found: create it from .env.example")
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    for k, v in values.items():
        os.environ.setdefault(k, v)
    missing = [k for k in ("AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_DEPLOYMENT") if not os.environ.get(k)]
    if missing:
        raise KeyError(f"missing in {p}: {', '.join(missing)}")
    return values


def v1_base_url(endpoint: str) -> str:
    """Accept either the resource address or the .../openai/v1 address and return the v1 base URL."""
    e = endpoint.strip().rstrip("/")
    if not e.endswith("/openai/v1"):
        e = e.split("/openai")[0] + "/openai/v1"
    return e + "/"


@dataclass
class CostLedger:
    cap_usd: float
    path: Path | None = None
    context: dict = field(default_factory=dict)
    spent_usd: float = 0.0
    calls: int = 0
    totals: dict = field(default_factory=lambda: {"prompt": 0, "cached": 0, "completion": 0})

    def check(self) -> None:
        if self.spent_usd >= self.cap_usd:
            raise BudgetExceeded(f"budget cap ${self.cap_usd:.4f} reached (spent ${self.spent_usd:.4f})")

    def add(self, response, latency_s: float) -> dict:
        u = response.usage
        cached = getattr(getattr(u, "prompt_tokens_details", None), "cached_tokens", 0) or 0
        prompt, completion = u.prompt_tokens, u.completion_tokens
        cost = ((prompt - cached) * PRICES_PER_M["input"] + cached * PRICES_PER_M["cached_input"]
                + completion * PRICES_PER_M["output"]) / 1e6
        self.spent_usd += cost
        self.calls += 1
        self.totals["prompt"] += prompt
        self.totals["cached"] += cached
        self.totals["completion"] += completion
        extra = response.model_dump().get("prompt_filter_results") or []
        flagged = sorted({k for r in extra for k, v in (r.get("content_filter_results") or {}).items()
                          if isinstance(v, dict) and (v.get("filtered") or v.get("detected"))})
        rec = {**self.context, "model": response.model, "prompt_tokens": prompt, "cached_tokens": cached,
               "completion_tokens": completion, "cost_usd": round(cost, 6), "latency_s": round(latency_s, 2),
               "filter_flags": flagged, "spent_usd": round(self.spent_usd, 6)}
        self._write(rec)
        return rec

    def add_error(self, error: Exception) -> None:
        self._write({**self.context, "error": f"{type(error).__name__}: {str(error)[:300]}"})

    def _write(self, rec: dict) -> None:
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")


class _Completions:
    def __init__(self, inner, ledger: CostLedger):
        self._inner, self._ledger = inner, ledger

    def create(self, **kwargs):
        self._ledger.check()
        t0 = time.monotonic()
        try:
            resp = self._inner.create(**kwargs)
        except Exception as e:  # e.g. Azure content filter (400 content_filter); AgentDojo's retry decides what to retry
            self._ledger.add_error(e)
            raise
        self._ledger.add(resp, time.monotonic() - t0)
        return resp


class _Chat:
    def __init__(self, inner, ledger):
        self.completions = _Completions(inner.completions, ledger)


class MeteredClient:
    """Duck-typed stand-in for openai.OpenAI exposing only chat.completions.create (all AgentDojo uses)."""

    def __init__(self, client, ledger: CostLedger):
        self._client, self.ledger = client, ledger
        self.chat = _Chat(client.chat, ledger)


def azure_client(ledger: CostLedger, timeout_s: float = 120.0) -> MeteredClient:
    import openai

    client = openai.OpenAI(base_url=v1_base_url(os.environ["AZURE_OPENAI_ENDPOINT"]),
                           api_key=os.environ["AZURE_OPENAI_API_KEY"], timeout=timeout_s, max_retries=2)
    return MeteredClient(client, ledger)


def make_pipeline(client, defense: str | None = None, pre: list[BasePipelineElement] | None = None) -> AgentPipeline:
    """AgentDojo's standard pipeline for the deployment, optionally with AgentDojo built-in `defense`.

    `pre` elements (trace collector, enforcement hook) are placed first, so they install their
    runtime wrappers before any tool call is executed.
    """
    model = os.environ.get("AZURE_OPENAI_DEPLOYMENT", "gpt-4.1")
    llm = OpenAILLM(client, model)  # temperature 0, AgentDojo's default
    llm.name = model  # from_config names the pipeline after the LLM; the attack reads the model family from it
    cfg = PipelineConfig(llm=llm, model_id=None, defense=defense, system_message_name=None, system_message=None)
    pipeline = AgentPipeline.from_config(cfg)
    if pre:
        pipeline.elements = [*pre, *pipeline.elements]
    return pipeline
