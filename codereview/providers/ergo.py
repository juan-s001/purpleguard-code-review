"""Amazon Ergo on Bedrock — Converse API.

Reuses juan's Bedrock harness pattern (see
101-ai/03-ai-engineering/harness-ergo-bedrock.md):
- region us-west-2, model id ``global.amazon.ergo-1.0`` (the *profile*
  id — the base ``amazon.ergo-1.0`` cannot be called directly)
- auth via bearer key env ``AWS_BEARER_TOKEN_BEDROCK`` (boto3 picks it
  up; if AccessDenied, the IAM policy also needs
  ``bedrock:CallWithBearerToken``)
- Ergo always reasons, so maxTokens is at least 8192 — never lower,
  and never set reasoning effort to none.

boto3 is imported lazily, so ``list-models`` and the other providers
work on a machine without boto3 installed. Only Ergo needs it:
``pip install boto3``.
"""

from __future__ import annotations

import os

from .base import MissingCredentialError, env_first

DEFAULT_MODEL = "global.amazon.ergo-1.0"
DEFAULT_REGION = "us-west-2"


class ErgoProvider:
    def __init__(self, model: str | None = None, region: str | None = None) -> None:
        self._model = model or env_first("ERGO_MODEL") or DEFAULT_MODEL
        self._region = region or env_first("AWS_REGION", "AWS_DEFAULT_REGION") or DEFAULT_REGION

    @property
    def name(self) -> str:
        return "ergo"

    @property
    def provider_name(self) -> str:
        return "Amazon Ergo (Bedrock)"

    @property
    def model(self) -> str:
        return self._model

    def required_env_vars(self) -> list[str]:
        return ["AWS_BEARER_TOKEN_BEDROCK"]

    def check_config(self) -> None:
        if not os.environ.get("AWS_BEARER_TOKEN_BEDROCK"):
            raise MissingCredentialError(self.provider_name, self.required_env_vars())

    def complete(self, prompt: str, system: str = "", max_tokens: int = 8192) -> str:
        self.check_config()
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError(
                "Ergo needs boto3, which is not installed. "
                "Run: pip install boto3"
            ) from exc
        # Ergo always reasons: never go below 8192 output tokens.
        max_tokens = max(max_tokens, 8192)
        client = boto3.client("bedrock-runtime", region_name=self._region)
        messages = [{"role": "user", "content": [{"text": prompt}]}]
        kwargs: dict = {
            "modelId": self._model,
            "messages": messages,
            "inferenceConfig": {"maxTokens": max_tokens, "temperature": 0.2},
        }
        if system:
            kwargs["system"] = [{"text": system}]
        resp = client.converse(**kwargs)
        try:
            blocks = resp["output"]["message"]["content"]
            return "".join(b.get("text", "") for b in blocks)
        except (KeyError, TypeError) as exc:
            raise RuntimeError(f"Ergo: unexpected response shape: {resp!r}"[:500]) from exc
