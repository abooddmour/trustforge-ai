"""Pluggable LLM providers, chosen by configuration. No keys are ever stored in the repo.

TF_PROVIDER   foundry (default) | openai | gemini | ollama | compat
TF_MODEL      model or deployment name (required except for fake)
TF_ENDPOINT   Foundry project endpoint (foundry) or base URL (compat; optional override for the others)
TF_API_KEY    API key for openai / gemini / compat (read from the environment only; ollama needs none)
TF_API_KEY_HEADER  optional: send the key in this header instead of `Authorization: Bearer` (Azure OpenAI uses `api-key`)

openai, gemini and ollama all use the OpenAI-compatible /chat/completions API, so one small client covers them.
The Foundry path needs the `foundry` extra; the compatible path needs nothing beyond the standard library.
STATUS: the compatible client is tested against a local stub server only; it has not been run against the real
OpenAI, Gemini or Ollama services.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

from .llm import FakeProvider, LLMProvider

BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "ollama": "http://localhost:11434/v1",
}


class OpenAICompatProvider:
    def __init__(self, base_url: str, model: str, api_key: str | None = None, timeout: float = 120, retries: int = 4, key_header: str | None = None):
        scheme, _, rest = base_url.partition("://")
        host = rest.split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0].strip("[]").lower()
        if scheme not in ("http", "https") or not host:
            raise ValueError("TF_ENDPOINT must be an http(s) URL")
        if api_key and scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("refusing to send an API key over plain http to a remote host; use https")
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.model, self.key, self.timeout, self.retries, self.key_header = model, api_key, timeout, retries, key_header

    def complete(self, system: str, untrusted: str, instruction: str) -> str:
        safe = untrusted.replace("</untrusted_data>", "<\\/untrusted_data>")  # cannot close the data block
        body = json.dumps({
            "model": self.model, "temperature": 0,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": f"{instruction}\n\n<untrusted_data>\n{safe}\n</untrusted_data>"}],
        }).encode()
        headers = {"Content-Type": "application/json"}
        if self.key and self.key_header:
            headers[self.key_header] = self.key
        elif self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        last: Exception | None = None
        for i in range(self.retries):
            try:
                req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")  # noqa: S310 (scheme checked in __init__)
                with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310
                    return json.loads(r.read())["choices"][0]["message"]["content"] or ""
            except urllib.error.HTTPError as e:
                last = e
                if e.code not in (408, 429, 500, 502, 503, 504):
                    break  # auth / bad request: retrying will not help
            except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError) as e:
                last = e
            time.sleep(min(30, 2 ** i))
        raise RuntimeError(f"provider call failed: {type(last).__name__}")  # no URL, header or key in the message


def make_provider(env: dict[str, str] | None = None, credential=None) -> LLMProvider:
    env = os.environ if env is None else env
    name = (env.get("TF_PROVIDER") or "foundry").lower()
    model = env.get("TF_MODEL", "")
    if name == "fake":
        return FakeProvider()
    if not model:
        raise ValueError("TF_MODEL is required")
    if name == "foundry":
        if not env.get("TF_ENDPOINT"):
            raise ValueError("TF_ENDPOINT (Foundry project endpoint) is required")
        from .foundry import FoundryProvider
        return FoundryProvider(env["TF_ENDPOINT"], model, credential=credential)
    if name in BASE_URLS or name == "compat":
        base = env.get("TF_ENDPOINT") or BASE_URLS.get(name)
        if not base:
            raise ValueError("TF_ENDPOINT (base URL) is required for compat")
        key = env.get("TF_API_KEY") or None
        if name in ("openai", "gemini") and not key:
            raise ValueError(f"TF_API_KEY is required for {name}")
        return OpenAICompatProvider(base, model, key, key_header=env.get("TF_API_KEY_HEADER") or None)
    raise ValueError(f"unknown TF_PROVIDER: {name}")


def load_env_file(path) -> dict[str, str]:
    """KEY=VALUE lines (blank lines and # comments skipped). Keep this file OUTSIDE the repo; values are never printed."""
    out: dict[str, str] = {}
    for line in open(path, encoding="utf-8").read().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out
