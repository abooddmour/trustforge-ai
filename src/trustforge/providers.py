"""Pluggable LLM providers, chosen by configuration. No keys are ever stored in the repo.

TF_PROVIDER   ollama | groq | gemini | openai | foundry | compat, or an ordered list such as "ollama,groq"
              (the next provider is tried only when the previous one fails; a failure never becomes a PASS)
TF_MODEL      model or deployment name (required except for fake)
TF_ENDPOINT   Foundry project endpoint (foundry) or base URL (compat; optional override for the others)
TF_API_KEY    API key for groq / gemini / openai / compat (read from the environment only; local ollama needs none)
TF_<NAME>_MODEL, TF_<NAME>_ENDPOINT, TF_<NAME>_API_KEY  per-provider settings for a list (e.g. TF_GROQ_API_KEY)
TF_API_KEY_HEADER  optional: send the key in this header instead of `Authorization: Bearer` (Azure OpenAI uses `api-key`)

ollama, groq, gemini and openai all use the OpenAI-compatible /chat/completions API, so one small client covers them.
Plain http is accepted only for this machine (localhost); every remote endpoint must use https.
The Foundry path needs the `foundry` extra; the compatible path needs nothing beyond the standard library.
STATUS: the compatible client is tested against a local stub server only; it has not been run against the real
OpenAI, Groq, Gemini or Ollama services.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .llm import FakeProvider, LLMProvider

BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "ollama": "http://localhost:11434/v1",
    "groq": "https://api.groq.com/openai/v1",
}
NEEDS_KEY = ("openai", "gemini", "groq")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the API key and the code to a host nobody configured, and let it answer."""

    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)  # this machine: never via a proxy


class OpenAICompatProvider:
    def __init__(self, base_url: str, model: str, api_key: str | None = None, timeout: float = 120, retries: int = 4, key_header: str | None = None):
        try:
            u = urllib.parse.urlsplit(base_url.strip())
            host = (u.hostname or "").lower()
        except ValueError as e:
            raise ValueError("TF_ENDPOINT must be an http(s) URL") from e
        scheme = u.scheme.lower()
        if scheme not in ("http", "https") or not host:
            raise ValueError("TF_ENDPOINT must be an http(s) URL")
        if u.username or u.password or u.fragment or u.query:
            raise ValueError("TF_ENDPOINT must not contain credentials, a query or a fragment")
        if scheme == "http" and host not in LOCAL_HOSTS:
            raise ValueError("refusing plain http to a remote host (code and keys would travel unencrypted); use https")
        self.opener = _LOCAL_OPENER if host in LOCAL_HOSTS else _OPENER
        base_url = urllib.parse.urlunsplit((scheme, u.netloc, u.path, "", ""))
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
                with self.opener.open(req, timeout=self.timeout) as r:
                    return json.loads(r.read())["choices"][0]["message"]["content"] or ""
            except urllib.error.HTTPError as e:
                last = e
                if e.code not in (408, 429, 500, 502, 503, 504):
                    break  # auth / bad request: retrying will not help
            except (urllib.error.URLError, TimeoutError, KeyError, IndexError, ValueError) as e:
                last = e
            time.sleep(min(30, 2 ** i))
        raise RuntimeError(f"provider call failed: {type(last).__name__}")  # no URL, header or key in the message


class FallbackProvider:
    """Try providers in order; the next one is used only if the previous one raised. If all fail, the caller's
    fail-closed handling applies (the claim stays UNVERIFIED and the gate answers REVIEW, never PASS)."""

    def __init__(self, providers: list[LLMProvider]):
        if not providers:
            raise ValueError("no providers configured")
        self.providers = providers

    def complete(self, system: str, untrusted: str, instruction: str) -> str:
        for p in self.providers:
            try:
                return p.complete(system, untrusted, instruction)
            except Exception:  # noqa: BLE001, S112 - availability only: try the next configured provider
                continue
        raise RuntimeError("all configured providers failed")


def _one(name: str, env, credential, scoped: bool) -> LLMProvider:
    def get(key: str) -> str:
        own = env.get(f"TF_{name.upper()}_{key}")
        return own if own else ("" if scoped else env.get(f"TF_{key}", ""))

    if name == "fake":
        return FakeProvider()
    model = get("MODEL") or (env.get("TF_MODEL", "") if scoped else "")
    if not model:
        raise ValueError(f"TF_MODEL (or TF_{name.upper()}_MODEL) is required for {name}")
    if name == "foundry":
        if not get("ENDPOINT"):
            raise ValueError("TF_ENDPOINT (Foundry project endpoint) is required")
        from .foundry import FoundryProvider
        return FoundryProvider(get("ENDPOINT"), model, credential=credential)
    if name in BASE_URLS or name == "compat":
        base = get("ENDPOINT") or BASE_URLS.get(name)
        if not base:
            raise ValueError("TF_ENDPOINT (base URL) is required for compat")
        key = get("API_KEY") or None
        if name in NEEDS_KEY and not key:
            raise ValueError(f"TF_API_KEY (or TF_{name.upper()}_API_KEY) is required for {name}")
        return OpenAICompatProvider(base, model, key, key_header=get("API_KEY_HEADER") or None)
    raise ValueError(f"unknown TF_PROVIDER: {name}")


def make_provider(env: dict[str, str] | None = None, credential=None) -> LLMProvider:
    env = os.environ if env is None else env
    names = [n.strip().lower() for n in (env.get("TF_PROVIDER") or "ollama").split(",") if n.strip()]
    if len(names) == 1:
        return _one(names[0], env, credential, scoped=False)
    # a list: endpoints and keys must be set per provider, so a key meant for one service never reaches another
    return FallbackProvider([_one(n, env, credential, scoped=True) for n in names])


def load_env_file(path) -> dict[str, str]:
    """KEY=VALUE lines (blank lines and # comments skipped). Keep this file OUTSIDE the repo; values are never printed."""
    out: dict[str, str] = {}
    for line in open(path, encoding="utf-8").read().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out
