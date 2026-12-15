"""Microsoft Foundry provider (azure-ai-projects >= 2.3, Responses/Conversations API).

STATUS: written against the official quickstart (learn.microsoft.com/azure/foundry/agents/quickstarts/prompt-agent,
checked 2026-12-13). NOT yet run against a live Foundry project; only the call shape is unit-tested with fakes.
"""
from __future__ import annotations

import hashlib
import threading


class _LockedCredential:
    """Serialises token requests so parallel workers share ONE sign-in instead of each asking for a device code."""

    def __init__(self, inner):
        self._inner, self._lock = inner, threading.Lock()

    def get_token(self, *scopes, **kw):
        with self._lock:
            return self._inner.get_token(*scopes, **kw)


class FoundryProvider:
    def __init__(self, endpoint: str, model: str, project=None, name_prefix: str = "trustforge", credential=None):
        if project is None:  # lazy import so the offline core needs no Azure packages
            from azure.ai.projects import AIProjectClient
            from azure.identity import DefaultAzureCredential
            project = AIProjectClient(endpoint=endpoint, credential=_LockedCredential(credential or DefaultAzureCredential()))
        self.project, self.model, self.prefix = project, model, name_prefix
        self._agents: dict[str, str] = {}
        self._lock = threading.Lock()

    def _agent(self, system: str) -> str:
        name = f"{self.prefix}-{hashlib.sha256(system.encode()).hexdigest()[:10]}"
        with self._lock:
            if system not in self._agents:
                from azure.ai.projects.models import PromptAgentDefinition  # needs the `foundry` extra
                self.project.agents.create_version(agent_name=name, definition=PromptAgentDefinition(model=self.model, instructions=system))
                self._agents[system] = name
        return name

    def complete(self, system: str, untrusted: str, instruction: str) -> str:
        openai = self.project.get_openai_client(agent_name=self._agent(system))
        conv = openai.conversations.create()  # fresh conversation per judgement: no cross-PR leakage
        safe = untrusted.replace("</untrusted_data>", "<\\/untrusted_data>")  # cannot close the data block
        resp = openai.responses.create(
            conversation=conv.id,
            input=f"{instruction}\n\n<untrusted_data>\n{safe}\n</untrusted_data>")
        return resp.output_text
