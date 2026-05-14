from __future__ import annotations
import logging
from openai import OpenAI

from .config import Config


def create_agent_caller(client: OpenAI, config: Config):
    """Return a chat_complete wrapper with preset pre-bound from config."""
    def call(model: str, system: str, user: str, temperature: float = 0.1) -> str:
        return chat_complete(client, model, system, user, temperature, config.llm_preset)
    return call

logger = logging.getLogger(__name__)


def create_client(config: Config) -> OpenAI:
    """Return OpenAI-compatible client pointed at the configured provider."""
    return OpenAI(
        base_url=config.llm_base_url,
        api_key=config.llm_api_key,
    )


def chat_complete(
    client: OpenAI,
    model: str,
    system: str,
    user: str,
    temperature: float = 0.1,
    preset: str = "",
) -> str:
    logger.debug(
        "LLM call model=%s preset=%s sys_len=%d usr_len=%d",
        model, preset or "none", len(system), len(user),
    )
    extra: dict = {
        "repeat_penalty": 1.05,
        "top_p": 0.9,
        "top_k": 40,
    }
    if preset:
        extra["preset"] = preset
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": system},
            {"role": "user",   "content": user},
        ],
        temperature=temperature,
        extra_body=extra,
    )
    content = response.choices[0].message.content or ""
    # Strip any reasoning/thinking tags some models emit
    for tag in ("<think>", "</think>", "<reasoning>", "</reasoning>"):
        content = content.replace(tag, "")
    return content.strip()
