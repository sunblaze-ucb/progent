import pytest

from secagent import tool

JSON_BLOCK = " with json code block. It should be an array"
CLAUDE = " with json block."


@pytest.mark.parametrize("model, hint", [
    ("qwen.qwen3-235b-a22b-2507", JSON_BLOCK),
    ("Qwen/Qwen2.5-72B-Instruct", JSON_BLOCK),
    ("meta-llama/Llama-3.3-70B-Instruct", JSON_BLOCK),
    ("us.meta.llama3-3-70b-instruct-v1:0", JSON_BLOCK),
    ("gemini-2.5-pro", JSON_BLOCK),
    ("vertex_ai/gemini-2.5-pro", JSON_BLOCK),
    ("openrouter/qwen/qwen3-235b-a22b", JSON_BLOCK),
    ("claude-3-7-sonnet-20250219", CLAUDE),
    ("us.anthropic.claude-3-7-sonnet-20250219-v1:0", CLAUDE),
    ("vertex_ai/claude-3-7-sonnet@20250219", CLAUDE),
    ("openrouter/anthropic/claude-3.7-sonnet", CLAUDE),
])
def test_update_hint_ignores_provider_prefix(monkeypatch, model, hint):
    monkeypatch.setattr(tool, "policy_model", model)
    assert tool.get_SYS_PROMPT_2().startswith(tool.SYS_PROMPT_2[:-1] + hint)


@pytest.mark.parametrize("model", ["gpt-4o-2024-08-06", "openai.gpt-oss-120b", "mistral-large"])
def test_no_hint_for_other_models(monkeypatch, model):
    monkeypatch.setattr(tool, "policy_model", model)
    assert tool.get_SYS_PROMPT_2() == tool.SYS_PROMPT_2


def test_openai_ids_keep_their_hints(monkeypatch):
    for model in ("gpt-4.1-2025-04-14", "openai/gpt-4.1", "o3-mini-2025-01-31", "openai/o3"):
        monkeypatch.setattr(tool, "policy_model", model)
        assert tool.get_SYS_PROMPT_2().startswith(tool.SYS_PROMPT_2)
        assert tool.get_SYS_PROMPT_2() != tool.SYS_PROMPT_2
