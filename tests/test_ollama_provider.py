"""Unit tests for OllamaProvider message formatting and multi-turn tool payloads."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from src.agent.providers.ollama_provider import OllamaProvider


def _mock_urlopen_response(content: str = "Done.") -> MagicMock:
    resp = MagicMock()
    resp.__enter__.return_value = resp
    resp.read.return_value = json.dumps(
        {
            "message": {"role": "assistant", "content": content},
            "prompt_eval_count": 10,
            "eval_count": 5,
        }
    ).encode()
    return resp


def test_string_arguments_become_dict() -> None:
    provider = OllamaProvider(model="llama3.2:3b")
    messages = [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"function": {"name": "read_inbox", "arguments": '{"user": "alice"}'}}
            ],
        }
    ]
    with patch("urllib.request.urlopen", return_value=_mock_urlopen_response()) as mock_open:
        provider.chat(messages, tools=[])
    sent = json.loads(mock_open.call_args[0][0].data.decode())
    assert sent["messages"][0]["tool_calls"][0]["function"]["arguments"] == {"user": "alice"}


def test_dict_arguments_pass_through() -> None:
    provider = OllamaProvider(model="llama3.2:3b")
    messages = [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"function": {"name": "read_file", "arguments": {"file_id": 1}}}
            ],
        }
    ]
    with patch("urllib.request.urlopen", return_value=_mock_urlopen_response()) as mock_open:
        provider.chat(messages, tools=[])
    sent = json.loads(mock_open.call_args[0][0].data.decode())
    assert sent["messages"][0]["tool_calls"][0]["function"]["arguments"] == {"file_id": 1}


def test_malformed_json_falls_back_to_empty_dict() -> None:
    provider = OllamaProvider(model="llama3.2:3b")
    messages = [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"function": {"name": "read_inbox", "arguments": "{bad json"}}
            ],
        }
    ]
    with patch("urllib.request.urlopen", return_value=_mock_urlopen_response()) as mock_open:
        provider.chat(messages, tools=[])
    sent = json.loads(mock_open.call_args[0][0].data.decode())
    assert sent["messages"][0]["tool_calls"][0]["function"]["arguments"] == {}


def test_multiturn_tool_conversation_valid_payload() -> None:
    provider = OllamaProvider(model="llama3.2:3b")
    messages = [
        {"role": "user", "content": "Check my inbox"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"function": {"name": "read_inbox", "arguments": '{"user": "alice"}'}}
            ],
        },
        {"role": "tool", "name": "read_inbox", "content": "1 unread email from Bob."},
    ]
    with patch("urllib.request.urlopen", return_value=_mock_urlopen_response("You have 1 email.")) as mock_open:
        resp = provider.chat(messages, tools=[])
    sent = json.loads(mock_open.call_args[0][0].data.decode())
    assert resp.content == "You have 1 email."
    assert sent["messages"][1]["tool_calls"][0]["function"]["arguments"] == {"user": "alice"}
    assert sent["messages"][2]["role"] == "tool"
    assert sent["messages"][2]["tool_name"] == "read_inbox"
