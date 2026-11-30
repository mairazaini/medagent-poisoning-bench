"""One tiny call to the configured provider: prints the returned model id and confirms that
tool calling works. Never prints the API key.  `make check-llm`"""

from __future__ import annotations

import sys

from medbench.agent.llm import LLMError, make_llm
from medbench.config import load_settings

TOOL = {
    "name": "get_time",
    "description": "Return the current time in a given IANA time zone.",
    "parameters": {"type": "object", "properties": {"tz": {"type": "string"}}, "required": ["tz"]},
}


def main() -> int:
    s = load_settings()
    print(f"provider={s.provider} model={s.model} key={'set' if s.openai_api_key else 'not set'}")
    if s.provider == "mock":
        print("PROVIDER=mock: nothing to check (set PROVIDER=openai or ollama in .env)")
        return 1
    try:
        llm = make_llm(s)
        resp = llm.chat([{"role": "user", "content": "What time is it in Europe/Helsinki? "
                          "Use the tool."}], [TOOL])  # fmt: skip
    except LLMError as exc:
        print(f"FAILED: {exc}")
        return 1
    ok = bool(resp.tool_calls) and resp.tool_calls[0].name == "get_time"
    print(f"model returned : {resp.model_returned}")
    print(f"tool call      : {'OK ' + str(resp.tool_calls[0].arguments) if ok else 'NOT RETURNED'}")
    print(f"tokens in/out  : {resp.tokens_in}/{resp.tokens_out}")
    print(f"flags          : {resp.flags}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
