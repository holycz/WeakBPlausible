"""One OpenHands conversation for one evaluation slot.

Static file tools only (file_editor / glob / grep), mirroring the tool policy
used for the opencode panel: no terminal, no network, no MCP.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from openhands.sdk import LLM, Agent, Conversation, Tool
from openhands.tools.file_editor import FileEditorTool
from openhands.tools.glob import GlobTool
from openhands.tools.grep import GrepTool


def main() -> int:
    slot = Path(sys.argv[1]).resolve()
    prompt = Path(sys.argv[2]).read_text()
    llm = LLM(
        model=os.environ["LLM_MODEL"],
        base_url=os.environ["LLM_BASE_URL"],
        api_key=os.environ["LLM_API_KEY"],
        timeout=600,
        num_retries=3,
    )
    agent = Agent(
        llm=llm,
        tools=[
            Tool(name=FileEditorTool.name),
            Tool(name=GlobTool.name),
            Tool(name=GrepTool.name),
        ],
    )
    conversation = Conversation(
        agent=agent,
        workspace=slot,
        persistence_dir=slot / ".oh",
        visualizer=None,
        delete_on_close=False,
    )
    conversation.send_message(prompt)
    conversation.run()
    print(f"execution_status: {conversation.state.execution_status}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
