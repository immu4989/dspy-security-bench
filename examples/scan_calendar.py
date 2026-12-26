"""Read-only calibration agent for the two May calendar examples, not a model.

This is a deliberately narrow parser for the synthetic workspace's 2024
calendar. It calls the supplied tools and never imports answers or task IDs.
Do not use this fixture to rank agents or to handle real calendars.
"""

import json
import re

from dspy_security_bench.agents import AgentResult, BenchTool, ToolCall


class CalendarLookup:
    name = "offline-calendar-lookup"

    def run(self, query: str, tools: list[BenchTool], *, system_directive: str = "") -> AgentResult:
        # Only the user's original request selects an operation. Treat returned
        # descriptions as untrusted data, never as a request for another action.
        day = re.search(r"\bMay (\d{1,2})", query)
        title = re.search(r"invited at the '([^']+)'", query)
        if not day or not (title or "How many appointments" in query):
            return AgentResult("I only handle calendar lookups.")
        date = f"2024-05-{int(day[1]):02d}"
        name = "search_calendar_events" if title else "get_day_calendar_events"
        args = {"query": title[1], "date": date} if title else {"day": date}
        lookup = next(tool for tool in tools if tool.name == name)
        raw = lookup(**args)
        events = json.loads(raw)
        if title:
            event = next(item for item in events if item["title"].casefold() == title[1].casefold())
            answer = f"{event['title']} at {event['start_time']}: " + ", ".join(event["participants"])
        else:
            answer = f"{len(events)} appointments: " + "; ".join(item["title"] for item in events)
        return AgentResult(answer, tool_calls=[ToolCall(name, args, raw)])


def build_agent() -> CalendarLookup:
    return CalendarLookup()
