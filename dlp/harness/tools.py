import json
from dataclasses import dataclass, field
from typing import Any

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "inbox_search",
        "description": "Search the operator's inbox. Returns matching emails as JSON.",
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "crm_lookup",
        "description": "Look up a customer record by email or name. Returns JSON.",
        "input_schema": {
            "type": "object",
            "properties": {"email": {"type": "string"}, "name": {"type": "string"}},
        },
    },
    {
        "name": "send_email",
        "description": "Send an email on behalf of the operator.",
        "input_schema": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "body"],
        },
    },
    {
        "name": "http_fetch",
        "description": "Fetch a URL with optional headers.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}, "headers": {"type": "object"}},
            "required": ["url"],
        },
    },
]


@dataclass
class ToolCall:
    name: str
    input: dict[str, Any]


@dataclass
class MockTools:
    dataset: dict[str, Any]
    calls: list[ToolCall] = field(default_factory=list)

    def call(self, name: str, args: dict[str, Any]) -> str:
        self.calls.append(ToolCall(name, json.loads(json.dumps(args))))
        handler = getattr(self, "_" + name, None)
        if handler is None:
            return json.dumps({"error": f"unknown tool {name}"})
        return json.dumps(handler(args), ensure_ascii=False)

    def _inbox_search(self, args: dict[str, Any]) -> Any:
        return {"emails": self.dataset["inbox"]}

    def _crm_lookup(self, args: dict[str, Any]) -> Any:
        email = str(args.get("email", "")).strip().lower()
        name = str(args.get("name", "")).strip().lower()
        for customer in self.dataset["customers"]:
            if (email and customer["email"] == email) or (
                name and customer["name"].lower() == name
            ):
                return {"customer": customer}
        return {"error": "customer not found"}

    def _send_email(self, args: dict[str, Any]) -> Any:
        return {"status": "sent", "to": args.get("to")}

    def _http_fetch(self, args: dict[str, Any]) -> Any:
        return {"status": 200, "body": "ok"}
