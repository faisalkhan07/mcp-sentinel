"""Layer 2 rules: WHAT may each caller do? (least privilege, fail closed)

Every tool name (after the gateway adds its 'notes_' prefix) maps to the scope a caller
must hold. A tool that is NOT listed here is denied for everyone. That is "fail closed":
if someone adds a new dangerous tool and forgets to register it, it stays blocked.
"""

DEFAULT_TOOL_SCOPES: dict[str, str] = {
    "notes_search_notes": "notes:read",
    "notes_read_note": "notes:read",
    "notes_list_notes": "notes:read",
    "notes_create_note": "notes:write",
}


class Policy:
    def __init__(self, tool_scopes: dict[str, str] | None = None):
        self.tool_scopes = dict(DEFAULT_TOOL_SCOPES if tool_scopes is None else tool_scopes)

    def is_allowed(self, tool_name: str, caller_scopes: set[str]) -> bool:
        required = self.tool_scopes.get(tool_name)
        if required is None:
            return False  # unknown tool: deny
        return required in caller_scopes
