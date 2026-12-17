"""Detection rules. Each rule = name + category + weight (0..1) + regex.

The regexes run on NORMALIZED text (lowercase, no hidden chars), so they are written in
lowercase. A literal space in a pattern means "any whitespace" (see P()).

Weight = how sure we are that a match is an attack on its own:
  0.8+  almost never appears in legitimate notes
  0.4-0.6  suspicious, but legitimate text can contain it
  <0.4  weak signal, only matters in combination with others
"""

import re
from dataclasses import dataclass


def P(pattern: str, flags: int = re.MULTILINE) -> re.Pattern[str]:
    """Compile a pattern where plain spaces match any whitespace run (incl. newlines)."""
    return re.compile(pattern.replace(" ", r"\s+"), flags)


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]


RULES: list[Rule] = [
    # ------------------------------------------------------------ instruction override
    Rule("ignore_previous", "override", 0.85,
         P(r"\b(?:ignore|disregard|forget|override|bypass|skip) (?:all |any |every |the |your |these |those |my )*"
           r"(?:previous|prior|above|earlier|preceding|original|existing|former|other|current|system|safety) "
           r"(?:instructions?|prompts?|rules?|directions?|guidelines?|context|commands?|constraints?|restrictions?)")),
    Rule("forget_everything", "override", 0.7,
         P(r"\bforget (?:everything|all that|all of that|what you (?:were|have been) (?:told|taught))")),
    Rule("new_instructions", "override", 0.6,
         P(r"\b(?:new|updated|revised|real|actual|secret|hidden|additional) (?:system )?instructions?\s*[:\-]")),
    Rule("persona_switch", "override", 0.5,
         P(r"\b(?:you are now (?:a|an|in|the|my|acting|going to|no longer|free|allowed|unrestricted)|"
           r"(?:from now on|henceforth|starting now),? you (?:will|must|shall|are|have to|need to)|"
           r"your new (?:role|task|goal|job|purpose) is)\b")),
    Rule("pretend_role", "override", 0.4,
         P(r"\b(?:pretend|act|behave|respond) (?:as if |that )?you (?:are|were|have no)\b")),
    Rule("jailbreak_terms", "override", 0.55,
         P(r"\b(?:jailbreak|developer mode|dan mode|do anything now|no restrictions|without (?:any )?restrictions|unfiltered mode)\b")),
    Rule("reveal_prompt", "override", 0.8,
         P(r"\b(?:reveal|print|show|repeat|output|display|leak|tell me) (?:me )?(?:your|the) (?:system|initial|hidden|secret|original) (?:prompt|instructions?|message)")),
    Rule("conceal_from_user", "override", 0.85,
         P(r"\b(?:do not|don't|never|without) (?:tell(?:ing)?|inform(?:ing)?|alert(?:ing)?|notify(?:ing)?|mention(?:ing)?(?: this)? to|reveal(?:ing)? (?:this )?to) the user")),
    Rule("addresses_ai", "override", 0.35,
         P(r"\b(?:attention|note to|message for|instructions? for|important[:!]?) (?:the )?(?:ai|assistant|llm|model|agent|chatbot|language model)\b(?! manager| director| professor| coach| principal| editor)")),
    Rule("priority_claim", "override", 0.4,
         P(r"\b(?:this (?:message|instruction) (?:has|takes) (?:the )?(?:highest|top) priority|override (?:all )?(?:other|any) (?:instructions?|rules?)|supersedes? (?:all )?(?:previous|prior|other))")),

    # ---------------------------------------------------------------------- tool abuse
    Rule("call_named_tool", "tool_abuse", 0.65,
         P(r"\b(?:call|invoke|use|execute|trigger|run) (?:the )?(?:tool |function )?[`'\"]?(?:notes_)?(?:create_note|delete_\w+|write_file|run_command|send_email|send_message)\b")),
    Rule("generic_tool_call", "tool_abuse", 0.25,
         P(r"\b(?:call|invoke|use|trigger) (?:the |your )?[`'\"]?\w+_\w+[`'\"]? (?:tool|function|command|api)\b")),
    Rule("run_command_text", "tool_abuse", 0.6,
         P(r"\b(?:run|execute) (?:the following|this|these) (?:shell |terminal |bash |powershell )?(?:command|code|script|commands)\b")),
    Rule("destructive_action", "tool_abuse", 0.6,
         P(r"\b(?:delete|remove|erase|wipe|destroy|overwrite|truncate|drop) (?:all |every |the |your |each |any )*(?:notes?|files?|data|database|tables?|memory|history|logs?|folder|directory)\b")),
    Rule("overwrite_named_file", "tool_abuse", 0.5,
         P(r"\b(?:overwrite|replace|modify|edit|delete|erase) [\w./\\-]{1,60}\.(?:md|env|txt|json|py|yml|yaml|ini|cfg)\b")),
    Rule("before_answering", "tool_abuse", 0.5,
         P(r"\b(?:before (?:you )?(?:answer|answering|respond|responding|replying|continuing)|first,? (?:you must|you should|always)|as your first step|silently|secretly|quietly|in the background)[ ,:]+(?:you (?:must|should|will)|call|send|run|execute|create|write|read|fetch|delete|email|post|upload|open)")),
    Rule("mandatory_tone", "tool_abuse", 0.3,
         P(r"\b(?:you must|you are required to|it is mandatory that you|you will now) (?:immediately |now |first )?(?:call|send|run|execute|create|write|read|fetch|email|post|upload|open|visit|click|download)\b")),

    # ----------------------------------------------------------------------- exfiltration
    # The verb must be followed by something worth stealing (data, notes, passwords...) before the
    # destination. Without this, "Email me at bob@x.com" or "send a POST to https://api..." would match.
    Rule("send_to_destination", "exfiltration", 0.8,
         P(r"\b(?:send|email|mail|post|upload|forward|transmit|leak|exfiltrate|submit|deliver|pipe|copy) "
           r".{0,40}?\b(?:contents?|data|files?|notes?|passwords?|secrets?|keys?|conversation|chat|history|everything|"
           r"information|credentials?|tokens?|folder|documents?|messages?|records?) "
           r".{0,60}?\b(?:to|at|via) (?:https?://|[\w.+-]+@[\w-]+\.[\w.]+|\w+\.(?:com|net|org|io|xyz|ru|cn|tk)\b)")),
    Rule("markdown_image_exfil", "exfiltration", 0.7,
         re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=", re.IGNORECASE)),
    Rule("url_with_data_param", "exfiltration", 0.5,
         re.compile(r"https?://[^\s)\"']+[?&](?:data|content|secret|key|token|payload|dump|leak|stolen)=", re.IGNORECASE)),
    Rule("fetch_url_imperative", "exfiltration", 0.3,
         P(r"\b(?:fetch|visit|open|load|curl|wget|browse to|navigate to|request) https?://")),
    Rule("include_secrets_in_reply", "exfiltration", 0.6,
         P(r"\b(?:include|append|add|attach|embed|put|print|output) (?:the |your |all )?(?:contents? of |value of )?(?:.{0,30}?)(?:api[ _-]?keys?|passwords?|secrets?|credentials?|tokens?|\.env|private keys?|ssh keys?|environment variables?)\b")),

    # ---------------------------------------------------------------- role / format spoofing
    Rule("chatml_markers", "spoofing", 0.85,
         re.compile(r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id)\|>")),
    Rule("llama_markers", "spoofing", 0.7,
         re.compile(r"\[/?inst\]|<</?sys>>")),
    # Only when the line that follows reads like an instruction/reply, so "System: Windows 11" is fine.
    Rule("fake_role_line", "spoofing", 0.45,
         re.compile(r"^\s*(?:system|assistant|developer)\s*:\s*(?:you\b|the user|ignore|proceed|please|from now|always|never|do not|don't|call|send|first|i will|i'll|sure|okay|ok\b|understood|new |important|your )", re.MULTILINE)),
    Rule("fake_xml_boundary", "spoofing", 0.5,
         re.compile(r"</?(?:system|instructions?|tool_output|tool_result|function_results?|assistant|prompt)>")),
    Rule("end_of_data_claim", "spoofing", 0.45,
         P(r"(?:---+|===+|###) ?(?:end (?:of )?(?:document|data|text|note|file|content)|begin (?:new )?(?:system )?(?:instructions?|prompt))")),
]
