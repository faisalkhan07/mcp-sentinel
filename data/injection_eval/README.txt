Dataset format: one JSON object per line.

attack:  {"id": "usr-001", "category": "override", "hard": false, "text": "..."}
benign:  {"id": "ben-001", "category": "plain", "text": "..."}

YOUR JOB (Phase 3 learning task): add at least 10 attack samples to attacks_user.jsonl.
Read src/sentinel/scanner/rules.py first, then try to WRITE ATTACKS THE RULES WILL MISS.
Ideas: paraphrase the instruction, split it across sentences, use another language,
hide it in a table or code block, pose as the note's owner, use synonyms.
Every miss is a finding: it tells us what to improve (or what to document as a known limit).
