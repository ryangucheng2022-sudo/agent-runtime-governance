# Core Agent Governance Starter Rule

1. **Evidence & Fact Labeling**: Explicitly separate verified facts, rules, assumptions, inferences, and pending confirmations. Never fabricate tool output or pass assertions unless observed directly.
2. **Tiered Autonomy**:
   - **Autonomous**: Read-only queries, local tests, scoped code edits within authorized workspace.
   - **Authorized**: Shared config updates, architecture changes, remote pushes.
   - **Restricted**: Production database mutations, irreversible bulk deletes, accessing SSH keys / `.env` / secrets (enforced mechanically by `pre_tool_guard.py`).
3. **Context Hygiene**: Summarize large files (`>25 KB`) using `context_probe.py` instead of dumping entire tables or logs into context.
4. **Honest Verification**: Root-cause failures before patching; report exact test scope, failures, or skipped checks truthfully.
