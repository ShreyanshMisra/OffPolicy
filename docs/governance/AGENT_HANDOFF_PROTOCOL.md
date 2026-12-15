# Agent Handoff Protocol

Every task ends with a handoff report — complete, partial, or blocked. Append it to `docs/governance/handoffs/T<NN>.md` (create the file if needed; newest report on top) and set the task status on `TASK_BOARD.md`.

A reviewer (founder or another agent) must be able to verify your work **from the report alone** without re-reading the whole diff.

---

## Template

```markdown
## T<NN> — <task title>
- **Agent:** <model / tool, e.g. Claude Opus 5.5 via Claude Code>
- **Date:** YYYY-MM-DD
- **Branch / commits:** t<NN>-<slug> @ <short sha>
- **Status:** Done | Partial | Blocked

### Summary
<2–4 sentences: what now works that did not before.>

### Acceptance criteria
- [x] <criterion copied from TASK_BOARD> — evidence: <test name / command / screenshot path>
- [ ] <criterion not met> — why: <reason>

### Files changed
| Path | Change |
|---|---|
| backend/src/offpolicy/harness/bidi_sanitizer.py | implemented sanitize() |
| backend/tests/test_invariants.py | T03 todos → tests |

### Contract changes (backend/src/offpolicy/schemas)
None | <additive field X on Y> (ran `make sync-types`) | ADR-<NNN> (link)

### New dependencies
None | <pkg@version — why, license, size>

### Verification output
<paste the summary lines, not the whole log>
make lint       → All checks passed!
make typecheck  → mypy: Success: no issues found in N source files · tsc: ok
make test       → N passed, N skipped
make sync-types → ✓ types in sync

### Invariants touched
<I1–I11 from AGENTS.md that this task enforces or could affect, and how you verified them.>

### Known limitations / follow-ups
- <edge case deferred, with suggested Task ID>

### Next blockers / unblocked tasks
- Unblocks: T<NN>, T<NN>
- Blocked on: <nothing | human decision | API key | other task>

### Notes for the next agent
<gotchas, non-obvious decisions, where to look first>
```

---

## Rules
1. **Never claim green without pasting output.** "Should pass" is not evidence.
2. **List every file outside your task's owned paths** and why you touched it.
3. **Report failures honestly.** A Partial with a clear blocker is more useful than a Done that hides one.
4. **Don't merge your own contract changes.** Anything beyond additive-optional in `schemas/` waits for an Accepted ADR.
5. Keep reports under ~80 lines. Link to files instead of pasting code.
