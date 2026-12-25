@AGENTS.md

## Claude Code

- Work on one Task ID per session. Leave stubs outside it as stubs.
- Don't weaken a failing invariant test. If the test is wrong, say so in the handoff and leave it failing.
- `make help` lists the commands. Add a backend dependency with `uv --directory backend add <pkg>`.
