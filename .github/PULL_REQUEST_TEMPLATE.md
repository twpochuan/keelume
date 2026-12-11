## Change

Name the milestone and the requirement IDs from `docs/REQUIREMENTS.md` that this change delivers or affects.

## Live proof

Paste the `keelume` commands you ran against a real Git checkout, with their exit codes and output.

## Budget

Paste the output of `python3 tools/check-budgets.py` and link the green four-host CI run.

## Self-check

- [ ] A person can hand-write every TOML file involved in under two minutes, with no duplicated check lists.
- [ ] CrateLens and the budget guard pass with headroom, and every production item is reachable from the binary.
- [ ] The change adds no defensive bloat and no product-domain logic.
- [ ] I ran the compiled binary end to end and verified the commands, exit codes and output above.
