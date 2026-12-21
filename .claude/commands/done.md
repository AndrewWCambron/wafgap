---
description: Verify the current task is complete and update the roadmap
---
1. Run `./scripts/check.sh` (lint, typecheck, tests). If anything fails, fix it and rerun. Don't continue until it passes, then use the verify skill to show the change works.
2. Review your diff (`git diff`) against the "Security rules" in `CLAUDE.md`. List each rule that the change touches and how it's respected.
3. Check off the roadmap item in `docs/ROADMAP.md`.
4. If you chose between real alternatives, add a row to `docs/DECISIONS.md`.
5. Suggest a conventional commit message. Don't commit unless I ask.
