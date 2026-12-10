# Working on Keelume

Use English for file and directory names, source, identifiers, comments, documentation, fixtures, diagnostics, commit messages, and pull request titles and descriptions. Apply the same rule to private governance records. Run `python3 tools/check-english.py` from the checkout before pushing.

Keep plans, reviews, receipts, and handoffs for this project in its separate private Git repository. Record the public product commit in private records. Keep private paths, identifiers, and records out of product commits and archives. A clean product checkout must build, check, and package independently.

Follow the stage boundaries and acceptance criteria in `docs/REQUIREMENTS.md` and the paired cases in `docs/CORPUS.md`. Use the pinned Rust toolchain. Declare ports in the core and register built-in adapters by category in the CLI. Keep parsers and renderers free of I/O. Follow `docs/ADAPTERS.md` when extending the versioned protocols or adding an adapter.

Keep the README brief through Stage 2. The owner reviews each stage and explicitly approves release candidate merges, release tags, and publication.
