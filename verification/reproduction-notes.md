# Independent verification

42 focused model-added and original backup view regression tests passed with temporary SQLite concurrency settings. Independent real-view checks: 4 passed, 1 failed. Full 202-test model claims were not independently rerun. Failure injected only at login completion; frozen implementation unchanged.

Run the exact commands and cwd from regression-r1/result.json and contract-r1/result.json. Dependencies are in requirements-lock.txt. Both invoke the unmodified frozen replay-source and temporary databases under cache. The negative check compares normal wizard navigation with a direct POST while the session still holds the token step.
