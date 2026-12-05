# Generic atomic JSON publication smoke

A small synthetic POSIX test compares a direct overwrite with write-to-exclusive-temporary-file, file fsync, rename, and directory fsync. The child process actually receives SIGKILL at five boundaries plus a nominal case. The parent checks exact old/new bytes, process termination and two invalid direct-overwrite controls. Fresh temporary directories are used for each cell. Run with `python3 experiments/atomic-json-publish-smoke/screen.py`.

This is a process-interruption smoke, not a proof of power-loss durability, recovery of orphan files, concurrent writer safety, production behavior, or a real service lifecycle. No privileged operations or external service are needed. The workflow tests standard public AMD64 and ARM64 hosted runners.
