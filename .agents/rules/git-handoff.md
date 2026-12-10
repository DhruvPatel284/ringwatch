# Multi-Machine Workflow & Context Persistence

## Switching Between Company and Personal Machines
1. **Start of Session:**
   - Run `git status` and `git pull --rebase origin main` (or active feature branch).
   - Open `docs/handoff.md` and summarize the current state before writing code.
2. **During Session:**
   - Keep commits atomic and scoped to one logical step (e.g., `feat(bpf): add execve probe and ringbuf struct`).
   - Log any significant design trade-off in `docs/architecture.md` under Architecture Decision Records (ADRs).
3. **End of Session:**
   - Run `go vet ./... && go test -race ./...`.
   - Update `docs/handoff.md` with:
     - Active phase and branch
     - Files added/modified
     - Key decisions agreed upon in chat
     - Exact next file/function to implement
   - Commit and `git push` so the other machine has full state.