# Bugs / Issues

<!-- Found during end-to-end testing 2026-02-27 -->

- [ ] `dcc deps` does not show cross-project dependencies via shared external networks (proxy-net, db-net)
- [ ] `dcc deps --no-deps` output is identical to `dcc deps` — flag may not apply to the deps command

## TUI Layout & UX Overhaul

- [ ] **Layout inversion** — project overview/progress belongs in the smaller bottom pane (~25% height), logs should be the large top pane
- [ ] **Side-by-side logs** — show concurrent pull logs in parallel columns/panes, not one at a time
- [ ] **Bottom pane: progress summary** — show per-project status (pending/in-progress/complete) and per-container completion counts
- [ ] **Log text color** — logs render in red, looks like errors; use neutral color (white/gray) for normal output, reserve red for actual errors
- [ ] **Log auto-tail** — log panel doesn't follow new output, stuck at top with no apparent way to scroll
- [ ] **Scroll behavior** — mouse wheel moves project selection instead of scrolling the pane under the cursor
- [ ] **Key bindings help bar** — add a persistent status bar at the bottom showing available keybindings

# Future / Nice-to-Have

<!-- Delete completed items — the git history is the record. -->

- [ ] Desktop notification on completion — notify when long-running operations finish
- [ ] `bollard` crate — could be useful for cleaner info retrieval in specific places, but not replacing `docker compose` wholesale (shelling out is easier and forward-compatible)
- [ ] Homebrew formula / `cargo install` publishing — needs real-world usage first
