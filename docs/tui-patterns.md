# TUI Patterns Reference

Consensus patterns from studying helix, yazi, gitui, bottom, and atuin — all mature Rust TUI tools built on crossterm/ratatui.

## Event Loop

### Async apps: use `EventStream`, not `event::poll/read`

Blocking `crossterm::event::poll()` and `event::read()` should never be called directly on a tokio runtime thread. Use crossterm's async `EventStream` instead:

```rust
// Cargo.toml
crossterm = { version = "0.28", features = ["event-stream"] }
futures = "0.3"

// event loop
use crossterm::event::EventStream;
use futures::StreamExt;

let mut reader = EventStream::new();

loop {
    tokio::select! {
        biased;
        Some(bg_event) = background_rx.recv() => { /* handle */ }
        maybe_event = reader.next() => {
            match maybe_event {
                Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                    // handle key
                }
                _ => {}
            }
        }
        _ = tokio::time::sleep(Duration::from_millis(100)) => { /* tick */ }
    }
}
```

Used by: **helix**, **yazi**. Alternative: `spawn_blocking` wrapper around `event::poll` (**atuin**). Dedicated OS input thread (**gitui**, **bottom**).

### `biased` select

Use `biased;` in `tokio::select!` when you have genuine priority ordering (e.g., docker events before keyboard). Without it, tokio randomly picks which branch to poll first.

### Tick vs render rate

The ratatui async template separates tick (4 Hz for app logic) from render (60 Hz for drawing). For status-driven apps like dcc, a single 100ms tick is a reasonable middle ground.

## Key Event Filtering

### Always filter `KeyEventKind::Press`

Every major Rust TUI project does this. On Windows, crossterm sends both Press and Release events for each keystroke. On macOS/Linux it's a no-op but adds cross-platform safety:

```rust
if key.kind == KeyEventKind::Press {
    // handle
}
```

Used by: **helix**, **yazi**, **gitui**, **bottom**, **atuin** (all of them).

## Scroll Clamping

### Always clamp both bounds

Scroll offset must be bounded on both ends. Without upper-bound clamping, holding a scroll key builds up a huge offset that takes equally long to "unwind" with the opposite key:

```rust
// Down: clamp at max
let max = total_lines.saturating_sub(visible_height);
*scroll = (*scroll + step).min(max);

// Up: clamp at zero
*scroll = scroll.saturating_sub(step);
```

`saturating_sub` is idiomatic Rust for preventing `usize` underflow. Used by every project studied.

### Track visible height from render

Visible height (area minus borders) is only known at render time. Store it in app state during `draw()` and reference it in scroll methods:

```rust
// In draw():
app.pane_visible_heights[pane] = area.height.saturating_sub(2) as usize;

// In scroll_down():
fn clamp_scroll(&mut self, pane: usize) {
    let visible = self.pane_visible_heights[pane];
    if visible == 0 { return; } // not rendered yet
    let max = total_lines.saturating_sub(visible);
    self.scroll = self.scroll.min(max);
}
```

### Scrolloff (vim-style margin)

yazi implements a `Scrollable` trait with configurable `scrolloff` — keeping N lines visible above/below the cursor. Not needed for log viewers but useful for file lists.

## Input Coalescing

### Drain-and-coalesce for manual polling

If using `event::poll` (sync apps), drain all pending events before processing to prevent held-key queue flooding:

```rust
// atuin's pattern: process all pending, render once
loop {
    handle(event::read()?);
    if !event::poll(Duration::ZERO)? { break; }
}
```

With `EventStream` (async), this is unnecessary — the stream naturally yields one event at a time and `select!` handles timing.

### Mouse scroll debouncing

bottom rate-limits mouse scroll events with a 20ms timer to prevent trackpad flooding:

```rust
MouseEventKind::ScrollDown | MouseEventKind::ScrollUp => {
    if Instant::now().duration_since(mouse_timer).as_millis() >= 20 {
        send(MouseInput(mouse));
        mouse_timer = Instant::now();
    }
}
```

## Project-Specific Patterns

| Project | Runtime | Input | Poll interval | Scroll |
|---------|---------|-------|---------------|--------|
| helix | tokio | EventStream | reactive (no tick) | scrolloff config |
| yazi | tokio | EventStream | recv_many(50) batch | Scrollable trait |
| atuin | tokio | spawn_blocking + poll | 250ms | saturating_sub + min |
| gitui | threads | poll (adaptive) | 100ms active / 10s idle | saturating_sub/add |
| bottom | threads | poll | 20ms fixed | sliding window |
