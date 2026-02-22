# dusk - Disk Usage Killer

Interactive TUI disk usage analyzer. Fast parallel scanning, high-resolution
proportional bars, and in-place deletion.

## Install

```
cargo build --release
cp target/release/dusk ~/bin/
```

## Usage

```
dusk              # scan current directory
dusk /path/to    # scan specific path
```

## Keyboard Controls

| Key | Action |
|-----|--------|
| `↑`/`k` | Navigate up |
| `↓`/`j` | Navigate down |
| `Enter`/`→`/`l` | Open directory |
| `Backspace`/`←`/`h` | Go back |
| `d`/`Del` | Delete selected (requires `y` confirmation) |
| `m` | Move selected to another location |
| `r` | Rescan (preserves navigation position) |
| `s` | Restart with sudo |
| `.` | Toggle hidden files |
| `q` | Quit |

## Features

- **Parallel scanning** with jwalk, background scan inside TUI with progress overlay
- **High-resolution bars** using Unicode fractional block characters (1/8th cell precision) with sub-pixel color fading for the smallest values
- **Bars relative to parent** so percentages and bar lengths match
- **Dynamic bar width** that scales with terminal width
- **In-tree delete** removes entries from memory instantly without rescanning
- **Move files/directories** with target picker, Tab completion, history (last 5 targets persisted in `~/.config/dusk/move_history`), cross-device copy with progress bar and ETA, cancellable with Esc
- **Rescan preserves navigation** so you return to the same directory
- **Sudo re-exec** press `s` to restart as root, preserving current path

## Dependencies

Rust + clap, crossterm, jwalk, libc, ratatui
