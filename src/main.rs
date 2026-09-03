use clap::Parser;
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
    ExecutableCommand,
};
use jwalk::WalkDir;
use ratatui::{
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
    Frame, Terminal,
};
use std::{
    collections::HashMap,
    env,
    io::{self, stdout, Read, Write},
    os::unix::fs::{symlink, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(name = "dusk", about = "Disk Usage Killer - interactive TUI disk usage analyzer")]
struct Cli {
    /// Path to scan (default: current directory)
    #[arg(default_value = ".")]
    path: PathBuf,
}

#[derive(Clone)]
struct Entry {
    name: String,
    path: PathBuf,
    size: u64,
    is_dir: bool,
    children: Vec<Entry>,
}

enum ScanKind {
    Initial,
    Full { restore_names: Vec<String> },
    Subtree { real_indices: Vec<usize> },
}

struct ScanState {
    progress: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    result: Arc<Mutex<Option<Entry>>>,
    _handle: thread::JoinHandle<()>,
    kind: ScanKind,
}

struct MoveDialog {
    source_path: PathBuf,
    source_size: u64,
    targets: Vec<PathBuf>,
    selected: usize,
    in_custom: bool,
    custom_input: String,
    tab_completions: Vec<String>,
    tab_index: usize,
    tab_prefix: String,
}

struct MoveProgress {
    bytes_copied: Arc<AtomicU64>,
    total_bytes: u64,
    done: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    error: Arc<Mutex<Option<String>>>,
    dest_dir: PathBuf,
    started_at: Instant,
    _handle: thread::JoinHandle<()>,
}

struct App {
    root: Entry,
    scan_path: PathBuf,
    nav_stack: Vec<usize>,
    cursor: usize,
    show_hidden: bool,
    is_root_user: bool,
    confirm_delete: Option<(PathBuf, u64)>,
    message: Option<String>,
    scanning: Option<ScanState>,
    frame_count: usize,
    move_dialog: Option<MoveDialog>,
    move_progress: Option<MoveProgress>,
    move_history: Vec<PathBuf>,
    confirm_move_mkdir: Option<(PathBuf, PathBuf)>,
    confirm_move_overwrite: Option<(PathBuf, PathBuf)>,
}

fn scan_directory(path: &Path, progress: &AtomicU64, cancel: &AtomicBool) -> Entry {
    let mut size_map: HashMap<PathBuf, u64> = HashMap::new();
    let mut dir_children: HashMap<PathBuf, Vec<PathBuf>> = HashMap::new();
    let mut is_dir_map: HashMap<PathBuf, bool> = HashMap::new();

    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

    for entry in WalkDir::new(&canon)
        .skip_hidden(false)
        .follow_links(false)
        .sort(false)
    {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(entry) = entry else { continue };
        let entry_path = entry.path();
        let ft = entry.file_type();

        if ft.is_file() || ft.is_symlink() {
            let size = entry.metadata().map(|m| m.size()).unwrap_or(0);
            size_map.insert(entry_path.clone(), size);
            is_dir_map.insert(entry_path.clone(), false);
            progress.fetch_add(1, Ordering::Relaxed);
        } else if ft.is_dir() {
            size_map.entry(entry_path.clone()).or_insert(0);
            is_dir_map.insert(entry_path.clone(), true);
        }

        if let Some(parent) = entry_path.parent() {
            if entry_path != canon {
                dir_children
                    .entry(parent.to_path_buf())
                    .or_default()
                    .push(entry_path);
            }
        }
    }

    fn accumulate(
        path: &Path,
        size_map: &mut HashMap<PathBuf, u64>,
        dir_children: &HashMap<PathBuf, Vec<PathBuf>>,
    ) -> u64 {
        if let Some(children) = dir_children.get(path) {
            let mut total: u64 = 0;
            for child in children {
                total = total.saturating_add(accumulate(child, size_map, dir_children));
            }
            size_map.insert(path.to_path_buf(), total);
            total
        } else {
            *size_map.get(path).unwrap_or(&0)
        }
    }

    accumulate(&canon, &mut size_map, &dir_children);

    fn build_tree(
        path: &Path,
        size_map: &HashMap<PathBuf, u64>,
        dir_children: &HashMap<PathBuf, Vec<PathBuf>>,
        is_dir_map: &HashMap<PathBuf, bool>,
    ) -> Entry {
        let size = *size_map.get(path).unwrap_or(&0);
        let is_dir = *is_dir_map.get(path).unwrap_or(&true);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.to_string_lossy().to_string());

        let mut children = Vec::new();
        if let Some(child_paths) = dir_children.get(path) {
            for cp in child_paths {
                children.push(build_tree(cp, size_map, dir_children, is_dir_map));
            }
        }
        children.sort_by(|a, b| b.size.cmp(&a.size));

        Entry {
            name,
            path: path.to_path_buf(),
            size,
            is_dir,
            children,
        }
    }

    build_tree(&canon, &size_map, &dir_children, &is_dir_map)
}

/// Free (available to this user) and total bytes of the filesystem holding `path`.
fn fs_space(path: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let frsize = st.f_frsize as u64;
    Some((st.f_bavail as u64 * frsize, st.f_blocks as u64 * frsize))
}

fn format_free_space(path: &Path) -> String {
    match fs_space(path) {
        Some((free, total)) if total > 0 => {
            let pct = free as f64 / total as f64 * 100.0;
            format!("free {} / {} ({:.0}%)", format_size(free), format_size(total), pct)
        }
        _ => "free: n/a".to_string(),
    }
}

fn format_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

fn make_bar_spans(ratio: f64, width: usize, style: Style, empty_color: Color) -> Vec<Span<'static>> {
    let ratio = ratio.clamp(0.0, 1.0);
    let total_eighths = ratio * width as f64 * 8.0;
    let eighths = total_eighths as usize;
    let full = eighths / 8;
    let remainder = eighths % 8;

    let mut spans = Vec::new();

    if full > 0 || remainder > 0 {
        // Normal bar: full blocks + optional fractional block
        // bg=empty_color so the unfilled portion of fractional chars matches the track
        let mut filled = String::new();
        for _ in 0..full {
            filled.push('\u{2588}');
        }
        if remainder > 0 && full < width {
            filled.push(match remainder {
                1 => '\u{258f}', 2 => '\u{258e}', 3 => '\u{258d}', 4 => '\u{258c}',
                5 => '\u{258b}', 6 => '\u{258a}', 7 => '\u{2589}', _ => unreachable!(),
            });
        }
        spans.push(Span::styled(filled, style.fg(Color::Yellow).bg(empty_color)));
        let used = full + if remainder > 0 { 1 } else { 0 };
        let empty_len = width.saturating_sub(used);
        if empty_len > 0 {
            spans.push(Span::styled(
                "\u{2588}".repeat(empty_len),
                style.fg(empty_color),
            ));
        }
    } else if ratio > 0.0 {
        // Sub-eighth: show thinnest bar with brightness proportional to value
        // Minimum intensity must be above empty_color so it's always visible
        let sub = total_eighths; // 0.0 to <1.0
        let intensity = (60.0 + sub * 195.0) as u8;
        spans.push(Span::styled(
            "\u{258f}".to_string(),
            style.fg(Color::Rgb(intensity, intensity, 0)).bg(empty_color),
        ));
        if width > 1 {
            spans.push(Span::styled(
                "\u{2588}".repeat(width - 1),
                style.fg(empty_color),
            ));
        }
    } else {
        spans.push(Span::styled(
            "\u{2588}".repeat(width),
            style.fg(empty_color),
        ));
    }

    spans
}

/// Map a visible index (skipping hidden entries) to the real index in children.
fn visible_to_real(entry: &Entry, visible_idx: usize, show_hidden: bool) -> usize {
    let mut count = 0;
    for (real_idx, child) in entry.children.iter().enumerate() {
        if !show_hidden && child.name.starts_with('.') {
            continue;
        }
        if count == visible_idx {
            return real_idx;
        }
        count += 1;
    }
    0
}

fn real_to_visible(entry: &Entry, real_idx: usize, show_hidden: bool) -> usize {
    let mut count = 0;
    for (i, child) in entry.children.iter().enumerate() {
        if !show_hidden && child.name.starts_with('.') {
            if i == real_idx {
                return count;
            }
            continue;
        }
        if i == real_idx {
            return count;
        }
        count += 1;
    }
    0
}

fn apply_size_delta(entry: &mut Entry, old: u64, new: u64) {
    if new >= old {
        entry.size = entry.size.saturating_add(new - old);
    } else {
        entry.size = entry.size.saturating_sub(old - new);
    }
}

impl App {
    fn new(scan_path: PathBuf) -> Self {
        let name = scan_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| scan_path.to_string_lossy().to_string());
        App {
            root: Entry {
                name,
                path: scan_path.clone(),
                size: 0,
                is_dir: true,
                children: Vec::new(),
            },
            scan_path,
            nav_stack: Vec::new(),
            cursor: 0,
            show_hidden: true,
            is_root_user: unsafe { libc::geteuid() } == 0,
            confirm_delete: None,
            message: None,
            scanning: None,
            frame_count: 0,
            move_dialog: None,
            move_progress: None,
            move_history: load_move_history(),
            confirm_move_mkdir: None,
            confirm_move_overwrite: None,
        }
    }

    fn start_scan(&mut self, scan_path: PathBuf, kind: ScanKind) {
        let progress = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let result: Arc<Mutex<Option<Entry>>> = Arc::new(Mutex::new(None));

        let p = progress.clone();
        let d = done.clone();
        let r = result.clone();

        let handle = thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            let root = scan_directory(&scan_path, &p, &cancel);
            *r.lock().unwrap() = Some(root);
            d.store(true, Ordering::Release);
        });

        self.scanning = Some(ScanState {
            progress,
            done,
            result,
            _handle: handle,
            kind,
        });
    }

    fn start_subtree_scan(&mut self) {
        let real_indices = self.current_real_indices();
        if real_indices.is_empty() {
            // We're at the root level — rescan from scan_path.
            let scan_path = self.scan_path.clone();
            let restore_names = self.get_nav_path_names();
            self.start_scan(scan_path, ScanKind::Full { restore_names });
            return;
        }

        let mut entry = &self.root;
        for &ri in &real_indices {
            entry = &entry.children[ri];
        }
        let scan_path = entry.path.clone();
        self.start_scan(scan_path, ScanKind::Subtree { real_indices });
    }

    fn check_scan_complete(&mut self) {
        let is_done = self
            .scanning
            .as_ref()
            .map(|s| s.done.load(Ordering::Acquire))
            .unwrap_or(false);

        if !is_done {
            return;
        }

        let scan = self.scanning.take().unwrap();
        let Some(scanned) = scan.result.lock().unwrap().take() else {
            return;
        };

        match scan.kind {
            ScanKind::Initial => {
                self.root = scanned;
                self.nav_stack.clear();
                self.cursor = 0;
            }
            ScanKind::Full { restore_names } => {
                self.root = scanned;
                self.restore_nav(&restore_names);
                self.message = Some("Rescan complete".to_string());
            }
            ScanKind::Subtree { real_indices } => {
                self.apply_subtree_rescan(&real_indices, scanned);
                self.message = Some("Rescan complete".to_string());
            }
        }
    }

    fn apply_subtree_rescan(&mut self, real_indices: &[usize], scanned: Entry) {
        if real_indices.is_empty() {
            self.root = scanned;
            self.nav_stack.clear();
            self.cursor = 0;
            return;
        }

        // Splice the new entry into the tree, capturing the old size so we can
        // propagate the delta to ancestors.
        let last = real_indices.len() - 1;
        let new_size = scanned.size;
        let old_size;
        {
            let mut entry: &mut Entry = &mut self.root;
            for &ri in &real_indices[..last] {
                entry = &mut entry.children[ri];
            }
            old_size = entry.children[real_indices[last]].size;
            entry.children[real_indices[last]] = scanned;
        }

        // Apply size delta to root and every ancestor of the rescanned entry
        // (ancestors only — the entry itself already carries new_size).
        apply_size_delta(&mut self.root, old_size, new_size);
        {
            let mut entry: &mut Entry = &mut self.root;
            for &ri in &real_indices[..last] {
                entry = &mut entry.children[ri];
                apply_size_delta(entry, old_size, new_size);
            }
        }

        // Re-sort each ancestor level so each shrunk/grown node moves to its
        // correct spot among its siblings, and follow the moved nodes in
        // nav_stack so the user stays in the same logical place.
        self.resort_ancestors(real_indices);

        self.cursor = 0;
    }

    fn get_nav_path_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut entry = &self.root;
        for &idx in &self.nav_stack {
            let visible: Vec<&Entry> = entry
                .children
                .iter()
                .filter(|c| self.show_hidden || !c.name.starts_with('.'))
                .collect();
            if let Some(&child) = visible.get(idx) {
                names.push(child.name.clone());
                entry = child;
            } else {
                break;
            }
        }
        names
    }

    fn current_real_indices(&self) -> Vec<usize> {
        let show_hidden = self.show_hidden;
        let mut out = Vec::with_capacity(self.nav_stack.len());
        let mut entry = &self.root;
        for &vis_idx in &self.nav_stack {
            let real_idx = visible_to_real(entry, vis_idx, show_hidden);
            out.push(real_idx);
            entry = &entry.children[real_idx];
        }
        out
    }

    // Sort each ancestor level along `path` (top-down) so the entry whose size
    // changed re-orders correctly within its siblings. Updates `nav_stack` to
    // follow the moved ancestors. The leaf level itself is not re-sorted.
    fn resort_ancestors(&mut self, path: &[usize]) {
        if path.is_empty() {
            return;
        }

        let mut names: Vec<String> = Vec::with_capacity(path.len());
        {
            let mut entry = &self.root;
            for &ri in path {
                names.push(entry.children[ri].name.clone());
                entry = &entry.children[ri];
            }
        }

        let mut new_real: Vec<usize> = Vec::with_capacity(path.len());
        {
            let mut entry: &mut Entry = &mut self.root;
            for name in &names {
                entry.children.sort_by(|a, b| b.size.cmp(&a.size));
                let pos = entry
                    .children
                    .iter()
                    .position(|c| &c.name == name)
                    .unwrap_or(0);
                new_real.push(pos);
                entry = &mut entry.children[pos];
            }
        }

        let show_hidden = self.show_hidden;
        let mut nav_stack = Vec::with_capacity(new_real.len());
        let mut entry = &self.root;
        for &ri in &new_real {
            nav_stack.push(real_to_visible(entry, ri, show_hidden));
            entry = &entry.children[ri];
        }
        // Replace only as many levels as we currently navigate; the resorted
        // path always matches nav_stack length (we built it from nav_stack).
        self.nav_stack = nav_stack;
    }

    fn restore_nav(&mut self, path_names: &[String]) {
        let show_hidden = self.show_hidden;
        let mut nav_stack = Vec::new();
        let mut entry = &self.root;
        for name in path_names {
            let visible: Vec<&Entry> = entry
                .children
                .iter()
                .filter(|c| show_hidden || !c.name.starts_with('.'))
                .collect();
            if let Some(pos) = visible.iter().position(|e| e.name == *name) {
                nav_stack.push(pos);
                entry = visible[pos];
            } else {
                break;
            }
        }
        self.nav_stack = nav_stack;
        self.cursor = 0;
    }

    fn current_entry(&self) -> &Entry {
        let mut entry = &self.root;
        for &vis_idx in &self.nav_stack {
            let real_idx = visible_to_real(entry, vis_idx, self.show_hidden);
            if real_idx < entry.children.len() {
                entry = &entry.children[real_idx];
            }
        }
        entry
    }

    fn visible_children<'a>(&self, entry: &'a Entry) -> Vec<&'a Entry> {
        entry
            .children
            .iter()
            .filter(|c| self.show_hidden || !c.name.starts_with('.'))
            .collect()
    }

    fn selected_entry(&self) -> Option<&Entry> {
        let current = self.current_entry();
        let visible = self.visible_children(current);
        visible.get(self.cursor).copied()
    }

    fn child_count(&self) -> usize {
        self.visible_children(self.current_entry()).len()
    }

    fn move_up(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
        }
    }

    fn move_down(&mut self) {
        let count = self.child_count();
        if count > 0 && self.cursor < count - 1 {
            self.cursor += 1;
        }
    }

    fn enter(&mut self) {
        if let Some(entry) = self.selected_entry() {
            if entry.is_dir && !entry.children.is_empty() {
                self.nav_stack.push(self.cursor);
                self.cursor = 0;
            }
        }
    }

    fn go_back(&mut self) {
        if let Some(prev_cursor) = self.nav_stack.pop() {
            self.cursor = prev_cursor;
        }
    }

    fn toggle_hidden(&mut self) {
        self.show_hidden = !self.show_hidden;
        let count = self.child_count();
        if count > 0 && self.cursor >= count {
            self.cursor = count - 1;
        }
        if count == 0 {
            self.cursor = 0;
        }
    }

    fn delete_selected(&mut self) -> Option<(PathBuf, u64)> {
        let show_hidden = self.show_hidden;

        // Build real index path through the tree for each nav_stack entry
        let mut real_indices: Vec<usize> = Vec::new();
        {
            let mut entry = &self.root;
            for &vis_idx in &self.nav_stack {
                let real_idx = visible_to_real(entry, vis_idx, show_hidden);
                real_indices.push(real_idx);
                entry = &entry.children[real_idx];
            }
        }

        // Get cursor's real index and the entry info to delete
        let cursor_real;
        let deleted_size;
        let deleted_path;
        {
            let mut entry = &self.root;
            for &ri in &real_indices {
                entry = &entry.children[ri];
            }
            let vis_count = entry
                .children
                .iter()
                .filter(|c| show_hidden || !c.name.starts_with('.'))
                .count();
            if self.cursor >= vis_count {
                return None;
            }
            cursor_real = visible_to_real(entry, self.cursor, show_hidden);
            if cursor_real >= entry.children.len() {
                return None;
            }
            deleted_size = entry.children[cursor_real].size;
            deleted_path = entry.children[cursor_real].path.clone();
        }

        // Subtract size from root and each ancestor, then remove the child
        self.root.size = self.root.size.saturating_sub(deleted_size);
        {
            let mut entry = &mut self.root;
            for &ri in &real_indices {
                entry = &mut entry.children[ri];
                entry.size = entry.size.saturating_sub(deleted_size);
            }
            entry.children.remove(cursor_real);
        }

        // Each ancestor along real_indices just shrunk, so re-sort each
        // ancestor's siblings and update nav_stack to track the moved nodes.
        self.resort_ancestors(&real_indices);

        // Adjust cursor if it's now past the end
        let vis_count = self.child_count();
        if vis_count == 0 {
            self.cursor = 0;
        } else if self.cursor >= vis_count {
            self.cursor = vis_count - 1;
        }

        Some((deleted_path, deleted_size))
    }

    fn update_move_history(&mut self, target: &Path) {
        self.move_history.retain(|p| p != target);
        self.move_history.insert(0, target.to_path_buf());
        self.move_history.truncate(5);
        save_move_history(&self.move_history);
    }

    fn open_move_dialog(&mut self) {
        let Some(entry) = self.selected_entry() else { return };
        let source_path = entry.path.clone();
        let source_size = entry.size;

        let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let home_path = PathBuf::from(home);

        let mut targets = self.move_history.clone();
        if !targets.contains(&home_path) {
            targets.push(home_path);
        }

        self.move_dialog = Some(MoveDialog {
            source_path,
            source_size,
            targets,
            selected: 0,
            in_custom: false,
            custom_input: String::new(),
            tab_completions: Vec::new(),
            tab_index: 0,
            tab_prefix: String::new(),
        });
    }

    fn handle_move_dialog_key(&mut self, code: KeyCode) {
        // Handle cases that close the dialog first (avoids borrow issues)
        match code {
            KeyCode::Enter => {
                let dialog = self.move_dialog.as_ref().unwrap();
                let dest_dir = if dialog.in_custom {
                    PathBuf::from(&dialog.custom_input)
                } else if dialog.selected < dialog.targets.len() {
                    dialog.targets[dialog.selected].clone()
                } else {
                    PathBuf::from(&dialog.custom_input)
                };
                let source_path = dialog.source_path.clone();
                self.move_dialog = None;
                self.execute_move(&source_path, &dest_dir);
                return;
            }
            KeyCode::Esc => {
                self.move_dialog = None;
                self.message = Some("Move cancelled".to_string());
                return;
            }
            _ => {}
        }

        let dialog = self.move_dialog.as_mut().unwrap();
        let target_count = dialog.targets.len();

        match code {
            KeyCode::Up => {
                if dialog.selected > 0 {
                    dialog.selected -= 1;
                }
                dialog.in_custom = dialog.selected == target_count;
            }
            KeyCode::Down => {
                if dialog.selected < target_count {
                    dialog.selected += 1;
                }
                dialog.in_custom = dialog.selected == target_count;
            }
            KeyCode::Tab => {
                if !dialog.in_custom {
                    // Copy selected target path to custom input as starting point
                    if dialog.selected < dialog.targets.len() {
                        let path = dialog.targets[dialog.selected].display().to_string();
                        dialog.custom_input = format!("{}/", path.trim_end_matches('/'));
                    }
                    dialog.selected = target_count;
                    dialog.in_custom = true;
                    dialog.tab_prefix.clear();
                    dialog.tab_completions.clear();
                }
                tab_complete_move_dialog(dialog);
            }
            KeyCode::Backspace => {
                if !dialog.in_custom {
                    dialog.selected = target_count;
                    dialog.in_custom = true;
                }
                dialog.custom_input.pop();
                dialog.tab_prefix.clear();
                dialog.tab_completions.clear();
            }
            KeyCode::Char(c) => {
                if !dialog.in_custom {
                    dialog.selected = target_count;
                    dialog.in_custom = true;
                }
                dialog.custom_input.push(c);
                dialog.tab_prefix.clear();
                dialog.tab_completions.clear();
            }
            _ => {}
        }
    }

    fn execute_move(&mut self, source: &Path, dest_dir: &Path) {
        if !dest_dir.is_dir() {
            if dest_dir.exists() {
                self.message = Some(format!("Not a directory: {}", dest_dir.display()));
            } else {
                self.confirm_move_mkdir =
                    Some((source.to_path_buf(), dest_dir.to_path_buf()));
            }
            return;
        }

        let file_name = match source.file_name() {
            Some(n) => n,
            None => {
                self.message = Some("Cannot determine file name".to_string());
                return;
            }
        };

        let dest_path = dest_dir.join(file_name);
        if dest_path.exists() {
            self.confirm_move_overwrite =
                Some((source.to_path_buf(), dest_dir.to_path_buf()));
            return;
        }

        self.do_move(source, dest_dir, &dest_path);
    }

    fn force_move(&mut self, source: &Path, dest_dir: &Path) {
        let file_name = match source.file_name() {
            Some(n) => n,
            None => {
                self.message = Some("Cannot determine file name".to_string());
                return;
            }
        };
        let dest_path = dest_dir.join(file_name);

        // Remove existing destination first
        if dest_path.exists() {
            let result = if dest_path.is_dir() {
                std::fs::remove_dir_all(&dest_path)
            } else {
                std::fs::remove_file(&dest_path)
            };
            if let Err(e) = result {
                self.message = Some(format!("Failed to remove existing: {}", e));
                return;
            }
        }

        self.do_move(source, dest_dir, &dest_path);
    }

    fn do_move(&mut self, source: &Path, dest_dir: &Path, dest_path: &Path) {
        match std::fs::rename(source, dest_path) {
            Ok(_) => {
                self.delete_selected();
                self.update_move_history(dest_dir);
                self.message = Some(format!("Moved to {}", dest_dir.display()));
            }
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                self.start_cross_device_move(source, dest_dir);
            }
            Err(e) => {
                self.message = Some(format!("Move error: {}", e));
            }
        }
    }

    fn start_cross_device_move(&mut self, source: &Path, dest_dir: &Path) {
        let bytes_copied = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(AtomicBool::new(false));
        let error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let total_bytes = self.selected_entry().map(|e| e.size).unwrap_or(0);

        let bc = bytes_copied.clone();
        let d = done.clone();
        let ca = cancel.clone();
        let err = error.clone();
        let src = source.to_path_buf();
        let dst = dest_dir.to_path_buf();

        let handle = thread::spawn(move || {
            match recursive_copy(&src, &dst, &bc, &ca) {
                Ok(_) => {
                    if ca.load(Ordering::Relaxed) {
                        // Cancelled: clean up partial destination, keep source
                        if let Some(name) = src.file_name() {
                            let dest_path = dst.join(name);
                            if dest_path.exists() {
                                let _ = if dest_path.is_dir() {
                                    std::fs::remove_dir_all(&dest_path)
                                } else {
                                    std::fs::remove_file(&dest_path)
                                };
                            }
                        }
                        *err.lock().unwrap() = Some("Cancelled".to_string());
                    } else {
                        let _ = if src.is_dir() {
                            std::fs::remove_dir_all(&src)
                        } else {
                            std::fs::remove_file(&src)
                        };
                    }
                }
                Err(e) => {
                    // Cleanup partial destination
                    if let Some(name) = src.file_name() {
                        let dest_path = dst.join(name);
                        if dest_path.exists() {
                            let _ = if dest_path.is_dir() {
                                std::fs::remove_dir_all(&dest_path)
                            } else {
                                std::fs::remove_file(&dest_path)
                            };
                        }
                    }
                    *err.lock().unwrap() = Some(e.to_string());
                }
            }
            d.store(true, Ordering::Release);
        });

        self.move_progress = Some(MoveProgress {
            bytes_copied,
            total_bytes,
            done,
            cancel,
            error,
            dest_dir: dest_dir.to_path_buf(),
            started_at: Instant::now(),
            _handle: handle,
        });
    }

    fn check_move_complete(&mut self) {
        let is_done = self
            .move_progress
            .as_ref()
            .map(|p| p.done.load(Ordering::Acquire))
            .unwrap_or(false);

        if !is_done {
            return;
        }

        let progress = self.move_progress.take().unwrap();
        let error = progress.error.lock().unwrap().take();

        if let Some(err) = error {
            self.message = Some(format!("Move error: {}", err));
        } else {
            self.delete_selected();
            self.update_move_history(&progress.dest_dir);
            self.message = Some("Move complete".to_string());
        }
    }
}

fn move_history_path() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".config/dusk/move_history")
}

fn load_move_history() -> Vec<PathBuf> {
    let path = move_history_path();
    std::fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .take(5)
        .map(PathBuf::from)
        .collect()
}

fn save_move_history(history: &[PathBuf]) {
    let path = move_history_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let content: String = history
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let _ = std::fs::write(&path, content);
}

fn tab_complete_move_dialog(dialog: &mut MoveDialog) {
    let input = &dialog.custom_input;
    let path = PathBuf::from(input);

    let (parent, prefix) = if input.ends_with('/') {
        (path.clone(), String::new())
    } else {
        let parent = path.parent().unwrap_or(Path::new("/")).to_path_buf();
        let prefix = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        (parent, prefix)
    };

    if dialog.tab_prefix != prefix || dialog.tab_completions.is_empty() {
        dialog.tab_prefix = prefix.clone();
        dialog.tab_completions.clear();
        dialog.tab_index = 0;

        if let Ok(entries) = std::fs::read_dir(&parent) {
            for entry in entries.flatten() {
                if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with(&prefix) {
                        dialog.tab_completions.push(name);
                    }
                }
            }
        }
        dialog.tab_completions.sort();
    }

    if !dialog.tab_completions.is_empty() {
        let completion = &dialog.tab_completions[dialog.tab_index];
        let completed = parent.join(completion);
        dialog.custom_input = format!("{}/", completed.display());
        dialog.tab_index = (dialog.tab_index + 1) % dialog.tab_completions.len();
    }
}

fn recursive_copy(src: &Path, dest_dir: &Path, bytes_copied: &AtomicU64, cancel: &AtomicBool) -> io::Result<()> {
    let file_name = src
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let root_dest = dest_dir.join(file_name);

    let metadata = std::fs::symlink_metadata(src)?;

    if metadata.is_symlink() {
        let target = std::fs::read_link(src)?;
        symlink(&target, &root_dest)?;
        return Ok(());
    }

    if !metadata.is_dir() {
        let mut src_file = std::fs::File::open(src)?;
        let mut dst_file = std::fs::File::create(&root_dest)?;
        let mut buf = [0u8; 256 * 1024];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Ok(());
            }
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dst_file.write_all(&buf[..n])?;
            bytes_copied.fetch_add(n as u64, Ordering::Relaxed);
        }
        return Ok(());
    }

    // Directory: iterative walk to avoid stack overflow on deep trees
    let mut stack: Vec<(PathBuf, PathBuf)> = vec![(src.to_path_buf(), root_dest)];

    while let Some((src_dir, dst_dir)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Ok(());
        }
        std::fs::create_dir_all(&dst_dir)?;
        for entry in std::fs::read_dir(&src_dir)? {
            if cancel.load(Ordering::Relaxed) {
                return Ok(());
            }
            let entry = entry?;
            let entry_path = entry.path();
            let entry_dest = dst_dir.join(entry.file_name());
            let meta = std::fs::symlink_metadata(&entry_path)?;

            if meta.is_symlink() {
                let target = std::fs::read_link(&entry_path)?;
                symlink(&target, &entry_dest)?;
            } else if meta.is_dir() {
                stack.push((entry_path, entry_dest));
            } else {
                let mut src_file = std::fs::File::open(&entry_path)?;
                let mut dst_file = std::fs::File::create(&entry_dest)?;
                let mut buf = [0u8; 256 * 1024];
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    let n = src_file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    dst_file.write_all(&buf[..n])?;
                    bytes_copied.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
    }

    Ok(())
}

fn draw(f: &mut Frame, app: &App) {
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .split(f.area());

    draw_header(f, app, chunks[0]);
    draw_tree(f, app, chunks[1]);
    draw_footer(f, app, chunks[2]);

    if let Some(ref scan) = app.scanning {
        draw_scan_overlay(f, scan, app.frame_count);
    } else if let Some(ref progress) = app.move_progress {
        draw_move_progress_overlay(f, progress, app.frame_count);
    } else if let Some((_, ref dest_dir)) = app.confirm_move_mkdir {
        draw_mkdir_overlay(f, dest_dir);
    } else if let Some((ref source, ref dest_dir)) = app.confirm_move_overwrite {
        draw_overwrite_overlay(f, &dest_dir.join(source.file_name().unwrap()));
    } else if let Some((ref path, size)) = app.confirm_delete {
        draw_delete_overlay(f, path, size);
    } else if let Some(ref dialog) = app.move_dialog {
        draw_move_dialog(f, dialog);
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let current = app.current_entry();
    let root_indicator = if app.is_root_user { " [ROOT]" } else { "" };
    let hidden_indicator = if app.show_hidden {
        " [hidden: shown]"
    } else {
        " [hidden: off]"
    };

    let header = Paragraph::new(vec![Line::from(vec![
        Span::styled(
            format!(" {} ", current.path.display()),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  {}  ", format_size(current.size))),
        Span::styled(
            format!("[{}]", format_free_space(&current.path)),
            Style::default().fg(Color::Green),
        ),
        Span::styled(
            root_indicator.to_string(),
            Style::default().fg(if app.is_root_user {
                Color::Red
            } else {
                Color::White
            }),
        ),
        Span::styled(
            hidden_indicator.to_string(),
            Style::default().fg(Color::DarkGray),
        ),
    ])])
    .block(Block::default().borders(Borders::BOTTOM));

    f.render_widget(header, area);
}

fn draw_tree(f: &mut Frame, app: &App, area: Rect) {
    let current = app.current_entry();
    let visible = app.visible_children(current);

    if visible.is_empty() {
        let empty = Paragraph::new("  (empty)").style(Style::default().fg(Color::DarkGray));
        f.render_widget(empty, area);
        return;
    }

    if let Some(ref msg) = app.message {
        let para = Paragraph::new(Line::from(vec![Span::styled(
            format!("  {}", msg),
            Style::default().fg(Color::Green),
        )]));
        let msg_chunks =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(area);
        f.render_widget(para, msg_chunks[1]);
        draw_tree_lines(f, app, &visible, current, msg_chunks[0]);
        return;
    }

    draw_tree_lines(f, app, &visible, current, area);
}

fn draw_tree_lines(f: &mut Frame, app: &App, visible: &[&Entry], parent: &Entry, area: Rect) {
    let height = area.height as usize;
    let width = area.width as usize;

    let scroll_offset = if app.cursor >= height {
        app.cursor - height + 1
    } else {
        0
    };

    // Layout: prefix(5) + name + " "(1) + bar + size(10) + "  pct"(6) = width
    let overhead = 5 + 1 + 10 + 6; // 22 cols for non-name, non-bar parts
    let available = width.saturating_sub(overhead);
    let name_width = (available * 2 / 5).clamp(15, 50);
    let bar_width = available.saturating_sub(name_width).max(10);
    let mut lines = Vec::new();

    for (i, entry) in visible.iter().enumerate().skip(scroll_offset).take(height) {
        let is_selected = i == app.cursor;
        let is_last = i == visible.len() - 1;

        let prefix = if is_last { " \u{2514}\u{2500}\u{2500} " } else { " \u{251c}\u{2500}\u{2500} " };
        let name = if entry.is_dir {
            format!("{}/", entry.name)
        } else {
            entry.name.clone()
        };

        let ratio = if parent.size > 0 {
            entry.size as f64 / parent.size as f64
        } else {
            0.0
        };
        let size_str = format_size(entry.size);
        let pct = if parent.size > 0 {
            format!(
                "{:>3}%",
                (entry.size as f64 / parent.size as f64 * 100.0) as u64
            )
        } else {
            "  0%".to_string()
        };

        let display_name = if name.len() > name_width {
            format!("{:.w$}", name, w = name_width)
        } else {
            format!("{:<w$}", name, w = name_width)
        };

        let style = if is_selected {
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };

        let name_color = if entry.is_dir {
            Color::Blue
        } else {
            Color::White
        };

        let bar_empty = if is_selected {
            Color::Rgb(65, 65, 65)
        } else {
            Color::Rgb(40, 40, 40)
        };

        let mut line_spans = vec![
            Span::styled(prefix.to_string(), style.fg(Color::DarkGray)),
            Span::styled(display_name, style.fg(name_color)),
            Span::styled(" ".to_string(), style),
        ];
        line_spans.extend(make_bar_spans(ratio, bar_width, style, bar_empty));
        line_spans.push(Span::styled(format!("{:>10}", size_str), style.fg(Color::Green)));
        line_spans.push(Span::styled(format!("  {}", pct), style.fg(Color::DarkGray)));
        let line = Line::from(line_spans);
        lines.push(line);
    }

    let tree = Paragraph::new(lines);
    f.render_widget(tree, area);
}

fn draw_delete_overlay(f: &mut Frame, path: &Path, size: u64) {
    let area = f.area();
    let size_str = format_size(size);
    let path_str = path.display().to_string();

    // popup is 2/3 of terminal width, clamped
    let popup_width = (area.width * 2 / 3).clamp(30, area.width.saturating_sub(4));
    let inner_width = popup_width.saturating_sub(2) as usize; // minus borders

    // Truncate path from the start if needed: "...long/path/name"
    let display_path = if path_str.len() > inner_width {
        let keep = inner_width.saturating_sub(3);
        format!("...{}", &path_str[path_str.len() - keep..])
    } else {
        path_str
    };

    let line1 = Line::from(vec![
        Span::styled(display_path, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled(format!("  ({})", size_str), Style::default().fg(Color::Yellow)),
    ]);
    let line2 = Line::from(Span::styled(
        "Permanent delete - not moved to trash, cannot be undone",
        Style::default().fg(Color::Red),
    ));
    let line3 = Line::from(vec![
        Span::styled("y", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        Span::styled("/N  ", Style::default().fg(Color::DarkGray)),
    ]);

    let popup_height = 5u16; // border + path line + warning line + y/N line + border
    let x = area.width.saturating_sub(popup_width) / 2;
    let y = area.height.saturating_sub(popup_height) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    f.render_widget(Clear, popup_area);
    let paragraph = Paragraph::new(vec![line1, line2, line3])
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Delete permanently? ")
                .border_style(Style::default().fg(Color::Red)),
        );
    f.render_widget(paragraph, popup_area);
}

fn draw_scan_overlay(f: &mut Frame, scan: &ScanState, frame_count: usize) {
    let area = f.area();
    let spinner_frames = [
        '\u{280b}', '\u{2819}', '\u{2839}', '\u{2838}', '\u{283c}', '\u{2834}', '\u{2826}',
        '\u{2827}', '\u{2807}', '\u{280f}',
    ];
    let spinner = spinner_frames[frame_count % spinner_frames.len()];
    let count = scan.progress.load(Ordering::Relaxed);
    let text = format!("{} Scanning... {} files", spinner, count);

    let popup_width = (text.len() as u16 + 4).min(area.width);
    let popup_height = 3u16;
    let x = area.width.saturating_sub(popup_width) / 2;
    let y = area.height.saturating_sub(popup_height) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    f.render_widget(Clear, popup_area);
    let paragraph = Paragraph::new(text)
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title(" Scanning "));
    f.render_widget(paragraph, popup_area);
}

fn draw_mkdir_overlay(f: &mut Frame, dest_dir: &Path) {
    let area = f.area();
    let dir_str = dest_dir.display().to_string();

    let popup_width = (area.width * 2 / 3).clamp(30, area.width.saturating_sub(4));
    let inner_width = popup_width.saturating_sub(2) as usize;

    let display_dir = if dir_str.len() > inner_width {
        let keep = inner_width.saturating_sub(3);
        format!("...{}", &dir_str[dir_str.len() - keep..])
    } else {
        dir_str
    };

    let line1 = Line::from(vec![Span::styled(
        format!("Create {}?", display_dir),
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )]);
    let line2 = Line::from(vec![
        Span::styled(
            "y",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("/N  ", Style::default().fg(Color::DarkGray)),
    ]);

    let popup_height = 4u16;
    let x = area.width.saturating_sub(popup_width) / 2;
    let y = area.height.saturating_sub(popup_height) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    f.render_widget(Clear, popup_area);
    let paragraph = Paragraph::new(vec![line1, line2])
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Create directory? ")
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(paragraph, popup_area);
}

fn draw_overwrite_overlay(f: &mut Frame, dest_path: &Path) {
    let area = f.area();
    let path_str = dest_path.display().to_string();

    let popup_width = (area.width * 2 / 3).clamp(30, area.width.saturating_sub(4));
    let inner_width = popup_width.saturating_sub(2) as usize;

    let display_path = if path_str.len() > inner_width {
        let keep = inner_width.saturating_sub(3);
        format!("...{}", &path_str[path_str.len() - keep..])
    } else {
        path_str
    };

    let line1 = Line::from(vec![Span::styled(
        format!("Overwrite {}?", display_path),
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )]);
    let line2 = Line::from(vec![
        Span::styled(
            "y",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("/N  ", Style::default().fg(Color::DarkGray)),
    ]);

    let popup_height = 4u16;
    let x = area.width.saturating_sub(popup_width) / 2;
    let y = area.height.saturating_sub(popup_height) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    f.render_widget(Clear, popup_area);
    let paragraph = Paragraph::new(vec![line1, line2])
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Overwrite? ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(paragraph, popup_area);
}

fn draw_move_dialog(f: &mut Frame, dialog: &MoveDialog) {
    let area = f.area();
    let popup_width = (area.width * 2 / 3).clamp(40, area.width.saturating_sub(4));
    let inner_width = popup_width.saturating_sub(2) as usize;

    let content_lines = 3 + dialog.targets.len() + 3;
    let popup_height = (content_lines as u16 + 2).min(area.height.saturating_sub(4));

    let x = area.width.saturating_sub(popup_width) / 2;
    let y = area.height.saturating_sub(popup_height) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    f.render_widget(Clear, popup_area);

    let mut lines = Vec::new();

    // Source path with size
    let path_str = dialog.source_path.display().to_string();
    let size_str = format_size(dialog.source_size);
    let display_path = if path_str.len() + size_str.len() + 4 > inner_width {
        let keep = inner_width.saturating_sub(size_str.len() + 7);
        format!("...{}", &path_str[path_str.len().saturating_sub(keep)..])
    } else {
        path_str
    };
    lines.push(Line::from(vec![
        Span::styled(
            format!(" {}", display_path),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  ({})", size_str),
            Style::default().fg(Color::Yellow),
        ),
    ]));

    lines.push(Line::from(""));

    // Target list
    for (i, target) in dialog.targets.iter().enumerate() {
        let is_selected = !dialog.in_custom && dialog.selected == i;
        let indicator = if is_selected { " > " } else { "   " };
        let target_str = target.display().to_string();
        let style = if is_selected {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        lines.push(Line::from(vec![
            Span::styled(indicator, Style::default().fg(Color::Cyan)),
            Span::styled(target_str, style),
        ]));
    }

    lines.push(Line::from(""));

    // Custom input
    let custom_style = if dialog.in_custom {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let cursor_indicator = if dialog.in_custom { " > " } else { "   " };
    lines.push(Line::from(vec![
        Span::styled(cursor_indicator, Style::default().fg(Color::Cyan)),
        Span::styled("Path: ", Style::default().fg(Color::DarkGray)),
        Span::styled(format!("{}_", dialog.custom_input), custom_style),
    ]));

    // Hints
    lines.push(Line::from(Span::styled(
        " Enter:confirm  Esc:cancel  Tab:complete",
        Style::default().fg(Color::DarkGray),
    )));

    let paragraph = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Move ")
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(paragraph, popup_area);
}

fn format_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

fn draw_move_progress_overlay(f: &mut Frame, progress: &MoveProgress, frame_count: usize) {
    let area = f.area();
    let spinner_frames = [
        '\u{280b}', '\u{2819}', '\u{2839}', '\u{2838}', '\u{283c}', '\u{2834}', '\u{2826}',
        '\u{2827}', '\u{2807}', '\u{280f}',
    ];
    let spinner = spinner_frames[frame_count % spinner_frames.len()];
    let copied = progress.bytes_copied.load(Ordering::Relaxed);
    let elapsed = progress.started_at.elapsed().as_secs_f64();

    let eta_str = if copied > 0 && elapsed > 0.5 && progress.total_bytes > copied {
        let remaining = progress.total_bytes - copied;
        let rate = copied as f64 / elapsed;
        let eta_secs = (remaining as f64 / rate) as u64;
        format!("  ~{} left", format_eta(eta_secs))
    } else {
        String::new()
    };

    let text = format!(
        "{} {} / {}{}",
        spinner,
        format_size(copied),
        format_size(progress.total_bytes),
        eta_str
    );

    let ratio = if progress.total_bytes > 0 {
        copied as f64 / progress.total_bytes as f64
    } else {
        0.0
    };

    let popup_width = (text.len() as u16 + 4).clamp(30, area.width.saturating_sub(4));
    let popup_height = 5u16;
    let x = area.width.saturating_sub(popup_width) / 2;
    let y = area.height.saturating_sub(popup_height) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    let bar_width = popup_width.saturating_sub(2) as usize;
    let bar_spans = make_bar_spans(ratio, bar_width, Style::default(), Color::Rgb(40, 40, 40));

    f.render_widget(Clear, popup_area);
    let paragraph = Paragraph::new(vec![
        Line::from(bar_spans),
        Line::from(text),
        Line::from(Span::styled(" Esc:cancel", Style::default().fg(Color::DarkGray))),
    ])
    .alignment(Alignment::Center)
    .block(Block::default().borders(Borders::ALL).title(" Moving... "));
    f.render_widget(paragraph, popup_area);
}

fn draw_footer(f: &mut Frame, _app: &App, area: Rect) {
    let hints =
        " \u{2191}/k \u{2193}/j:nav  \u{2192}/l/Enter:open  \u{2190}/h/Bksp:back  d/Del:delete  m:move  r/R:rescan  s:sudo  .:hidden  q:quit";
    let footer = Paragraph::new(Span::styled(hints, Style::default().fg(Color::DarkGray)));
    f.render_widget(footer, area);
}

fn main() -> io::Result<()> {
    let cli = Cli::parse();
    let scan_path = cli.path.canonicalize().unwrap_or(cli.path.clone());

    let mut app = App::new(scan_path.clone());
    app.start_scan(scan_path, ScanKind::Initial);

    enable_raw_mode()?;
    stdout().execute(EnterAlternateScreen)?;

    let backend = ratatui::backend::CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;

    loop {
        if app.scanning.is_some() {
            app.frame_count = app.frame_count.wrapping_add(1);
            app.check_scan_complete();
        }
        if app.move_progress.is_some() {
            app.frame_count = app.frame_count.wrapping_add(1);
            app.check_move_complete();
        }

        terminal.draw(|f| draw(f, &app))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                // During scanning, only allow quit
                if app.scanning.is_some() {
                    match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            break
                        }
                        _ => continue,
                    }
                }

                if app.move_progress.is_some() {
                    match key.code {
                        KeyCode::Char('q') => break,
                        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                            break
                        }
                        KeyCode::Esc => {
                            if let Some(ref progress) = app.move_progress {
                                progress.cancel.store(true, Ordering::Relaxed);
                            }
                            continue;
                        }
                        _ => continue,
                    }
                }

                app.message = None;

                if app.confirm_delete.is_some() {
                    let confirm = app.confirm_delete.take().unwrap();
                    if key.code == KeyCode::Char('y') || key.code == KeyCode::Char('Y') {
                        let path = &confirm.0;
                        let result = if path.is_dir() {
                            std::fs::remove_dir_all(path)
                        } else {
                            std::fs::remove_file(path)
                        };
                        match result {
                            Ok(_) => {
                                app.delete_selected();
                                let parent = path.parent().unwrap_or(path);
                                app.message = Some(format!(
                                    "Deleted {} ({})",
                                    path.display(),
                                    format_free_space(parent)
                                ));
                            }
                            Err(e) => {
                                app.message = Some(format!("Error: {}", e));
                            }
                        }
                    } else {
                        app.message = Some("Delete cancelled".to_string());
                    }
                    continue;
                }

                if app.confirm_move_overwrite.is_some() {
                    let (source, dest_dir) = app.confirm_move_overwrite.take().unwrap();
                    if key.code == KeyCode::Char('y') || key.code == KeyCode::Char('Y') {
                        app.force_move(&source, &dest_dir);
                    } else {
                        app.message = Some("Move cancelled".to_string());
                    }
                    continue;
                }

                if app.confirm_move_mkdir.is_some() {
                    let (source, dest_dir) = app.confirm_move_mkdir.take().unwrap();
                    if key.code == KeyCode::Char('y') || key.code == KeyCode::Char('Y') {
                        match std::fs::create_dir_all(&dest_dir) {
                            Ok(_) => {
                                app.execute_move(&source, &dest_dir);
                            }
                            Err(e) => {
                                app.message =
                                    Some(format!("Failed to create directory: {}", e));
                            }
                        }
                    } else {
                        app.message = Some("Move cancelled".to_string());
                    }
                    continue;
                }

                if app.move_dialog.is_some() {
                    app.handle_move_dialog_key(key.code);
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    KeyCode::Up | KeyCode::Char('k') => app.move_up(),
                    KeyCode::Down | KeyCode::Char('j') => app.move_down(),
                    KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => app.enter(),
                    KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => app.go_back(),
                    KeyCode::Char('d') | KeyCode::Delete => {
                        if let Some(entry) = app.selected_entry() {
                            app.confirm_delete = Some((entry.path.clone(), entry.size));
                        }
                    }
                    KeyCode::Char('m') => app.open_move_dialog(),
                    KeyCode::Char('r') => app.start_subtree_scan(),
                    KeyCode::Char('R') => {
                        let restore_names = app.get_nav_path_names();
                        let scan_path = app.scan_path.clone();
                        app.start_scan(scan_path, ScanKind::Full { restore_names });
                    }
                    KeyCode::Char('s') => {
                        disable_raw_mode()?;
                        stdout().execute(LeaveAlternateScreen)?;

                        let exe =
                            env::current_exe().unwrap_or_else(|_| PathBuf::from("dusk"));
                        let current_path = app.current_entry().path.clone();
                        let err = Command::new("sudo").arg(&exe).arg(&current_path).status();

                        match err {
                            Ok(status) => {
                                std::process::exit(status.code().unwrap_or(0));
                            }
                            Err(e) => {
                                enable_raw_mode()?;
                                stdout().execute(EnterAlternateScreen)?;
                                terminal = Terminal::new(
                                    ratatui::backend::CrosstermBackend::new(stdout()),
                                )?;
                                app.message = Some(format!("sudo failed: {}", e));
                            }
                        }
                    }
                    KeyCode::Char('.') => app.toggle_hidden(),
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    stdout().execute(LeaveAlternateScreen)?;
    Ok(())
}
