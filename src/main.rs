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
    io::{self, stdout},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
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

struct ScanState {
    progress: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    result: Arc<Mutex<Option<Entry>>>,
    _handle: thread::JoinHandle<()>,
    restore_path: Option<Vec<String>>,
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
        }
    }

    fn start_scan(&mut self, restore_path: Option<Vec<String>>) {
        let progress = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let result: Arc<Mutex<Option<Entry>>> = Arc::new(Mutex::new(None));

        let p = progress.clone();
        let d = done.clone();
        let r = result.clone();
        let path = self.scan_path.clone();

        let handle = thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            let root = scan_directory(&path, &p, &cancel);
            *r.lock().unwrap() = Some(root);
            d.store(true, Ordering::Release);
        });

        self.scanning = Some(ScanState {
            progress,
            done,
            result,
            _handle: handle,
            restore_path,
        });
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
        if let Some(root) = scan.result.lock().unwrap().take() {
            self.root = root;
            if let Some(path_names) = scan.restore_path {
                self.restore_nav(&path_names);
                self.message = Some("Rescan complete".to_string());
            } else {
                self.nav_stack.clear();
                self.cursor = 0;
            }
        }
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

        // Adjust cursor if it's now past the end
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
            if vis_count == 0 {
                self.cursor = 0;
            } else if self.cursor >= vis_count {
                self.cursor = vis_count - 1;
            }
        }

        Some((deleted_path, deleted_size))
    }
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

    if let Some((ref path, size)) = app.confirm_delete {
        draw_delete_overlay(f, path, size);
    } else if let Some(ref scan) = app.scanning {
        draw_scan_overlay(f, scan, app.frame_count);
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
    let line2 = Line::from(vec![
        Span::styled("y", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        Span::styled("/N  ", Style::default().fg(Color::DarkGray)),
    ]);

    let popup_height = 4u16; // border + path line + y/N line + border
    let x = area.width.saturating_sub(popup_width) / 2;
    let y = area.height.saturating_sub(popup_height) / 2;
    let popup_area = Rect::new(x, y, popup_width, popup_height);

    f.render_widget(Clear, popup_area);
    let paragraph = Paragraph::new(vec![line1, line2])
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Delete? ")
                .border_style(Style::default().fg(Color::Red)),
        );
    f.render_widget(paragraph, popup_area);
}

fn draw_scan_overlay(f: &mut Frame, scan: &ScanState, frame_count: usize) {
    let area = f.area();
    let spinner_frames = ['\u{280b}', '\u{2819}', '\u{2839}', '\u{2838}', '\u{283c}', '\u{2834}', '\u{2826}', '\u{2827}', '\u{2807}', '\u{280f}'];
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

fn draw_footer(f: &mut Frame, _app: &App, area: Rect) {
    let hints =
        " \u{2191}/k \u{2193}/j:nav  \u{2192}/l/Enter:open  \u{2190}/h/Bksp:back  d/Del:delete  r:rescan  s:sudo  .:hidden  q:quit";
    let footer = Paragraph::new(Span::styled(hints, Style::default().fg(Color::DarkGray)));
    f.render_widget(footer, area);
}

fn main() -> io::Result<()> {
    let cli = Cli::parse();
    let scan_path = cli.path.canonicalize().unwrap_or(cli.path.clone());

    let mut app = App::new(scan_path);
    app.start_scan(None);

    enable_raw_mode()?;
    stdout().execute(EnterAlternateScreen)?;

    let backend = ratatui::backend::CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;

    loop {
        if app.scanning.is_some() {
            app.frame_count = app.frame_count.wrapping_add(1);
            app.check_scan_complete();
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
                                app.message = Some(format!("Deleted {}", path.display()));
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
                    KeyCode::Char('r') => {
                        let path_names = app.get_nav_path_names();
                        app.start_scan(Some(path_names));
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
