mod checker;
mod cli;
mod completions;
mod config;
mod deps;
mod discovery;
mod docker;
mod filter;
mod json;
mod notify;
mod runner;
mod tui;
mod user_config;

use anyhow::{Context, Result, bail};
use clap::Parser;
use cli::{CheckFilter, Cli, Command, ConfigAction, ProjectFilter};
use config::LayoutConfig;
use config::{Config, Project, find_config};
use discovery::discover_compose_files;
use docker::ComposeCmd;
use filter::filter_projects;
use runner::{RunEvent, Runner, print_summary, run_sequential};
use std::collections::BTreeMap;
use std::path::PathBuf;
use user_config::UserConfig;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let user_config = UserConfig::load();

    match cli.command {
        None => {
            handle_home(cli.base_path, cli.config, cli.context, &user_config).await?;
        }
        Some(Command::Completions { shell }) => {
            completions::generate_completions(shell);
        }
        Some(Command::Config { action }) => {
            handle_config(action, cli.base_path).await?;
        }
        Some(Command::List(filter)) => {
            handle_list(cli.base_path, cli.config, &filter, cli.json)?;
        }
        Some(Command::Deps(filter)) => {
            handle_deps(cli.base_path, cli.config, &filter, cli.json)?;
        }
        Some(Command::Pull(f)) => {
            run_command(
                ComposeCmd::Pull,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
        Some(Command::Check(f)) => {
            handle_check(f, cli.base_path, cli.config, cli.context, cli.json).await?;
        }
        Some(Command::Up(f)) => {
            run_command(
                ComposeCmd::Up,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
        Some(Command::Rebuild(f)) => {
            run_command(
                ComposeCmd::Rebuild,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
        Some(Command::Stop(f)) => {
            run_command(
                ComposeCmd::Stop,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
        Some(Command::Down(f)) => {
            run_command(
                ComposeCmd::Down,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
        Some(Command::Restart(f)) => {
            run_command(
                ComposeCmd::Restart,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
        Some(Command::Rm(f)) => {
            run_command(
                ComposeCmd::Rm,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
        Some(Command::Rmi(f)) => {
            run_command(
                ComposeCmd::Rmi,
                f,
                cli.base_path,
                cli.config,
                cli.context,
                &user_config,
                cli.json,
            )
            .await?
        }
    }

    Ok(())
}

/// Resolve base path from CLI arg, env var, or current directory.
fn resolve_base_path(cli_base_path: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = cli_base_path {
        return Ok(path);
    }
    if let Ok(path) = std::env::var("DOCKER_DATA_PATH") {
        return Ok(PathBuf::from(path));
    }
    std::env::current_dir().context("Failed to get current directory")
}

/// Load config from explicit path or find it in base_path.
fn load_config(base_path: &std::path::Path, config_path: Option<PathBuf>) -> Result<Config> {
    let path = if let Some(p) = config_path {
        p
    } else {
        find_config(base_path)
            .ok_or_else(|| anyhow::anyhow!("No config found. Run 'dcc config init' first."))?
    };
    Config::load(&path)
}

/// Get filtered projects as (key, compose_file_path) pairs.
fn get_projects(
    base_path: &std::path::Path,
    config: &Config,
    filter: &ProjectFilter,
) -> Vec<(String, PathBuf)> {
    let filtered = filter_projects(&config.projects, &filter.include, &filter.exclude);
    filtered
        .into_iter()
        .map(|(key, project)| {
            let compose_path = base_path.join(&project.path).join(&project.compose_name);
            (key.clone(), compose_path)
        })
        .collect()
}

async fn handle_config(action: ConfigAction, cli_base_path: Option<PathBuf>) -> Result<()> {
    match action {
        ConfigAction::Init => {
            let base_path = resolve_base_path(cli_base_path)?;
            let discovered = discover_compose_files(&base_path)?;

            let mut projects = BTreeMap::new();
            for d in &discovered {
                projects.insert(
                    d.key.clone(),
                    Project {
                        path: d.relative_path.clone(),
                        compose_name: d.compose_file.clone(),
                        exclude: false,
                    },
                );
            }

            let config = Config {
                last_scan: chrono::Utc::now().to_rfc3339(),
                version: "2.0.0".to_string(),
                projects,
                layout: LayoutConfig::default(),
            };

            config.save(&base_path)?;
            println!(
                "Found {} compose projects in {}",
                discovered.len(),
                base_path.display()
            );
        }
        ConfigAction::Update => {
            let base_path = resolve_base_path(cli_base_path)?;
            let config_path = find_config(&base_path)
                .ok_or_else(|| anyhow::anyhow!("No config found. Run 'dcc config init' first."))?;
            let mut config = Config::load(&config_path)?;

            let discovered = discover_compose_files(&base_path)?;
            let discovered_keys: std::collections::HashSet<String> =
                discovered.iter().map(|d| d.key.clone()).collect();

            // Add new projects
            let mut added = 0;
            for d in &discovered {
                if !config.projects.contains_key(&d.key) {
                    config.projects.insert(
                        d.key.clone(),
                        Project {
                            path: d.relative_path.clone(),
                            compose_name: d.compose_file.clone(),
                            exclude: false,
                        },
                    );
                    added += 1;
                }
            }

            // Remove projects whose compose files no longer exist
            let removed_keys: Vec<String> = config
                .projects
                .keys()
                .filter(|k| !discovered_keys.contains(*k))
                .cloned()
                .collect();
            let removed = removed_keys.len();
            for key in removed_keys {
                config.projects.remove(&key);
            }

            config.last_scan = chrono::Utc::now().to_rfc3339();
            // Save as .dcc-config.json (migrates from legacy)
            config.save(&base_path)?;
            println!("Added {}, removed {} projects", added, removed);
        }
        ConfigAction::Show => {
            let base_path = resolve_base_path(cli_base_path)?;
            let config_path = find_config(&base_path)
                .ok_or_else(|| anyhow::anyhow!("No config found. Run 'dcc config init' first."))?;
            let config = Config::load(&config_path)?;
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
    }
    Ok(())
}

fn handle_list(
    cli_base_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    filter: &ProjectFilter,
    json: bool,
) -> Result<()> {
    let base_path = resolve_base_path(cli_base_path)?;
    let config = load_config(&base_path, config_path)?;
    let filtered = filter_projects(&config.projects, &filter.include, &filter.exclude);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json::build_list(&filtered))?
        );
        return Ok(());
    }

    if filtered.is_empty() {
        println!("No projects found matching filters.");
        return Ok(());
    }

    // Print table header
    println!(
        "{:<30} {:<40} {:<25} EXCLUDED",
        "PROJECT", "PATH", "COMPOSE FILE"
    );
    println!("{}", "\u{2500}".repeat(100));

    for (key, project) in &filtered {
        println!(
            "{:<30} {:<40} {:<25} {}",
            key,
            project.path,
            project.compose_name,
            if project.exclude { "yes" } else { "no" }
        );
    }

    let active_count = config.active_projects().len();
    let excluded_count = config.projects.len() - active_count;
    if excluded_count > 0 {
        println!(
            "\n{} projects ({} excluded)",
            filtered.len(),
            excluded_count
        );
    } else {
        println!("\n{} projects", filtered.len());
    }
    Ok(())
}

fn handle_deps(
    cli_base_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    filter: &ProjectFilter,
    json: bool,
) -> Result<()> {
    let base_path = resolve_base_path(cli_base_path)?;
    let config = load_config(&base_path, config_path)?;

    if json {
        let out = match deps::analyze_deps(&base_path, &config, &filter.include, &filter.exclude)? {
            Some(result) => {
                let graph = deps::build_project_graph(
                    &base_path,
                    &config,
                    &filter.include,
                    &filter.exclude,
                )?;
                json::build_deps(&result, &graph)
            }
            // No projects matched — emit an empty document.
            None => json::build_deps(
                &deps::DepsResult {
                    project_deps: Vec::new(),
                    shared_resources: Vec::new(),
                },
                &deps::ProjectGraph {
                    deps: BTreeMap::new(),
                },
            ),
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    deps::show_deps(&base_path, &config, &filter.include, &filter.exclude)
}

async fn run_command(
    cmd: ComposeCmd,
    filter: ProjectFilter,
    cli_base_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    docker_context: Option<String>,
    user_config: &UserConfig,
    json: bool,
) -> Result<()> {
    let base_path = resolve_base_path(cli_base_path)?;
    let config = load_config(&base_path, config_path)?;
    let mut projects = get_projects(&base_path, &config, &filter);

    if projects.is_empty() {
        if json {
            // Empty summary so a consumer always gets a valid object.
            println!(
                "{}",
                serde_json::to_string(&json::build_summary(&cmd, &[]))?
            );
        } else {
            println!("No projects matched filters.");
        }
        return Ok(());
    }

    if filter.dry_run {
        if json {
            let plan = serde_json::json!({
                "command": cmd.label(),
                "dry_run": true,
                "projects": projects
                    .iter()
                    .map(|(key, path)| serde_json::json!({
                        "project": key,
                        "path": path.display().to_string(),
                    }))
                    .collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string(&plan)?);
            return Ok(());
        }
        println!(
            "Would run '{}' on {} projects:",
            cmd.label(),
            projects.len()
        );
        for (key, path) in &projects {
            println!("  {} ({})", key, path.display());
        }
        return Ok(());
    }

    // Build dependency graph if needed
    let use_deps = !filter.no_deps && (cmd.needs_forward_deps() || cmd.needs_reverse_deps());
    let graph = if use_deps {
        let g = deps::build_project_graph(&base_path, &config, &filter.include, &filter.exclude)?;
        let g = if cmd.needs_reverse_deps() {
            g.reversed()
        } else {
            g
        };
        // Sort projects by topological order
        let order = deps::topo_sort(&g).context("Cannot determine execution order")?;
        let project_map: std::collections::HashMap<String, PathBuf> = projects.drain(..).collect();
        projects = order
            .into_iter()
            .filter_map(|key| project_map.get(&key).map(|path| (key, path.clone())))
            .collect();
        Some(g)
    } else {
        None
    };

    let non_tty = !std::io::IsTerminal::is_terminal(&std::io::stdout());

    let results = if filter.sequential {
        // In JSON mode the human inline output is suppressed; the summary is the
        // sole stdout artifact.
        run_sequential(
            projects,
            cmd.clone(),
            filter.quiet || json,
            graph.as_ref(),
            docker_context.as_deref(),
        )
        .await
    } else if filter.no_tui || non_tty || json {
        // `--json` forces the headless path (no TUI) even on a TTY.
        let concurrency = filter.concurrency.unwrap_or(4).max(1);
        run_headless(
            projects,
            cmd.clone(),
            concurrency,
            filter.quiet,
            graph.as_ref(),
            docker_context,
            json,
        )
        .await
    } else {
        return run_tui(
            projects,
            cmd,
            graph,
            docker_context,
            &config.layout,
            user_config,
        )
        .await
        .map(|_| ());
    };

    let total = results.len();
    let succeeded = results.iter().filter(|r| r.success).count();
    let failed = total - succeeded;
    notify::send_completion_notification(succeeded, failed, total);

    if json {
        // Compact final summary as the last line of the NDJSON stream.
        println!(
            "{}",
            serde_json::to_string(&json::build_summary(&cmd, &results))?
        );
    } else if !filter.quiet {
        print_summary(&results, &cmd);
    }

    if results.iter().any(|r| !r.success) {
        bail!("Some projects failed");
    }

    Ok(())
}

async fn handle_check(
    check_filter: CheckFilter,
    cli_base_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    docker_context: Option<String>,
    json: bool,
) -> Result<()> {
    let base_path = resolve_base_path(cli_base_path)?;
    let config = load_config(&base_path, config_path)?;
    let projects = get_projects(&base_path, &config, &check_filter.filter);

    if projects.is_empty() {
        if json {
            println!("[]");
        } else {
            println!("No projects matched filters.");
        }
        return Ok(());
    }

    if check_filter.filter.dry_run {
        if json {
            let plan = serde_json::json!({
                "dry_run": true,
                "projects": projects.iter().map(|(key, _)| key).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string(&plan)?);
            return Ok(());
        }
        println!("Would check {} projects:", projects.len());
        for (key, _) in &projects {
            println!("  {}", key);
        }
        return Ok(());
    }

    let all_current = checker::run_check(
        projects,
        check_filter.filter.quiet,
        check_filter.registry,
        json,
        docker_context,
    )
    .await?;

    if !all_current {
        bail!("Some containers are stale");
    }

    Ok(())
}

async fn handle_home(
    cli_base_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    docker_context: Option<String>,
    user_config: &UserConfig,
) -> Result<()> {
    if !std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        bail!(
            "Homescreen requires a TTY. Use a subcommand (e.g. dcc pull, dcc up) in non-interactive mode."
        );
    }

    loop {
        let base_path = resolve_base_path(cli_base_path.clone())?;
        let config = load_config(&base_path, config_path.clone())?;

        let active = config.active_projects();
        if active.is_empty() {
            bail!("No active projects found. Run 'dcc config init' first.");
        }

        let projects: Vec<(String, PathBuf)> = active
            .into_iter()
            .map(|(key, project)| {
                let compose_path = base_path.join(&project.path).join(&project.compose_name);
                (key.clone(), compose_path)
            })
            .collect();

        let Some(selection) = run_home_tui(projects)? else {
            break;
        };

        let cmd = selection.action.to_compose_cmd();
        let back_to_home = run_tui(
            selection.projects,
            cmd,
            None,
            docker_context.clone(),
            &config.layout,
            user_config,
        )
        .await?;
        if !back_to_home {
            break;
        }
    }

    Ok(())
}

fn run_home_tui(projects: Vec<(String, PathBuf)>) -> Result<Option<tui::home::HomeSelection>> {
    use crossterm::event::{self, Event, KeyEventKind};
    use crossterm::{
        execute,
        terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
    };
    use ratatui::Terminal;
    use ratatui::backend::CrosstermBackend;
    use tui::home::{HomeApp, handle_home_key};
    use tui::home_ui::draw_home;

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = HomeApp::new(projects);

    loop {
        terminal.draw(|f| draw_home(f, &app))?;

        if event::poll(std::time::Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            handle_home_key(&mut app, key);
        }

        if app.quit {
            break;
        }
        if app.confirmed.is_some() {
            break;
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    Ok(app.confirmed)
}

/// One formatted line of headless output and which stream it belongs on.
struct HeadlessLine {
    text: String,
    stderr: bool,
}

fn out(text: String) -> HeadlessLine {
    HeadlessLine {
        text,
        stderr: false,
    }
}

fn err(text: String) -> HeadlessLine {
    HeadlessLine { text, stderr: true }
}

/// At most one pull-progress line per project per this interval, so a
/// non-interactive caller can tell a long pull isn't stuck without log spam.
const HEADLESS_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Formats `RunEvent`s into plain prefixed text for the headless (non-TUI)
/// parallel path. Holds per-project progress throttle state.
struct HeadlessPrinter {
    quiet: bool,
    last_progress: std::collections::HashMap<String, std::time::Instant>,
}

impl HeadlessPrinter {
    fn new(quiet: bool) -> Self {
        Self {
            quiet,
            last_progress: std::collections::HashMap::new(),
        }
    }

    /// Returns the line to print for this event, or `None` to suppress it.
    /// `now` is injected so progress throttling is unit-testable.
    fn line(&mut self, event: &RunEvent, now: std::time::Instant) -> Option<HeadlessLine> {
        if self.quiet {
            return None;
        }
        match event {
            RunEvent::Started { project_key, .. } => {
                Some(out(format!("==> {project_key} starting")))
            }
            RunEvent::Waiting { project_key } => Some(out(format!(
                "\u{2026} {project_key} waiting on dependencies"
            ))),
            RunEvent::Skipped { project_key } => Some(out(format!(
                "\u{2298} {project_key} skipped (dependency failed)"
            ))),
            RunEvent::Output {
                project_key,
                line,
                is_stderr,
            } => Some(HeadlessLine {
                text: format!("{project_key} | {line}"),
                stderr: *is_stderr,
            }),
            RunEvent::Progress {
                project_key,
                status,
                percent,
                ..
            } => {
                let fresh = self
                    .last_progress
                    .get(project_key)
                    .is_none_or(|t| now.duration_since(*t) >= HEADLESS_PROGRESS_INTERVAL);
                if !fresh {
                    return None;
                }
                self.last_progress.insert(project_key.clone(), now);
                let pct = percent.map(|p| format!(" {p}%")).unwrap_or_default();
                Some(out(format!("{project_key} | {status}{pct}")))
            }
            RunEvent::Completed { result } => {
                if result.success {
                    Some(out(format!(
                        "\u{2713} {} ({})",
                        result.project_key,
                        tui::widgets::format_duration(result.duration)
                    )))
                } else {
                    Some(err(format!(
                        "\u{2717} {} (exit {})",
                        result.project_key, result.exit_code
                    )))
                }
            }
        }
    }
}

/// Drive the parallel `Runner` with plain-text output (no TUI). Used for the
/// non-TTY default and the explicit `--no-tui`/`--headless` flag.
async fn run_headless(
    projects: Vec<(String, PathBuf)>,
    cmd: ComposeCmd,
    concurrency: usize,
    quiet: bool,
    graph: Option<&deps::ProjectGraph>,
    docker_context: Option<String>,
    json: bool,
) -> Vec<docker::ComposeResult> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    let runner = Runner::new(concurrency);
    let mut printer = HeadlessPrinter::new(quiet);

    // Run the runner and the print loop concurrently (no spawn) so the borrowed
    // `graph` stays valid; the runner drops `tx` on completion, closing `rx`.
    let run_fut = runner.run(projects, cmd, tx, graph, docker_context);
    let print_fut = async {
        while let Some(event) = rx.recv().await {
            if json {
                // One compact JSON object per event (NDJSON), all on stdout.
                if let Ok(line) = serde_json::to_string(&json::event_to_value(&event)) {
                    println!("{}", line);
                }
            } else if let Some(line) = printer.line(&event, std::time::Instant::now()) {
                if line.stderr {
                    eprintln!("{}", line.text);
                } else {
                    println!("{}", line.text);
                }
            }
        }
    };
    let (results, ()) = tokio::join!(run_fut, print_fut);
    results
}

/// Run the TUI for a command. Returns `true` if the user wants to go back to the homescreen.
async fn run_tui(
    projects: Vec<(String, PathBuf)>,
    cmd: ComposeCmd,
    graph: Option<deps::ProjectGraph>,
    docker_context: Option<String>,
    layout: &LayoutConfig,
    _user_config: &UserConfig,
) -> Result<bool> {
    use crossterm::{
        event::{DisableMouseCapture, EnableMouseCapture},
        execute,
        terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
    };
    use ratatui::Terminal;
    use ratatui::backend::CrosstermBackend;
    use tui::App;
    use tui::event::{AppEvent, handle_key, handle_mouse, next_event};
    use tui::ui::draw;

    let (tx, rx) = tokio::sync::mpsc::channel(256);
    let project_keys: Vec<String> = projects.iter().map(|(k, _)| k.clone()).collect();
    let command_label = cmd.label().to_string();

    let concurrency = layout.panes().min(projects.len()).max(1);
    let runner = Runner::new(concurrency);

    // Spawn runner in background
    let runner_handle = tokio::spawn(async move {
        runner
            .run(projects, cmd, tx, graph.as_ref(), docker_context)
            .await
    });

    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(
        project_keys,
        command_label,
        rx,
        concurrency,
        layout.columns,
        layout.rows,
    );
    let mut input_stream = crossterm::event::EventStream::new();

    // Main TUI loop
    let result: Result<bool> = loop {
        terminal.draw(|f| draw(f, &mut app))?;

        match next_event(&mut app.event_rx, &mut input_stream).await {
            AppEvent::Key(key) => {
                if handle_key(&mut app, key) {
                    break Ok(app.mode == tui::AppMode::BackToHome);
                }
            }
            AppEvent::Mouse(mouse) => {
                handle_mouse(&mut app, mouse);
            }
            AppEvent::Docker(event) => {
                app.handle_docker_event(event);
            }
            AppEvent::Tick => {}
        }
    };

    // Cleanup terminal
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    // Wait for runner to finish
    let _ = runner_handle.await;

    let back_to_home = result?;

    // Print final summary (skip if going back to homescreen)
    if !back_to_home {
        let succeeded = app.succeeded_count();
        let failed = app.failed_count();
        let total = app.projects.len();
        println!(
            "{}: {}/{} projects succeeded",
            if failed == 0 { "Complete" } else { "Done" },
            succeeded,
            total
        );
        if failed > 0 {
            for p in &app.projects {
                match &p.status {
                    tui::ProjectStatus::Failed { exit_code } => {
                        println!("  \u{2717} {} (exit {})", p.key, exit_code);
                    }
                    tui::ProjectStatus::Skipped => {
                        println!("  \u{2298} {} (skipped)", p.key);
                    }
                    _ => {}
                }
            }
            bail!("Some projects failed");
        }
    }

    Ok(back_to_home)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::TempDir;

    // Serialize env-var-mutating tests to avoid races
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_resolve_base_path_cli_arg() {
        let result = resolve_base_path(Some(PathBuf::from("/some/path"))).unwrap();
        assert_eq!(result, PathBuf::from("/some/path"));
    }

    #[test]
    fn test_resolve_base_path_env_var() {
        let _lock = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var("DOCKER_DATA_PATH", "/env/path") };
        let result = resolve_base_path(None).unwrap();
        unsafe { std::env::remove_var("DOCKER_DATA_PATH") };
        assert_eq!(result, PathBuf::from("/env/path"));
    }

    #[test]
    fn test_resolve_base_path_cli_overrides_env() {
        let _lock = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var("DOCKER_DATA_PATH", "/env/path") };
        let result = resolve_base_path(Some(PathBuf::from("/cli/path"))).unwrap();
        unsafe { std::env::remove_var("DOCKER_DATA_PATH") };
        assert_eq!(result, PathBuf::from("/cli/path"));
    }

    #[test]
    fn test_resolve_base_path_falls_back_to_cwd() {
        let _lock = ENV_LOCK.lock().unwrap();
        unsafe { std::env::remove_var("DOCKER_DATA_PATH") };
        let result = resolve_base_path(None).unwrap();
        assert_eq!(result, std::env::current_dir().unwrap());
    }

    #[test]
    fn test_load_config_valid_path() {
        let tmp = TempDir::new().unwrap();
        let config = Config {
            last_scan: "2024-01-01T00:00:00Z".to_string(),
            version: "2.0.0".to_string(),
            projects: BTreeMap::new(),
            layout: LayoutConfig::default(),
        };
        config.save(tmp.path()).unwrap();
        let loaded = load_config(tmp.path(), None).unwrap();
        assert_eq!(loaded.version, "2.0.0");
    }

    #[test]
    fn test_load_config_explicit_missing_path() {
        let result = load_config(
            std::path::Path::new("/nonexistent"),
            Some(PathBuf::from("/nonexistent/config.json")),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_get_projects_builds_tuples() {
        let tmp = TempDir::new().unwrap();
        let mut projects = BTreeMap::new();
        projects.insert(
            "web-app".to_string(),
            Project {
                path: "web/app".to_string(),
                compose_name: "docker-compose.yml".to_string(),
                exclude: false,
            },
        );
        projects.insert(
            "db".to_string(),
            Project {
                path: "db".to_string(),
                compose_name: "compose.yml".to_string(),
                exclude: false,
            },
        );
        let config = Config {
            last_scan: "2024-01-01T00:00:00Z".to_string(),
            version: "2.0.0".to_string(),
            projects,
            layout: LayoutConfig::default(),
        };
        let filter = ProjectFilter::default();
        let result = get_projects(tmp.path(), &config, &filter);
        assert_eq!(result.len(), 2);
        // BTreeMap ordering: "db" before "web-app"
        assert_eq!(result[0].0, "db");
        assert_eq!(result[0].1, tmp.path().join("db").join("compose.yml"));
        assert_eq!(result[1].0, "web-app");
        assert_eq!(
            result[1].1,
            tmp.path().join("web/app").join("docker-compose.yml")
        );
    }

    fn completed(key: &str, success: bool, exit_code: i32) -> RunEvent {
        RunEvent::Completed {
            result: docker::ComposeResult {
                project_key: key.to_string(),
                success,
                exit_code,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(3),
                containers_affected: 1,
            },
        }
    }

    #[test]
    fn test_headless_status_transitions() {
        let mut p = HeadlessPrinter::new(false);
        let now = std::time::Instant::now();

        let started = p
            .line(
                &RunEvent::Started {
                    project_key: "web".to_string(),
                    worker_slot: 0,
                },
                now,
            )
            .unwrap();
        assert_eq!(started.text, "==> web starting");
        assert!(!started.stderr);

        let skipped = p
            .line(
                &RunEvent::Skipped {
                    project_key: "db".to_string(),
                },
                now,
            )
            .unwrap();
        assert_eq!(skipped.text, "\u{2298} db skipped (dependency failed)");
        assert!(!skipped.stderr);
    }

    #[test]
    fn test_headless_completed_success_and_failure() {
        let mut p = HeadlessPrinter::new(false);
        let now = std::time::Instant::now();

        let ok = p.line(&completed("web", true, 0), now).unwrap();
        assert_eq!(ok.text, "\u{2713} web (3.0s)");
        assert!(!ok.stderr);

        let bad = p.line(&completed("db", false, 1), now).unwrap();
        assert_eq!(bad.text, "\u{2717} db (exit 1)");
        assert!(bad.stderr);
    }

    #[test]
    fn test_headless_output_routing() {
        let mut p = HeadlessPrinter::new(false);
        let now = std::time::Instant::now();

        let so = p
            .line(
                &RunEvent::Output {
                    project_key: "web".to_string(),
                    line: "hello".to_string(),
                    is_stderr: false,
                },
                now,
            )
            .unwrap();
        assert_eq!(so.text, "web | hello");
        assert!(!so.stderr);

        let se = p
            .line(
                &RunEvent::Output {
                    project_key: "web".to_string(),
                    line: "oops".to_string(),
                    is_stderr: true,
                },
                now,
            )
            .unwrap();
        assert_eq!(se.text, "web | oops");
        assert!(se.stderr);
    }

    #[test]
    fn test_headless_progress_throttled() {
        let mut p = HeadlessPrinter::new(false);
        let now = std::time::Instant::now();
        let progress = |status: &str| RunEvent::Progress {
            project_key: "web".to_string(),
            id: "layer1".to_string(),
            parent_id: None,
            status: status.to_string(),
            text: String::new(),
            current: None,
            total: None,
            percent: Some(50),
        };

        // First progress event prints; an immediate second is throttled.
        assert!(p.line(&progress("Downloading"), now).is_some());
        assert!(p.line(&progress("Downloading"), now).is_none());

        // After the interval elapses, it prints again.
        let later = now + HEADLESS_PROGRESS_INTERVAL;
        let third = p.line(&progress("Extracting"), later).unwrap();
        assert_eq!(third.text, "web | Extracting 50%");
    }

    #[test]
    fn test_headless_quiet_suppresses_everything() {
        let mut p = HeadlessPrinter::new(true);
        let now = std::time::Instant::now();
        assert!(
            p.line(
                &RunEvent::Started {
                    project_key: "web".to_string(),
                    worker_slot: 0,
                },
                now
            )
            .is_none()
        );
        assert!(p.line(&completed("web", false, 1), now).is_none());
    }
}
