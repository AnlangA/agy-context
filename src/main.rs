use agy_context::{
    ContextSize, PatchResult, app, cli_patch,
    discovery::{self, Installation},
    pclntab,
    profile::{self, Product},
    sha256, transaction,
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::{io, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(
    name = "agy-context",
    version,
    about = "Inspect, patch, and restore Antigravity context controls",
    long_about = "A verified, offline patch manager for supported Antigravity CLI, IDE, and desktop builds. Start with doctor, preview with plan, and use patch to apply changes. Unknown builds are never patched.",
    after_help = "Examples:\n  agy-context doctor\n  agy-context plan --context-limit 734K\n  agy-context patch --method pclntab --context-limit 734K\n  agy-context plan --target app --context 750K,1.5M\n  agy-context patch --target all\n  agy-context restore --target all\n\nUse --context-limit for universal Go pclntab compaction thresholds; --context menu entries apply only to the legacy 2.28.0 App profile."
)]
struct Cli {
    /// Emit machine-readable JSON, including errors.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum Target {
    #[default]
    All,
    Cli,
    App,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum Method {
    #[default]
    Auto,
    Pclntab,
    Profile,
}

#[derive(Args, Debug)]
struct Selection {
    /// Products to inspect or change; missing products are skipped with all.
    #[arg(long, value_enum, default_value_t = Target::All)]
    target: Target,
    /// Explicit CLI executable or installation directory.
    #[arg(long, value_name = "PATH")]
    cli_path: Option<PathBuf>,
    /// Desktop backend, Antigravity.exe, or App installation directory.
    #[arg(long, value_name = "PATH")]
    app_path: Option<PathBuf>,
}

#[derive(Args)]
struct PatchArgs {
    #[command(flatten)]
    selection: Selection,
    /// Patch engine selection: auto-detect, Go pclntab analysis, or static hash profile.
    #[arg(long, value_enum, default_value_t = Method::Auto)]
    method: Method,
    /// Backend compaction threshold for pclntab targets (256001..=1048576, default 512K).
    #[arg(long, value_name = "TOKENS")]
    context_limit: Option<ContextSize>,
    /// Add custom legacy 2.28.0 App context menu options; decimal K/M, e.g. 750K,1.5M.
    /// Does not choose a model or override the model/server's capacity.
    #[arg(long, value_name = "TOKENS", value_delimiter = ',')]
    context: Vec<ContextSize>,
    /// Print a complete plan without creating backups, receipts, or patches.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Discover installations and explain compatibility and backup readiness.
    Doctor(Selection),
    /// Show installed hashes and original/managed/legacy state.
    Status(Selection),
    /// Build and verify a patch in memory; write nothing.
    Plan(PatchArgs),
    /// Apply verified patches with backups and atomic per-file replacement.
    Patch(PatchArgs),
    /// Restore pristine binaries using verified managed or known legacy backups.
    Restore(Selection),
    /// List the exact binary profiles supported by this release.
    Profiles,
    /// Generate completions for your shell.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Serialize)]
struct Inspection {
    installations: Vec<Installation>,
    missing: Vec<String>,
}

#[derive(Serialize)]
struct PlanSummary {
    product: Product,
    path: PathBuf,
    profile: &'static str,
    current_sha256: String,
    original_sha256: String,
    planned_sha256: String,
    bytes: usize,
    target_changes: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    context_limit: Option<u32>,
    custom_context_tokens: Vec<u32>,
    changes: Vec<String>,
}

struct Prepared {
    installation: Installation,
    original: Vec<u8>,
    patch: PatchResult,
    summary: PlanSummary,
}

fn inspect(selection: &Selection, required: bool) -> Result<Inspection> {
    let products: &[Product] = match selection.target {
        Target::All => &[Product::Cli, Product::App],
        Target::Cli => &[Product::Cli],
        Target::App => &[Product::App],
    };
    ensure!(
        !matches!(selection.target, Target::App) || selection.cli_path.is_none(),
        "--cli-path requires --target cli or all"
    );
    ensure!(
        !matches!(selection.target, Target::Cli) || selection.app_path.is_none(),
        "--app-path requires --target app or all"
    );
    let mut result = Inspection {
        installations: vec![],
        missing: vec![],
    };
    for &product in products {
        let explicit = match product {
            Product::Cli => selection.cli_path.as_deref(),
            Product::App => selection.app_path.as_deref(),
        };
        match discovery::locate(product, explicit)? {
            Some(path) => result
                .installations
                .push(discovery::inspect(product, &path)?),
            None => result.missing.push(product.to_string()),
        }
    }
    if required {
        ensure!(
            !result.installations.is_empty(),
            "no installations found; supply --cli-path or --app-path"
        );
        ensure!(
            matches!(selection.target, Target::All) || result.missing.is_empty(),
            "requested product was not found; supply an explicit executable path"
        );
    }
    Ok(result)
}

fn prepare(args: &PatchArgs) -> Result<Vec<Prepared>> {
    ensure!(
        !matches!(args.selection.target, Target::Cli) || args.context.is_empty(),
        "custom contexts currently require --target app or all; use --context-limit <TOKENS> to set the backend compaction threshold for CLI/IDE/App"
    );
    ensure!(
        !matches!(args.method, Method::Pclntab) || args.context.is_empty(),
        "--context menu options apply only to legacy static App profiles; use --context-limit <TOKENS> with --method pclntab"
    );
    ensure!(
        !matches!(args.method, Method::Profile) || args.context_limit.is_none(),
        "--context-limit requires --method pclntab or auto"
    );
    let requested_limit = match args.context_limit {
        Some(c) => Some(pclntab::validate_context_limit(c.tokens)?),
        None => None,
    };
    let mut contexts = args.context.clone();
    contexts.sort();
    contexts.dedup();
    ensure!(
        contexts.len() <= 32,
        "at most 32 custom context choices are supported"
    );
    let inspection = inspect(&args.selection, true)?;
    if !contexts.is_empty() {
        ensure!(
            inspection
                .installations
                .iter()
                .any(|i| i.product == Product::App),
            "custom contexts require an installed App; supply --app-path"
        );
    }
    let mut prepared = vec![];
    for installation in inspection.installations {
        let original = discovery::original(&installation)?;
        let orig_hash = sha256(&original);
        let static_profile = profile::get(installation.product);
        let custom_tokens: Vec<u32> = if installation.product == Product::App {
            contexts.iter().map(|v| v.tokens).collect()
        } else {
            vec![]
        };
        let (profile_id, context_limit, effective_custom_tokens, patch) = match args.method {
            Method::Pclntab => {
                let limit = requested_limit.unwrap_or(pclntab::DEFAULT_CONTEXT_LIMIT);
                let analysis = pclntab::analyze(&original, Some(limit))?;
                let patch = pclntab::patch(&original, limit)?;
                (analysis.profile_id, Some(limit), vec![], patch)
            }
            Method::Profile => {
                ensure!(
                    orig_hash == static_profile.original_sha256
                        && original.len() == static_profile.size,
                    "{} does not match static profile {}",
                    installation.path.display(),
                    static_profile.id
                );
                let patch = match installation.product {
                    Product::Cli => cli_patch::patch(&original, &[])?,
                    Product::App => app::patch(&original, &contexts)?,
                };
                (static_profile.id, None, custom_tokens, patch)
            }
            Method::Auto => {
                if installation.product == Product::App
                    && !contexts.is_empty()
                    && orig_hash == profile::APP.original_sha256
                    && original.len() == profile::APP.size
                {
                    ensure!(
                        requested_limit.is_none(),
                        "cannot combine --context-limit with legacy static profile --context options"
                    );
                    let patch = app::patch(&original, &contexts)?;
                    (static_profile.id, None, custom_tokens, patch)
                } else if pclntab::analyze(
                    &original,
                    Some(requested_limit.unwrap_or(pclntab::DEFAULT_CONTEXT_LIMIT)),
                )
                .is_ok_and(|a| {
                    a.status == pclntab::BinaryStatus::Unpatched && a.host_entry_recognised
                }) {
                    ensure!(
                        installation.product != Product::App || contexts.is_empty(),
                        "--context menu options require the legacy 2.28.0 App profile; use --context-limit <TOKENS> for pclntab targets"
                    );
                    let limit = requested_limit.unwrap_or(pclntab::DEFAULT_CONTEXT_LIMIT);
                    let analysis = pclntab::analyze(&original, Some(limit))?;
                    let patch = pclntab::patch(&original, limit)?;
                    (analysis.profile_id, Some(limit), vec![], patch)
                } else if orig_hash == static_profile.original_sha256
                    && original.len() == static_profile.size
                {
                    ensure!(
                        requested_limit.is_none(),
                        "--context-limit is only supported for pclntab-compatible builds"
                    );
                    let patch = match installation.product {
                        Product::Cli => cli_patch::patch(&original, &[])?,
                        Product::App => app::patch(&original, &contexts)?,
                    };
                    (static_profile.id, None, custom_tokens, patch)
                } else {
                    let limit = requested_limit.unwrap_or(pclntab::DEFAULT_CONTEXT_LIMIT);
                    let _ = pclntab::patch(&original, limit)?;
                    bail!(
                        "binary at {} is neither a compatible pclntab build nor static profile {}",
                        installation.path.display(),
                        static_profile.id
                    );
                }
            }
        };
        let planned_hash = sha256(&patch.bytes);
        let summary = PlanSummary {
            product: installation.product,
            path: installation.path.clone(),
            profile: profile_id,
            current_sha256: installation.sha256.clone(),
            original_sha256: orig_hash,
            planned_sha256: planned_hash.clone(),
            bytes: patch.bytes.len(),
            target_changes: planned_hash != installation.sha256,
            context_limit,
            custom_context_tokens: effective_custom_tokens,
            changes: patch.changes.clone(),
        };
        prepared.push(Prepared {
            installation,
            original,
            patch,
            summary,
        });
    }
    Ok(prepared)
}

fn print_inspection(value: &Inspection, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
        return Ok(());
    }
    for i in &value.installations {
        println!(
            "{} {}  [{}]\n  {}\n  SHA256 {}\n  {}",
            i.product,
            i.version.as_deref().unwrap_or("unknown version"),
            i.state,
            i.path.display(),
            i.sha256,
            i.detail
        );
        if let Some(limit) = i.context_limit {
            println!("  Context limit: {limit} tokens");
        }
        if let Some(backup) = &i.original_backup {
            println!("  Pristine backup: {}", backup.display());
        }
    }
    for missing in &value.missing {
        println!("{missing}: not found (use --{missing}-path)");
    }
    if value.installations.is_empty() {
        println!("No supported installation detected. Run profiles for supported builds.");
    }
    Ok(())
}

fn print_plans(plans: &[Prepared], json: bool) -> Result<()> {
    let summaries: Vec<_> = plans.iter().map(|p| &p.summary).collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&summaries)?);
        return Ok(());
    }
    for plan in plans {
        let p = &plan.summary;
        println!(
            "{}: {}\n  Profile: {}\n  Current: {}\n  Planned: {}",
            p.product,
            p.path.display(),
            p.profile,
            p.current_sha256,
            p.planned_sha256,
        );
        if let Some(limit) = p.context_limit {
            println!("  Context limit: {limit} tokens");
        }
        println!(
            "  {}",
            if p.target_changes {
                "Binary replacement required"
            } else {
                "Already has the requested bytes; metadata adoption only"
            }
        );
        for change in &p.changes {
            println!("  - {change}");
        }
    }
    println!(
        "Plan verified in memory. No files were written. Server/model capacity is not verified."
    );
    Ok(())
}

fn patch(args: PatchArgs, json: bool, plan_only: bool) -> Result<()> {
    let prepared = prepare(&args)?;
    if args.dry_run || plan_only {
        return print_plans(&prepared, json);
    }
    // Preflight every target before changing the first one. Replacement remains
    // atomic per file, and a process can still start after this preflight.
    for p in &prepared {
        if p.summary.target_changes {
            transaction::ensure_not_running(&p.installation.path)?;
        }
    }
    let mut receipts = vec![];
    for p in prepared {
        let tokens = &p.summary.custom_context_tokens;
        let receipt = transaction::apply_with_limit(
            &p.installation.path,
            &p.original,
            &p.patch.bytes,
            &p.installation.sha256,
            p.summary.profile,
            tokens,
            p.summary.context_limit,
            &p.patch.changes,
        )
        .with_context(|| {
            format!(
                "patch failed for {}; completed earlier targets remain recorded and can be restored",
                p.installation.path.display()
            )
        })?;
        if !json {
            println!(
                "{}: {}\n  Backup: {}\n  Receipt: {}",
                p.installation.product,
                receipt.status,
                receipt.backup.display(),
                transaction::receipt_path(&p.installation.path).display()
            );
            if let Some(limit) = receipt.context_limit {
                println!("  Context limit: {limit} tokens");
            }
        }
        receipts.push(receipt);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&receipts)?)
    } else {
        println!(
            "Finished. Restart Antigravity processes to pick up changes. Model/server limits still apply."
        );
    }
    Ok(())
}

fn restore(selection: Selection, json: bool) -> Result<()> {
    let inspection = inspect(&selection, true)?;
    for i in &inspection.installations {
        if i.state != "original" {
            transaction::ensure_not_running(&i.path)?;
            // Check every source and journal before restoring the first target.
            // Per-file atomicity still cannot exclude a later process/update race.
            let _ = discovery::original(i)?;
            if let Some(receipt) = transaction::load_receipt(&i.path)? {
                ensure!(
                    i.sha256 == receipt.patched_sha256
                        || (receipt.status == "prepared"
                            && receipt.previous_sha256.as_deref() == Some(i.sha256.as_str())),
                    "current bytes do not match the restoration receipt: {}",
                    i.path.display()
                );
            } else {
                ensure!(
                    i.state == "legacy-patched",
                    "no verified restoration journal for {}",
                    i.path.display()
                );
            }
        }
    }
    let mut results = vec![];
    for i in inspection.installations {
        if i.state == "original" {
            results.push(
                serde_json::json!({"product":i.product,"path":i.path,"status":"already-original"}),
            );
            continue;
        }
        let original = discovery::original(&i)?;
        let expected_original_hash = sha256(&original);
        // Import a verified earlier patch into the same managed backup/receipt
        // scheme before restoring it. No executable is changed during import.
        if transaction::load_receipt(&i.path)?.is_none() {
            ensure!(
                i.state == "legacy-patched",
                "cannot restore unknown or unrecorded modified bytes: {}",
                i.path.display()
            );
            let current = std::fs::read(&i.path)?;
            ensure!(
                sha256(&current) == i.sha256,
                "legacy target changed during restore preparation"
            );
            let profile_id = i.profile.context("missing profile for legacy adoption")?;
            transaction::apply_with_limit(
                &i.path,
                &original,
                &current,
                &i.sha256,
                profile_id,
                &[],
                i.context_limit,
                &["Adopt verified legacy patch for restoration".into()],
            )?;
        }
        let receipt = transaction::restore(&i.path, &expected_original_hash)?;
        if !json {
            println!("{}: restored {}", i.product, i.path.display());
        }
        results.push(serde_json::to_value(receipt)?);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&results)?)
    }
    Ok(())
}

fn profiles(json: bool) -> Result<()> {
    let mut values: Vec<serde_json::Value> = pclntab::supported_profiles()
        .iter()
        .map(|&(id, platform, description)| {
            serde_json::json!({
                "id": id,
                "method": "pclntab",
                "platform": platform,
                "description": description,
            })
        })
        .collect();
    for p in [&profile::CLI, &profile::APP] {
        values.push(serde_json::json!({
            "id": p.id,
            "method": "profile",
            "product": p.product,
            "version": p.version,
            "platform": "windows-x64",
            "original_sha256": p.original_sha256,
            "size": p.size,
        }));
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&values)?);
    } else {
        println!("Universal Go pclntab profiles (--method pclntab / auto):");
        for &(id, platform, description) in pclntab::supported_profiles() {
            println!("{id}\n  {platform}\n  {description}");
        }
        println!("\nPinned static hash profiles (--method profile / auto):");
        for p in [&profile::CLI, &profile::APP] {
            println!(
                "{}\n  {} {} / Windows AMD64\n  SHA256 {}",
                p.id, p.product, p.version, p.original_sha256
            );
        }
        println!(
            "\nUnknown hashes and unverified Go layouts are refused. No --force override is provided."
        );
    }
    Ok(())
}

fn run(cli: &Cli) -> Result<()> {
    match &cli.command {
        Commands::Doctor(s) | Commands::Status(s) => {
            print_inspection(&inspect(s, false)?, cli.json)
        }
        Commands::Profiles => profiles(cli.json),
        Commands::Completions { shell } => {
            ensure!(!cli.json, "--json cannot be combined with completions");
            clap_complete::generate(
                *shell,
                &mut Cli::command(),
                "agy-context",
                &mut io::stdout(),
            );
            Ok(())
        }
        _ => bail!("internal command dispatch error"),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().collect();
    let wants_json = arguments.iter().any(|a| a == "--json");
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            if wants_json
                && !matches!(
                    error.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                )
            {
                eprintln!(
                    "{}",
                    serde_json::json!({"error":error.to_string(),"kind":"usage_error"})
                );
                return ExitCode::from(2);
            }
            error.exit();
        }
    };
    let json = cli.json;
    let result = match cli.command {
        Commands::Patch(args) => patch(args, json, false),
        Commands::Plan(args) => patch(args, json, true),
        Commands::Restore(selection) => restore(selection, json),
        _ => run(&cli),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if json {
                eprintln!("{}", serde_json::json!({"error":format!("{error:#}")}));
            } else {
                eprintln!("error: {error:#}");
            }
            ExitCode::FAILURE
        }
    }
}
