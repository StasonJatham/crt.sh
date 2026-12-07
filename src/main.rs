#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod providers;
mod snapshot_diff;

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use futures_util::{StreamExt, stream::FuturesUnordered};
use providers::{Source, valid_hostname};
use reqwest::Client;
use serde::Serialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, OpenOptions},
    io::{self, BufWriter, IsTerminal, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Format {
    #[value(alias = "text")]
    Txt,
    Json,
    Burp,
}

#[derive(Parser)]
#[command(
    name = "crt.sh",
    version,
    about = "Look up public Certificate Transparency hostnames"
)]
struct Args {
    #[arg(long, num_args = 2, value_names = ["BEFORE", "AFTER"], conflicts_with_all = ["domains", "list", "organization", "output", "append", "format", "provider_report", "skip", "timeout", "quiet", "pipe"], help = "Compare two saved JSON inventories offline and write JSON to stdout")]
    diff: Option<Vec<PathBuf>>,
    #[arg(
        long,
        help = "Report names found exclusively by each successful provider"
    )]
    provider_report: bool,
    #[arg(
        short,
        value_delimiter = ',',
        help = "Target domains, separated by commas"
    )]
    domains: Vec<String>,
    #[arg(short = 'l', help = "File with one target domain per line")]
    list: Option<PathBuf>,
    #[arg(short = 'O', conflicts_with_all = ["domains", "list"], help = "Look up an organization via crt.sh")]
    organization: Option<String>,
    #[arg(short, value_enum, default_value = "txt", help = "Output format")]
    format: Format,
    #[arg(short, help = "Write results to this file")]
    output: Option<PathBuf>,
    #[arg(short, help = "Append to the output file")]
    append: bool,
    #[arg(short, value_delimiter = ',', value_parser = Source::parse, help = "Skip providers (crt.sh, certspotter, crt.name, shodan-ctl, crt.live)")]
    skip: Vec<Source>,
    #[arg(short, default_value_t = 30, help = "HTTP request timeout in seconds")]
    timeout: u64,
    #[arg(
        short,
        help = "Stream plain text results and suppress progress messages"
    )]
    quiet: bool,
    #[arg(
        long,
        conflicts_with_all = ["output", "append"],
        help = "Stream one hostname per line to stdout for another tool"
    )]
    pipe: bool,
}

#[derive(Serialize)]
struct Stats {
    count: usize,
    duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    unique_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct Scan {
    domain: String,
    timestamp: String,
    total: usize,
    sources: BTreeMap<&'static str, Stats>,
    subdomains: Vec<String>,
}

fn timestamp() -> Result<String> {
    Ok(time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)?
        .format(&time::format_description::well_known::Rfc3339)?)
}

fn paint(text: &str, style: &str) -> String {
    format!("\x1b[{style}m{text}\x1b[0m")
}

fn provider_status(target: &str, source: &str, stats: &Stats, color: bool) {
    let (label, style, detail) = if let Some(error) = &stats.error {
        let detail = if color {
            "unavailable".into()
        } else {
            error.clone()
        };
        ("–", "1;33", detail)
    } else if let Some(unique) = stats.unique_count {
        (
            "✓",
            "1;32",
            format!(
                "{} names · {unique} exclusive among successful providers",
                stats.count
            ),
        )
    } else {
        ("✓", "1;32", format!("{} found", stats.count))
    };
    let elapsed = format!("{} ms", stats.duration_ms);
    if color {
        eprintln!(
            "  {} {}  {}  {}",
            paint(label, style),
            paint(&format!("{source:<13}"), "1;36"),
            detail,
            paint(&elapsed, "2")
        );
    } else {
        eprintln!("{target} {source}: {detail} ({elapsed})");
    }
}

fn record_provider<'a>(
    providers: &mut HashMap<String, Option<&'a str>>,
    name: &str,
    source: &'a str,
) {
    if let Some(first) = providers.get_mut(name) {
        *first = None;
    } else {
        providers.insert(name.to_owned(), Some(source));
    }
}

async fn scan(
    client: &Client,
    args: &Args,
    target: String,
    org: bool,
    output: &mut dyn Write,
    timeout: Duration,
) -> Result<Scan> {
    let started = timestamp()?;
    let color = args.format == Format::Txt
        && !args.quiet
        && args.output.is_none()
        && io::stderr().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
    if color {
        eprintln!("{}  {}", paint("crt.sh", "1;35"), paint(&target, "1;37"));
    }
    let mut jobs = FuturesUnordered::new();
    for source in Source::ALL {
        if (org && source != Source::CrtSh) || args.skip.contains(&source) {
            continue;
        }
        let target = &target;
        jobs.push(async move {
            let start = Instant::now();
            let result = source.fetch(client, target, org, timeout).await;
            (source.name(), result, start.elapsed().as_millis())
        });
    }
    let mut names = HashSet::new();
    let mut sources = BTreeMap::new();
    let mut providers = args.provider_report.then(HashMap::new);
    while let Some((source, result, duration_ms)) = jobs.next().await {
        let mut stats = Stats {
            count: 0,
            duration_ms,
            unique_count: None,
            error: None,
        };
        match result {
            Ok(found) => {
                stats.count = found.len();
                for name in found {
                    if let Some(providers) = &mut providers {
                        record_provider(providers, &name, source);
                    }
                    if args.format == Format::Txt && args.quiet && !names.contains(&name) {
                        writeln!(output, "{name}")?;
                    }
                    names.insert(name);
                }
                if args.format == Format::Txt && args.quiet {
                    output.flush()?;
                }
            }
            Err(error) => stats.error = Some(format!("{error:#}")),
        }
        if stats.error.is_some()
            || (!args.quiet && (!args.provider_report || args.format == Format::Json))
        {
            provider_status(&target, source, &stats, color);
        }
        sources.insert(source, stats);
    }
    if let Some(providers) = providers {
        for stats in sources.values_mut().filter(|stats| stats.error.is_none()) {
            stats.unique_count = Some(0);
        }
        for source in providers.into_values().flatten() {
            if let Some(count) = sources
                .get_mut(source)
                .and_then(|stats| stats.unique_count.as_mut())
            {
                *count += 1;
            }
        }
        if args.format != Format::Json {
            for (source, stats) in &sources {
                if stats.unique_count.is_some() {
                    provider_status(&target, source, stats, color);
                }
            }
        }
    }
    drop(jobs);
    let mut subdomains: Vec<_> = names.into_iter().collect();
    subdomains.sort_unstable();
    if color {
        eprintln!(
            "\n{}\n",
            paint(&format!("{} unique hostnames", subdomains.len()), "1;32")
        );
    }
    Ok(Scan {
        domain: target,
        timestamp: started,
        total: subdomains.len(),
        sources,
        subdomains,
    })
}

fn targets(args: &Args) -> Result<Vec<String>> {
    if let Some(org) = &args.organization {
        ensure!(!org.trim().is_empty(), "organization must not be empty");
        return Ok(vec![org.trim().into()]);
    }
    let list = args
        .list
        .as_ref()
        .map(fs::read_to_string)
        .transpose()
        .context("reading domain list")?;
    let lines = list
        .as_deref()
        .unwrap_or("")
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'));
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    for raw in args.domains.iter().map(String::as_str).chain(lines) {
        let normalized = raw.trim().to_ascii_lowercase();
        let domain = normalized
            .strip_prefix("https://")
            .or_else(|| normalized.strip_prefix("http://"))
            .unwrap_or(&normalized)
            .trim_end_matches(['/', '.']);
        if domain.contains('.') && valid_hostname(domain) {
            if seen.insert(domain.to_owned()) {
                targets.push(domain.to_owned());
            }
        } else {
            eprintln!("invalid domain: {raw:?}");
        }
    }
    ensure!(
        !targets.is_empty(),
        "provide a domain (-d), list (-l), or organization (-O)"
    );
    Ok(targets)
}

fn write_json(output: &mut dyn Write, scans: &[Scan], format: Format) -> Result<()> {
    if format == Format::Burp {
        let names: std::collections::BTreeSet<_> =
            scans.iter().flat_map(|scan| &scan.subdomains).collect();
        let include: Vec<_> = names
            .into_iter()
            .map(|name| {
                json!({
                    "enabled": true, "host": format!("^{}$", name.replace('.', r"\.")),
                    "port": "", "protocol": "any", "file": ""
                })
            })
            .collect();
        serde_json::to_writer_pretty(
            &mut *output,
            &json!({
                "target": {"scope": {"advanced_mode": true, "exclude": [], "include": include}}
            }),
        )?;
    } else if let [scan] = scans {
        serde_json::to_writer_pretty(&mut *output, scan)?;
    } else {
        #[derive(Serialize)]
        struct Summary<'a> {
            timestamp: String,
            total: usize,
            results: &'a [Scan],
        }
        let summary = Summary {
            timestamp: timestamp()?,
            total: scans.iter().map(|scan| scan.total).sum(),
            results: scans,
        };
        serde_json::to_writer_pretty(&mut *output, &summary)?;
    }
    writeln!(output)?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = Args::parse();
    ensure!(
        !args.pipe || args.format == Format::Txt,
        "--pipe requires text output"
    );
    args.quiet |= args.pipe;
    let streaming_stdout = args.quiet && args.format == Format::Txt && args.output.is_none();
    match run(args).await {
        Err(error)
            if streaming_stdout
                && error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(())
        }
        result => result,
    }
}

async fn run(args: Args) -> Result<()> {
    if let Some(paths) = &args.diff {
        let [before, after] = paths.as_slice() else {
            anyhow::bail!("provide two JSON inventories");
        };
        return snapshot_diff::write(before, after, &mut io::stdout().lock());
    }
    let targets = targets(&args)?;
    let timeout = Duration::from_secs(if args.timeout == 0 { 30 } else { args.timeout });
    let client = Client::builder()
        .user_agent(concat!("crt.sh/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .build()?;
    let path = args.output.clone().or_else(|| {
        let suffix = match args.format {
            Format::Txt => return None,
            Format::Json => "_ct.json",
            Format::Burp => "_burp_scope.json",
        };
        let base: String = targets
            .join("_")
            .chars()
            .take(40)
            .map(|character| {
                if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
                    character
                } else {
                    '_'
                }
            })
            .collect();
        Some(PathBuf::from(format!("{base}{suffix}")))
    });
    let stdout = io::stdout().lock();
    let destination: Box<dyn Write> = if let Some(path) = path {
        Box::new(
            OpenOptions::new()
                .create(true)
                .write(true)
                .append(args.append)
                .truncate(!args.append)
                .open(&path)
                .with_context(|| format!("opening {}", path.display()))?,
        )
    } else {
        Box::new(stdout)
    };
    let mut output = BufWriter::new(destination);
    let mut scans = Vec::new();
    let mut succeeded = false;
    for target in targets {
        let result = scan(
            &client,
            &args,
            target,
            args.organization.is_some(),
            &mut output,
            timeout,
        )
        .await?;
        succeeded |= result.sources.values().any(|stats| stats.error.is_none());
        if args.format == Format::Txt {
            if !args.quiet {
                for name in &result.subdomains {
                    writeln!(output, "{name}")?;
                }
            }
        } else {
            scans.push(result);
        }
    }
    if args.format != Format::Txt {
        write_json(&mut output, &scans, args.format)?;
    }
    output.flush()?;
    ensure!(succeeded, "no Certificate Transparency source succeeded");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_exclusivity_is_independent_of_completion_order() {
        let mut providers = HashMap::new();
        record_provider(&mut providers, "one.example.com", "first");
        for source in ["second", "first", "third"] {
            record_provider(&mut providers, "shared.example.com", source);
        }
        assert_eq!(providers["one.example.com"], Some("first"));
        assert_eq!(providers["shared.example.com"], None);
    }
}
