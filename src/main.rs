mod snapshot_diff;

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use futures_util::{StreamExt, stream::FuturesUnordered};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, OpenOptions},
    io::{self, BufWriter, IsTerminal, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

const MAX_PENDING_CRT_ROW: usize = 8 * 1024 * 1024;

const SOURCES: [&str; 5] = [
    "crt.sh",
    "certspotter",
    "crt.name",
    "shodan-ctl",
    "crt.live",
];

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
    /// Compare two saved JSON inventories offline and write JSON to stdout
    #[arg(long, num_args = 2, value_names = ["BEFORE", "AFTER"], conflicts_with_all = ["domains", "list", "organization", "output", "append", "format", "provider_report", "skip", "timeout", "quiet"])]
    diff: Option<Vec<PathBuf>>,
    /// Report names found exclusively by each successful provider
    #[arg(long)]
    provider_report: bool,
    /// Target domains, separated by commas
    #[arg(short, value_delimiter = ',')]
    domains: Vec<String>,
    /// File with one target domain per line
    #[arg(short = 'l')]
    list: Option<PathBuf>,
    /// Look up an organization via crt.sh
    #[arg(short = 'O', conflicts_with_all = ["domains", "list"])]
    organization: Option<String>,
    /// Output format
    #[arg(short, value_enum, default_value = "txt")]
    format: Format,
    /// Write results to this file
    #[arg(short)]
    output: Option<PathBuf>,
    /// Append to the output file
    #[arg(short)]
    append: bool,
    /// Skip providers (crt.sh, certspotter, crt.name, shodan-ctl, crt.live)
    #[arg(short, value_delimiter = ',')]
    skip: Vec<String>,
    /// HTTP request timeout in seconds
    #[arg(short, default_value_t = 30)]
    timeout: u64,
    /// Stream plain text results and suppress progress messages
    #[arg(short)]
    quiet: bool,
}

#[derive(Deserialize)]
struct CrtRow<'a> {
    #[serde(default, borrow)]
    name_value: Cow<'a, str>,
    #[serde(default, borrow)]
    common_name: Cow<'a, str>,
}

#[derive(Deserialize)]
struct Issuance {
    id: String,
    #[serde(default)]
    dns_names: Vec<String>,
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

fn valid_hostname(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn insert_name(names: &mut HashSet<String>, raw: &str, domain: Option<&str>) {
    let raw = raw.trim();
    let raw = match domain {
        Some(_) => raw.strip_prefix("*.").unwrap_or(raw),
        None if raw.starts_with('*') => return,
        None => raw,
    };
    let name = if raw.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(raw.to_ascii_lowercase())
    } else {
        Cow::Borrowed(raw)
    };
    if let Some(domain) = domain
        && name != domain
        && !name
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
    {
        return;
    }
    if !names.contains(name.as_ref()) && valid_hostname(&name) {
        names.insert(name.into_owned());
    }
}

#[derive(Clone, Copy)]
enum JsonArrayState {
    Open,
    First,
    Next,
    Delimiter,
    Done,
}

struct CrtNames<'a> {
    domain: Option<&'a str>,
    names: HashSet<String>,
    pending: Vec<u8>,
    retry_at: usize,
    state: JsonArrayState,
}

impl<'a> CrtNames<'a> {
    fn new(domain: Option<&'a str>) -> Self {
        Self {
            domain,
            names: HashSet::new(),
            pending: Vec::new(),
            retry_at: 0,
            state: JsonArrayState::Open,
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Result<()> {
        if self.pending.is_empty() {
            let tail = self.consume(chunk)?;
            self.pending.extend_from_slice(tail);
        } else {
            let mut pending = std::mem::take(&mut self.pending);
            let previous_len = pending.len();
            pending.extend_from_slice(chunk);
            // Retry large partial rows only after a geometric increase in available bytes.
            if pending.len() < self.retry_at {
                self.pending = pending;
                return Ok(());
            }
            let remaining = self.consume(&pending)?.len();
            let consumed = pending.len() - remaining;
            pending.copy_within(consumed.., 0);
            pending.truncate(remaining);
            self.pending = pending;
            self.retry_at = if consumed == 0 && previous_len >= 16 * 1024 {
                (remaining * 2).min(MAX_PENDING_CRT_ROW + 1)
            } else {
                0
            };
        }
        // A single unfinished row must not let an invalid response grow without bound.
        ensure!(
            self.pending.len() <= MAX_PENDING_CRT_ROW,
            "crt.sh certificate row exceeds 8 MiB"
        );
        Ok(())
    }

    fn consume<'b>(&mut self, mut data: &'b [u8]) -> Result<&'b [u8]> {
        loop {
            let Some(first) = data
                .iter()
                .position(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
            else {
                return Ok(&[]);
            };
            data = &data[first..];
            let state = match (self.state, data[0]) {
                (JsonArrayState::Open, b'[') => JsonArrayState::First,
                (JsonArrayState::Open, b'<') => {
                    anyhow::bail!("crt.sh returned HTML instead of certificate JSON")
                }
                (JsonArrayState::First | JsonArrayState::Delimiter, b']') => JsonArrayState::Done,
                (JsonArrayState::Delimiter, b',') => JsonArrayState::Next,
                (JsonArrayState::First | JsonArrayState::Next, b'{') => {
                    let mut row = serde_json::Deserializer::from_slice(data).into_iter::<CrtRow>();
                    let row_data = match row.next() {
                        Some(Ok(row)) => row,
                        Some(Err(error)) if error.is_eof() => return Ok(data),
                        Some(Err(error)) => {
                            return Err(error).context("invalid crt.sh certificate row");
                        }
                        None => unreachable!("a certificate row starts with an object"),
                    };
                    for raw in row_data
                        .name_value
                        .lines()
                        .chain(row_data.common_name.lines())
                    {
                        insert_name(&mut self.names, raw, self.domain);
                    }
                    self.state = JsonArrayState::Delimiter;
                    data = &data[row.byte_offset()..];
                    continue;
                }
                _ => anyhow::bail!("invalid crt.sh JSON array"),
            };
            self.state = state;
            data = &data[1..];
        }
    }

    fn finish(mut self) -> Result<HashSet<String>> {
        let pending = std::mem::take(&mut self.pending);
        self.consume(&pending)?;
        ensure!(
            matches!(self.state, JsonArrayState::Done),
            "incomplete crt.sh JSON array"
        );
        Ok(self.names)
    }
}

async fn fetch(client: &Client, source: &str, target: &str, org: bool) -> Result<HashSet<String>> {
    let domain = (!org).then_some(target);
    let mut names = HashSet::new();
    match source {
        "crt.sh" => {
            let mut url = Url::parse("https://crt.sh/")?;
            if org {
                url.query_pairs_mut().append_pair("O", target);
            } else {
                url.query_pairs_mut()
                    .append_pair("q", &format!("%.{target}"));
            }
            url.query_pairs_mut().append_pair("output", "json");
            let mut response = client
                .get(url)
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await?
                .error_for_status()?;
            let mut decoder = CrtNames::new(domain);
            while let Some(chunk) = response.chunk().await? {
                decoder.push(&chunk)?;
            }
            return decoder.finish();
        }
        "certspotter" => {
            let mut url = Url::parse("https://api.certspotter.com/v1/issuances")?;
            url.query_pairs_mut().extend_pairs([
                ("domain", target),
                ("include_subdomains", "true"),
                ("expand", "dns_names"),
            ]);
            let mut cursor = String::new();
            loop {
                let mut page = url.clone();
                if !cursor.is_empty() {
                    page.query_pairs_mut().append_pair("after", &cursor);
                }
                let data = client
                    .get(page)
                    .send()
                    .await?
                    .error_for_status()?
                    .bytes()
                    .await?;
                let rows: Vec<Issuance> = serde_json::from_slice(&data)?;
                let Some(last) = rows.last() else { break };
                ensure!(
                    !last.id.is_empty() && last.id != cursor,
                    "pagination cursor did not advance"
                );
                cursor.clone_from(&last.id);
                for row in &rows {
                    for raw in &row.dns_names {
                        insert_name(&mut names, raw, domain);
                    }
                }
                if rows.len() < 100 {
                    break;
                }
            }
        }
        "crt.name" | "crt.live" => {
            let request = if source == "crt.live" {
                client.get(format!("https://crt.live/txt/{target}"))
            } else {
                client
                    .get("https://crt.name/v1/search")
                    .query(&[("apex", target)])
            };
            let mut response = request.send().await?.error_for_status()?;
            let mut pending = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                for part in chunk.split_inclusive(|&byte| byte == b'\n') {
                    if part.ends_with(b"\n") {
                        if pending.is_empty() {
                            insert_name(&mut names, std::str::from_utf8(part)?, domain);
                        } else {
                            pending.extend_from_slice(part);
                            insert_name(&mut names, std::str::from_utf8(&pending)?, domain);
                            pending.clear();
                        }
                    } else {
                        ensure!(
                            pending.len() + part.len() <= 4096,
                            "{source} returned an oversized hostname line"
                        );
                        pending.extend_from_slice(part);
                    }
                }
            }
            if !pending.is_empty() {
                insert_name(&mut names, std::str::from_utf8(&pending)?, domain);
            }
        }
        "shodan-ctl" => {
            let url = format!("https://ctl.shodan.io/api/v1/domain/{target}/hostnames");
            let body = client
                .get(url)
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
            for raw in shodan_names(&body)? {
                insert_name(&mut names, &raw, domain);
            }
        }
        _ => anyhow::bail!("unknown source: {source}"),
    }
    Ok(names)
}

fn shodan_names(body: &[u8]) -> Result<Vec<Cow<'_, str>>> {
    ensure!(
        body.iter().any(|byte| !byte.is_ascii_whitespace()),
        "Shodan CTL returned HTTP 200 with an empty body (expected a JSON array)"
    );
    let names: Vec<Cow<'_, str>> =
        serde_json::from_slice(body).context("Shodan CTL returned invalid hostname JSON")?;
    Ok(names)
}

fn timestamp() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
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
) -> Result<Scan> {
    let started = timestamp();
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
    for source in SOURCES {
        if (org && source != "crt.sh") || args.skip.iter().any(|skip| skip.trim() == source) {
            continue;
        }
        let target = &target;
        jobs.push(async move {
            let start = Instant::now();
            let result = fetch(client, source, target, org).await;
            (source, result, start.elapsed().as_millis())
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
            timestamp: timestamp(),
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
    let args = Args::parse();
    if let Some(paths) = &args.diff {
        let [before, after] = paths.as_slice() else {
            anyhow::bail!("provide two JSON inventories");
        };
        return snapshot_diff::write(before, after, &mut io::stdout().lock());
    }
    let targets = targets(&args)?;
    for skip in &args.skip {
        ensure!(SOURCES.contains(&skip.trim()), "unknown source: {skip}");
    }
    let client = Client::builder()
        .user_agent(concat!("crt.sh/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(if args.timeout == 0 {
            30
        } else {
            args.timeout
        }))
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
    #[ignore = "run with ./benchmark.sh"]
    fn benchmark_crt_names() {
        use std::io::Read;
        let path = std::env::var_os("CRT_BENCH_FIXTURE").unwrap();
        let start = Instant::now();
        for _ in 0..20 {
            let mut file = fs::File::open(&path).unwrap();
            let mut chunk = [0; 16 * 1024];
            let mut decoder = CrtNames::new(Some("example.com"));
            loop {
                let read = file.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                decoder.push(&chunk[..read]).unwrap();
            }
            let names = decoder.finish().unwrap();
            assert_eq!(names.len(), 1000);
            std::hint::black_box(names);
        }
        println!("Rust: {:.3} ms/op", start.elapsed().as_secs_f64() * 50.0);
    }

    #[test]
    fn crt_rows_normalize_deduplicate_and_respect_domain_boundary() {
        let data = br#"[{"name_value":"*.WWW.Example.com\nnotexample.com\nbad!.example.com","common_name":"www.example.com"},{"common_name":"example.com"}]"#;
        for chunk_size in [1, 7, data.len()] {
            let mut decoder = CrtNames::new(Some("example.com"));
            for chunk in data.chunks(chunk_size) {
                decoder.push(chunk).unwrap();
            }
            let names = decoder.finish().unwrap();
            assert_eq!(
                names,
                HashSet::from(["example.com".into(), "www.example.com".into()])
            );
        }
    }
    #[test]
    fn crt_rows_reject_incomplete_or_malformed_arrays() {
        for data in [r#"[{}"#, r#"[{},]"#, r#"[{} {}]"#, "[]x", "[{"] {
            let mut decoder = CrtNames::new(Some("example.com"));
            assert!(
                decoder
                    .push(data.as_bytes())
                    .and_then(|_| decoder.finish())
                    .is_err()
            );
        }
    }

    #[test]
    fn crt_stream_finishes_a_large_row_buffered_at_end_of_body() {
        let body = format!(
            r#"[{{"ignored":"{}","common_name":"example.com"}}]"#,
            "a".repeat(80_000)
        );
        let mut decoder = CrtNames::new(Some("example.com"));
        for chunk in body.as_bytes().chunks(4096) {
            decoder.push(chunk).unwrap();
        }
        assert_eq!(
            decoder.finish().unwrap(),
            HashSet::from(["example.com".into()])
        );
    }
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
    #[test]
    fn shodan_distinguishes_empty_http_body_from_empty_inventory() {
        assert!(shodan_names(b" \r\n").is_err());
        assert!(shodan_names(b"[]").unwrap().is_empty());
    }
}
