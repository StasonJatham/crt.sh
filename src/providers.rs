use anyhow::{Context, Result, ensure};
use reqwest::{Client, RequestBuilder, Url};
use serde::{Deserialize, Deserializer, de::Error};
use serde_json::value::RawValue;
use std::{borrow::Cow, collections::HashSet, time::Duration};

const MAX_CRT_ROW_BYTES: usize = 8 * 1024 * 1024;
const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_TEXT_LINE_BYTES: usize = 4096;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Source {
    CrtSh,
    CertSpotter,
    CrtName,
    ShodanCtl,
    CrtLive,
}

impl Source {
    pub(super) const ALL: [Self; 5] = [
        Self::CrtSh,
        Self::CertSpotter,
        Self::CrtName,
        Self::ShodanCtl,
        Self::CrtLive,
    ];

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::CrtSh => "crt.sh",
            Self::CertSpotter => "certspotter",
            Self::CrtName => "crt.name",
            Self::ShodanCtl => "shodan-ctl",
            Self::CrtLive => "crt.live",
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|source| source.name() == value.trim())
            .ok_or_else(|| format!("unknown source: {value}"))
    }

    fn request_timeout(self, timeout: Duration) -> Duration {
        if self == Self::ShodanCtl {
            timeout.min(Duration::from_secs(20))
        } else {
            timeout
        }
    }

    pub(super) async fn fetch(
        self,
        client: &Client,
        target: &str,
        org: bool,
        timeout: Duration,
    ) -> Result<HashSet<String>> {
        let domain = (!org).then_some(target);
        let mut names = HashSet::new();
        match self {
            Self::CrtSh => {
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
            Self::CertSpotter => {
                let mut url = Url::parse("https://api.certspotter.com/v1/issuances")?;
                url.query_pairs_mut().extend_pairs([
                    ("domain", target),
                    ("include_subdomains", "true"),
                    ("expand", "dns_names"),
                ]);
                let mut cursor = String::new();
                let mut seen_cursors = HashSet::new();
                loop {
                    let mut page = url.clone();
                    if !cursor.is_empty() {
                        page.query_pairs_mut().append_pair("after", &cursor);
                    }
                    let data = read_json_body(client.get(page)).await?;
                    let rows: Vec<Issuance> =
                        serde_json::from_slice(&data).context("invalid Cert Spotter page")?;
                    let Some(last) = rows.last() else { break };
                    ensure!(
                        !last.id.is_empty() && seen_cursors.insert(last.id.clone()),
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
            Self::CrtName | Self::CrtLive => {
                let request = if self == Self::CrtLive {
                    client.get(format!("https://crt.live/txt/{target}"))
                } else {
                    client
                        .get("https://crt.name/v1/search")
                        .query(&[("apex", target)])
                };
                let mut response = request.send().await?.error_for_status()?;
                let mut pending = Vec::new();
                while let Some(chunk) = response.chunk().await? {
                    consume_text_chunk(&chunk, &mut pending, &mut names, domain)?;
                }
                if !pending.is_empty() {
                    insert_name(&mut names, std::str::from_utf8(&pending)?, domain);
                }
            }
            Self::ShodanCtl => {
                let url = format!("https://ctl.shodan.io/api/v1/domain/{target}/hostnames");
                let timeout = self.request_timeout(timeout);
                let body = read_json_body(client.get(url).timeout(timeout))
                    .await
                    .with_context(|| {
                        format!(
                            "Shodan CTL request failed ({} ms timeout)",
                            timeout.as_millis()
                        )
                    })?;
                for raw in shodan_names(&body)? {
                    insert_name(&mut names, &raw, domain);
                }
            }
        }
        Ok(names)
    }
}

async fn read_json_body(request: RequestBuilder) -> Result<Vec<u8>> {
    let mut response = request
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        append_limited(&mut bytes, &chunk, MAX_JSON_BODY_BYTES)
            .context("could not buffer provider JSON (16 MiB limit)")?;
    }
    Ok(bytes)
}

fn append_limited(buffer: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<()> {
    let len = buffer
        .len()
        .checked_add(bytes.len())
        .filter(|&len| len <= limit)
        .context("input exceeds byte limit")?;
    if len > buffer.capacity() {
        let capacity = len.max(buffer.capacity().saturating_mul(2)).min(limit);
        buffer.try_reserve_exact(capacity - buffer.len())?;
    }
    buffer.extend_from_slice(bytes);
    Ok(())
}

fn consume_text_chunk(
    chunk: &[u8],
    pending: &mut Vec<u8>,
    names: &mut HashSet<String>,
    domain: Option<&str>,
) -> Result<()> {
    for part in chunk.split_inclusive(|&byte| byte == b'\n') {
        match part.strip_suffix(b"\n") {
            Some(line) if pending.is_empty() => {
                ensure!(line.len() <= MAX_TEXT_LINE_BYTES, "oversized hostname line");
                insert_name(names, std::str::from_utf8(line)?, domain);
            }
            line => {
                append_limited(pending, line.unwrap_or(part), MAX_TEXT_LINE_BYTES)
                    .context("could not buffer hostname line (4096-byte limit)")?;
                if line.is_some() {
                    insert_name(names, std::str::from_utf8(pending)?, domain);
                    pending.clear();
                }
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct CrtRow<'a> {
    #[serde(default, borrow, deserialize_with = "crt_string")]
    name_value: Option<&'a RawValue>,
    #[serde(default, borrow, deserialize_with = "crt_string")]
    common_name: Option<&'a RawValue>,
}

fn crt_string<'de, D: Deserializer<'de>>(parser: D) -> Result<Option<&'de RawValue>, D::Error> {
    let raw = <&RawValue>::deserialize(parser)?;
    if !raw.get().starts_with('"') {
        return Err(D::Error::custom("expected a certificate hostname string"));
    }
    Ok(Some(raw))
}

fn insert_row_names(
    names: &mut HashSet<String>,
    field: &RawValue,
    domain: Option<&str>,
) -> Result<()> {
    let json = field.get();
    let text = &json[1..json.len() - 1];
    if text
        .split('\\')
        .skip(1)
        .all(|escape| escape.starts_with('n'))
    {
        for name in text.split("\\n") {
            insert_name(names, name, domain);
        }
    } else {
        for name in serde_json::from_str::<String>(json)?.lines() {
            insert_name(names, name, domain);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Issuance {
    id: String,
    #[serde(default)]
    dns_names: Vec<String>,
}

pub(super) fn valid_hostname(name: &str) -> bool {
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
    if raw.len() > 253 {
        return;
    }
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

    fn push(&mut self, mut chunk: &[u8]) -> Result<()> {
        while !chunk.is_empty() {
            if self.pending.is_empty() {
                let tail = self.consume(chunk)?;
                append_limited(&mut self.pending, tail, MAX_CRT_ROW_BYTES)?;
                return Ok(());
            }
            let mut pending = std::mem::take(&mut self.pending);
            let previous_len = pending.len();
            let (head, rest) = chunk.split_at(chunk.len().min(MAX_CRT_ROW_BYTES - previous_len));
            append_limited(&mut pending, head, MAX_CRT_ROW_BYTES)?;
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
                (remaining * 2).min(MAX_CRT_ROW_BYTES)
            } else {
                0
            };
            chunk = rest;
        }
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
                    let input = &data[..data.len().min(MAX_CRT_ROW_BYTES)];
                    let mut row = serde_json::Deserializer::from_slice(input).into_iter::<CrtRow>();
                    let row_data = match row.next() {
                        Some(Ok(row)) => row,
                        Some(Err(error)) if error.is_eof() => {
                            ensure!(
                                input.len() < MAX_CRT_ROW_BYTES,
                                "crt.sh certificate row exceeds 8 MiB"
                            );
                            return Ok(data);
                        }
                        Some(Err(error)) => {
                            return Err(error).context("invalid crt.sh certificate row");
                        }
                        None => anyhow::bail!("expected a crt.sh certificate row"),
                    };
                    for field in [row_data.name_value, row_data.common_name]
                        .into_iter()
                        .flatten()
                    {
                        insert_row_names(&mut self.names, field, self.domain)?;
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

fn shodan_names(body: &[u8]) -> Result<Vec<String>> {
    ensure!(
        body.iter().any(|byte| !byte.is_ascii_whitespace()),
        "Shodan CTL returned HTTP 200 with an empty body (expected a JSON array)"
    );
    serde_json::from_slice(body).context("Shodan CTL returned invalid hostname JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::Instant};

    #[test]
    fn shodan_timeout_caps_long_requests_and_respects_shorter_limits() {
        let timeout = Duration::from_secs(30);
        assert_eq!(
            Source::ShodanCtl.request_timeout(timeout),
            Duration::from_secs(20)
        );
        assert_eq!(
            Source::ShodanCtl.request_timeout(Duration::from_secs(5)),
            Duration::from_secs(5)
        );
        assert_eq!(Source::CrtSh.request_timeout(timeout), timeout);
    }

    #[test]
    #[ignore = "run with ./benchmark.sh"]
    fn benchmark_crt_names() {
        use std::io::Read;
        let path = std::env::var_os("CRT_BENCH_FIXTURE").unwrap();
        let rounds = std::env::var("CRT_BENCH_ROUNDS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|&value| value > 0)
            .unwrap_or(20);
        let mut timings = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let start = Instant::now();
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
            timings.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        timings.sort_unstable_by(f64::total_cmp);
        let mean = timings.iter().sum::<f64>() / rounds as f64;
        let percentile = |p: usize| timings[(p * rounds).div_ceil(100) - 1];
        println!(
            "Rust: {mean:.3} ms/op, p50 {:.3}, p95 {:.3}, p99 {:.3}",
            percentile(50),
            percentile(95),
            percentile(99)
        );
    }

    #[test]
    fn crt_rows_handle_json_escapes_and_reject_non_strings() {
        let cases: &[(&[u8], bool)] = &[
            (
                br#"[{"name_value":"ONE.example.com\u000atwo.example.com\r\nthree.example.com"}]"#,
                true,
            ),
            (br#"[{"name_value":"three\.example.com"}]"#, false),
            (br#"[{"name_value":null}]"#, false),
            (br#"[{"name_value":"\uD800.example.com"}]"#, false),
        ];
        for (json, valid) in cases {
            for size in [1, 23, json.len()] {
                let mut decoder = CrtNames::new(Some("example.com"));
                let result = json
                    .chunks(size)
                    .try_for_each(|chunk| decoder.push(chunk))
                    .and_then(|_| decoder.finish());
                if *valid {
                    assert_eq!(
                        result.unwrap(),
                        HashSet::from([
                            "one.example.com".into(),
                            "two.example.com".into(),
                            "three.example.com".into()
                        ])
                    );
                } else {
                    assert!(result.is_err());
                }
            }
        }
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
    fn shodan_distinguishes_empty_http_body_from_empty_inventory() {
        assert!(shodan_names(b" \r\n").is_err());
        assert!(shodan_names(b"[]").unwrap().is_empty());
    }

    #[test]
    fn crt_row_limit_applies_regardless_of_chunk_boundaries() {
        let empty_row = r#"{"ignored":""}"#;
        let padding = "a".repeat(MAX_CRT_ROW_BYTES - empty_row.len());
        let allowed = format!(r#"[{{"ignored":"{padding}"}}]"#);
        let oversized = format!(r#"[{{"ignored":"{padding}a"}}]"#);
        for chunk_size in [16_384, oversized.len()] {
            let mut decoder = CrtNames::new(None);
            for chunk in allowed.as_bytes().chunks(chunk_size) {
                decoder.push(chunk).unwrap();
            }
            assert!(decoder.finish().is_ok());

            let mut decoder = CrtNames::new(None);
            let error = oversized
                .as_bytes()
                .chunks(chunk_size)
                .try_for_each(|chunk| decoder.push(chunk))
                .unwrap_err();
            assert_eq!(error.to_string(), "crt.sh certificate row exceeds 8 MiB");
        }
    }

    #[test]
    fn text_line_limit_applies_to_the_final_chunk() {
        let mut pending = Vec::new();
        let mut names = HashSet::new();
        let first = vec![b'a'; MAX_TEXT_LINE_BYTES];
        consume_text_chunk(&first, &mut pending, &mut names, None).unwrap();
        assert!(consume_text_chunk(b"a\n", &mut pending, &mut names, None).is_err());
        assert_eq!(pending, first);
    }

    #[test]
    fn limited_buffer_keeps_existing_bytes_when_limit_is_exceeded() {
        let mut buffer = vec![b'a'];
        append_limited(&mut buffer, b"bc", 3).unwrap();
        assert!(append_limited(&mut buffer, b"d", 3).is_err());
        assert_eq!(buffer, b"abc");
    }
}
