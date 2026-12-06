use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    fs::File,
    io::{BufReader, BufWriter, Write},
    path::Path,
};

#[derive(Deserialize)]
struct Inventory {
    domain: Option<String>,
    sources: Option<BTreeMap<String, Provider>>,
    #[serde(default, deserialize_with = "inventory_names")]
    subdomains: Option<Vec<String>>,
    results: Option<Vec<Snapshot>>,
}

#[derive(Deserialize)]
struct Snapshot {
    domain: String,
    sources: BTreeMap<String, Provider>,
    #[serde(deserialize_with = "names_or_empty")]
    subdomains: Vec<String>,
}

fn names_or_empty<'de, D: Deserializer<'de>>(parser: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(parser)?.unwrap_or_default())
}

fn inventory_names<'de, D: Deserializer<'de>>(parser: D) -> Result<Option<Vec<String>>, D::Error> {
    names_or_empty(parser).map(Some)
}

#[derive(Deserialize)]
struct Provider {
    error: Option<String>,
}

fn read(path: &Path) -> Result<BTreeMap<String, Snapshot>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let inventory: Inventory = serde_json::from_reader(BufReader::new(file))
        .with_context(|| format!("reading inventory {}", path.display()))?;
    let snapshots = match inventory {
        Inventory {
            results: Some(results),
            domain: None,
            sources: None,
            subdomains: None,
        } => results,
        Inventory {
            results: None,
            domain: Some(domain),
            sources: Some(sources),
            subdomains: Some(subdomains),
        } => {
            vec![Snapshot {
                domain,
                sources,
                subdomains,
            }]
        }
        _ => anyhow::bail!(
            "expected a single or multi-target inventory in {}",
            path.display()
        ),
    };
    let mut by_domain = BTreeMap::new();
    for mut snapshot in snapshots {
        if !snapshot.subdomains.is_sorted() {
            snapshot.subdomains.sort_unstable();
        }
        snapshot.subdomains.dedup();
        let domain = snapshot.domain.clone();
        let std::collections::btree_map::Entry::Vacant(entry) = by_domain.entry(domain) else {
            anyhow::bail!("duplicate target {} in {}", snapshot.domain, path.display());
        };
        entry.insert(snapshot);
    }
    Ok(by_domain)
}

impl Snapshot {
    fn complete(&self) -> bool {
        !self.sources.is_empty()
            && self
                .sources
                .values()
                .all(|provider| provider.error.as_deref().is_none_or(str::is_empty))
    }
}

#[derive(Serialize)]
struct Changes<'a> {
    domain: &'a str,
    before_complete: bool,
    after_complete: bool,
    same_providers: bool,
    added: Vec<&'a str>,
    removed: Vec<&'a str>,
    unconfirmed_added: Vec<&'a str>,
    unconfirmed_removed: Vec<&'a str>,
}

fn changes<'a>(before: &'a Snapshot, after: &'a Snapshot) -> Changes<'a> {
    let mut report = Changes {
        domain: &before.domain,
        before_complete: before.complete(),
        after_complete: after.complete(),
        same_providers: before.sources.keys().eq(after.sources.keys()),
        added: Vec::new(),
        removed: Vec::new(),
        unconfirmed_added: Vec::new(),
        unconfirmed_removed: Vec::new(),
    };
    let added = if report.before_complete && report.same_providers {
        &mut report.added
    } else {
        &mut report.unconfirmed_added
    };
    let removed = if report.after_complete && report.same_providers {
        &mut report.removed
    } else {
        &mut report.unconfirmed_removed
    };

    let mut left = before.subdomains.iter().peekable();
    let mut right = after.subdomains.iter().peekable();
    while let (Some(a), Some(b)) = (left.peek(), right.peek()) {
        match a.cmp(b) {
            Ordering::Less => removed.extend(left.next().map(String::as_str)),
            Ordering::Greater => added.extend(right.next().map(String::as_str)),
            Ordering::Equal => {
                left.next();
                right.next();
            }
        }
    }
    removed.extend(left.map(String::as_str));
    added.extend(right.map(String::as_str));
    report
}

pub fn write(before: &Path, after: &Path, output: &mut dyn Write) -> Result<()> {
    let before = read(before)?;
    let after = read(after)?;
    #[derive(Serialize)]
    struct Report<'a> {
        targets_added: Vec<&'a String>,
        targets_removed: Vec<&'a String>,
        results: Vec<Changes<'a>>,
    }

    let report = Report {
        targets_added: after
            .keys()
            .filter(|name| !before.contains_key(*name))
            .collect(),
        targets_removed: before
            .keys()
            .filter(|name| !after.contains_key(*name))
            .collect(),
        results: before
            .iter()
            .filter_map(|(name, snapshot)| after.get(name).map(|new| changes(snapshot, new)))
            .collect(),
    };
    let mut output = BufWriter::new(output);
    serde_json::to_writer_pretty(&mut output, &report)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_provider_does_not_confirm_a_removal() {
        let before = serde_json::from_str(
            r#"{"domain":"example.com","sources":{"crt.sh":{}},"subdomains":["old.example.com"]}"#,
        )
        .unwrap();
        let after = serde_json::from_str(r#"{"domain":"example.com","sources":{"crt.sh":{"error":"timeout"}},"subdomains":["new.example.com"]}"#).unwrap();
        let report = changes(&before, &after);
        assert!(report.removed.is_empty());
        assert_eq!(report.unconfirmed_removed, ["old.example.com"]);
        assert_eq!(report.added, ["new.example.com"]);
    }
}
