use crate::crypto;
use anyhow::{bail, ensure, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};
use unicode_normalization::UnicodeNormalization;

pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}
pub(crate) fn terms(s: &str) -> Vec<String> {
    static WORDS: OnceLock<Regex> = OnceLock::new();
    let normalized = s.nfkc().collect::<String>().to_lowercase();
    WORDS
        .get_or_init(|| Regex::new(r"[\p{L}\p{N}]+").expect("constant regex"))
        .find_iter(&normalized)
        .map(|m| m.as_str().to_owned())
        .collect()
}
#[derive(Clone)]
pub struct Document {
    pub id: String,
    pub title: String,
    pub source: String,
    pub version: String,
    pub text: String,
}
pub(crate) const MAX_SEARCH_HITS: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hit {
    pub id: String,
    pub title: String,
    pub source: String,
    pub version: String,
    pub paragraph: usize,
    pub start: usize,
    pub end: usize,
    pub text: String,
}
pub fn document(item: &Value, key: &[u8], room: &str) -> Result<Document> {
    let metadata = crypto::decrypt(key, room, "proposal", &item["payload"])?;
    let d = &metadata["document"];
    let title = metadata["title"]
        .as_str()
        .context("Document title required")?;
    let version = d["version"].as_str().context("Document version required")?;
    let chars = d["characters"]
        .as_u64()
        .context("Document length required")?;
    let chunks = item["document"]["chunks"]
        .as_array()
        .context("Document chunks required")?;
    ensure!(
        utf16_len(title) <= 120
            && version.len() == 64
            && version.bytes().all(|b| b.is_ascii_hexdigit())
            && (1..=200000).contains(&chars)
            && (1..=51).contains(&chunks.len())
            && d["chunks"].as_u64() == Some(chunks.len() as u64),
        "Invalid document metadata"
    );
    let id = item["id"].as_str().context("Document ID required")?;
    let mut text = String::new();
    for (i, c) in chunks.iter().enumerate() {
        let value = crypto::decrypt(key, room, &format!("document:{id}:{i}"), c)?;
        let chunk = value["text"].as_str().context("Invalid document chunk")?;
        ensure!(
            utf16_len(chunk) <= 4000,
            "Document chunk exceeds size limit"
        );
        text.push_str(chunk);
        ensure!(utf16_len(&text) <= 200000, "Document exceeds size limit");
    }
    text = text
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .nfc()
        .collect();
    ensure!(
        !text.trim().is_empty()
            && utf16_len(&text) == chars as usize
            && crypto::hash(&text) == version,
        "Document version integrity check failed"
    );
    Ok(Document {
        id: id.into(),
        title: title.into(),
        source: metadata["source"].as_str().unwrap_or_default().into(),
        version: version.into(),
        text,
    })
}
struct Passage {
    document: usize,
    paragraph: usize,
    start: usize,
    end: usize,
    text: String,
    words: HashMap<String, usize>,
    word_count: usize,
    normalized_terms: String,
}

/// An immutable, in-memory passage index for repeated searches over one corpus.
pub struct Index {
    documents: Vec<Document>,
    rows: Vec<Passage>,
}
impl Index {
    pub(crate) fn documents(&self) -> &[Document] {
        &self.documents
    }

    pub fn new(documents: Vec<Document>) -> Self {
        let rows = passages(&documents);
        Self { documents, rows }
    }

    pub fn with_limit(documents: Vec<Document>, max_passages: usize) -> Result<Self> {
        let rows = passages_with_limit(&documents, max_passages)?;
        Ok(Self { documents, rows })
    }

    pub fn search(&self, query: &str) -> Result<Vec<Hit>> {
        Ok(rank(&self.documents, &self.rows, &query_terms(query)?))
    }
}
fn passages(documents: &[Document]) -> Vec<Passage> {
    passages_with_limit(documents, usize::MAX).expect("unbounded passage generation")
}
fn passages_with_limit(documents: &[Document], max_passages: usize) -> Result<Vec<Passage>> {
    let paragraphs = Regex::new(r"\n\s*\n").expect("constant regex");
    let mut output = vec![];
    for (document, doc) in documents.iter().enumerate() {
        let mut cursor = 0;
        let mut cursor_utf16 = 0;
        for (p, raw) in paragraphs.split(&doc.text).enumerate() {
            let start = cursor + doc.text[cursor..].find(raw).unwrap_or(0);
            cursor_utf16 += utf16_len(&doc.text[cursor..start]);
            let paragraph_utf16 = cursor_utf16;
            cursor = start + raw.len();
            cursor_utf16 += utf16_len(raw);
            let mut from = 0;
            let mut from_utf16 = 0;
            while from < raw.len() {
                let mut end = from;
                let mut count = 0;
                for ch in raw[from..].chars() {
                    if count + ch.len_utf16() > 1200 {
                        break;
                    }
                    count += ch.len_utf16();
                    end += ch.len_utf8();
                }
                if end < raw.len() {
                    if let Some(space) = raw[..end].rfind(' ') {
                        if space > from && utf16_len(&raw[from..space]) > 700 {
                            end = space;
                        }
                    }
                }
                if end == from {
                    break;
                }
                let piece = &raw[from..end];
                let leading = piece.len() - piece.trim_start().len();
                let quote = piece.trim();
                if !quote.is_empty() {
                    ensure!(
                        output.len() < max_passages,
                        "Library exceeds passage index limit"
                    );
                    let offset = paragraph_utf16 + from_utf16 + utf16_len(&piece[..leading]);
                    let tokens = terms(quote);
                    let normalized_terms = tokens.join(" ");
                    let word_count = tokens.len();
                    let mut words = HashMap::new();
                    for token in tokens {
                        *words.entry(token).or_insert(0) += 1;
                    }
                    output.push(Passage {
                        document,
                        paragraph: p + 1,
                        start: offset,
                        end: offset + utf16_len(quote),
                        text: quote.into(),
                        words,
                        word_count,
                        normalized_terms,
                    });
                }
                from_utf16 += utf16_len(piece);
                from = end;
            }
        }
    }
    Ok(output)
}
pub fn search(documents: &[Document], query: &str) -> Result<Vec<Hit>> {
    let query = query_terms(query)?;
    Ok(rank(documents, &passages(documents), &query))
}
fn query_terms(query: &str) -> Result<Vec<String>> {
    ensure!(
        !query.trim().is_empty() && utf16_len(query) <= 200,
        "Use a query of 1–200 characters"
    );
    let mut seen = HashSet::new();
    let query: Vec<_> = terms(query)
        .into_iter()
        .filter(|t| seen.insert(t.clone()))
        .collect();
    ensure!(!query.is_empty(), "Use words in your search");
    Ok(query)
}
fn rank(documents: &[Document], rows: &[Passage], query: &[String]) -> Vec<Hit> {
    let n = rows.len() as f64;
    let average = rows.iter().map(|p| p.word_count).sum::<usize>() as f64 / n.max(1.0);
    let frequencies: HashMap<_, _> = query
        .iter()
        .map(|term| {
            let count = rows
                .iter()
                .filter(|p| p.words.contains_key(term) || p.normalized_terms.contains(term))
                .count();
            (term.clone(), count)
        })
        .collect();
    let mut matches = vec![];
    for row in rows {
        let mut score = 0.0;
        for term in query {
            let mut count = row.words.get(term).copied().unwrap_or(0) as f64;
            if count == 0.0 && row.normalized_terms.contains(term) {
                count = 1.0;
            }
            if count > 0.0 {
                let df = frequencies[term] as f64;
                let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
                score += idf * (count * 2.2)
                    / (count + 1.2 * (0.25 + 0.75 * row.word_count as f64 / average.max(1.0)));
            }
        }
        score = (score * 1e8).round() / 1e8;
        if score > 0.0 {
            matches.push((score, row));
        }
    }
    matches.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then(documents[a.1.document].id.cmp(&documents[b.1.document].id))
            .then(a.1.start.cmp(&b.1.start))
    });
    matches
        .into_iter()
        .take(MAX_SEARCH_HITS)
        .map(|(_, row)| {
            let d = &documents[row.document];
            Hit {
                id: d.id.clone(),
                title: d.title.clone(),
                source: d.source.clone(),
                version: d.version.clone(),
                paragraph: row.paragraph,
                start: row.start,
                end: row.end,
                text: row.text.clone(),
            }
        })
        .collect()
}
pub fn result(key: &[u8], room: &str, job: &Value) -> Result<(Value, String)> {
    let request = crypto::decrypt(key, room, "search", &job["payload"])?;
    let query = request["query"].as_str().context("Search query required")?;
    ensure!(
        utf16_len(query) <= 200 && !query.trim().is_empty(),
        "Invalid query"
    );
    let content = job["content"]
        .as_array()
        .context("Search snapshot required")?;
    match request["operation"].as_str().unwrap_or("catalogue") {
        "catalogue" => {
            ensure!(content.len() <= 500, "Catalogue exceeds pilot bound");
            let mut ids = vec![];
            for item in content {
                let value = crypto::decrypt(key, room, "proposal", &item["payload"])?;
                let text = format!(
                    "{} {} {}",
                    value["title"].as_str().unwrap_or_default(),
                    value["notes"].as_str().unwrap_or_default(),
                    value["category"].as_str().unwrap_or_default()
                )
                .to_lowercase();
                if text.contains(&query.to_lowercase()) {
                    ids.push(item["id"].as_str().context("Item ID required")?.to_string());
                }
            }
            ids.sort();
            let digest = crypto::hash(serde_json::to_vec(&ids)?);
            Ok((json!({"ids":ids,"digest":digest}), digest))
        }
        "documents" => {
            ensure!(
                content.len() <= 50
                    && content.iter().map(|v| v.to_string().len()).sum::<usize>() <= 4_000_000,
                "Full-text snapshot exceeds pilot bounds"
            );
            let docs = content
                .iter()
                .map(|item| document(item, key, room))
                .collect::<Result<Vec<_>>>()?;
            let hits = search(&docs, query)?;
            let digest = crypto::hash(serde_json::to_vec(&hits)?);
            Ok((json!({"hits":hits,"digest":digest}), digest))
        }
        _ => bail!("Unsupported compute operation"),
    }
}
