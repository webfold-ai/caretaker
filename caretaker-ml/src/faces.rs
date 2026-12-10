//! The four data faces a PR can touch, and how a changed file becomes rows.
//!
//! A *face* is a kind of data artefact, not a file extension list for its own sake: the gate
//! profiles each changed face at base and head and asks iotadb's validation whether the head is
//! the same distribution as the base.
//!
//! | face | what it is | recognised by |
//! |---|---|---|
//! | [`Face::Manifest`] | an ontology/asset manifest | a `manifest` in the file name, or a `manifest`/`manifests` directory |
//! | [`Face::ModelData`] | weights, checkpoints, columnar model data | `.safetensors`, `.gguf`, `.pt`, `.onnx`, `.parquet`, `.arrow`, `.bin`, or a `models`/`checkpoints` directory |
//! | [`Face::Index`] | a search index: segments, posting packs, term directories | `.idx`, `.post`, `.pack`, `.termdir`, or an `index`/`indexes`/`posting` directory |
//! | [`Face::Corpus`] | documents: the text the index was built from | a text/document extension, or a `corpus`/`corpora` directory |
//!
//! Classification is by the most specific face first: `models/manifest.json` is a manifest,
//! not model data. A path that names none of the four is not a data face and is not checked.
//!
//! Rows are read by shape, never guessed: JSON Lines is one row per object, a JSON array is
//! one row per element, a JSON object is one row, CSV/TSV use the header, and plain text is one
//! row per line under a `line` column. A file that is not one of those (a binary index chunk, a
//! safetensors blob) is *opaque*: the caller records it as not profiled rather than pretending
//! it passed.

use std::collections::BTreeMap;

use iotadb::validation::Row;
use serde_json::Value;

/// The largest file the gate will read into a profile (256 MiB). A face larger than this is
/// refused with its size, not silently truncated.
pub const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;

/// A kind of data artefact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Face {
    /// A search index.
    Index,
    /// Documents.
    Corpus,
    /// A manifest.
    Manifest,
    /// Model weights or columnar model data.
    ModelData,
}

impl Face {
    /// Every face, in a stable order.
    pub const ALL: [Face; 4] = [Face::Index, Face::Corpus, Face::Manifest, Face::ModelData];

    /// The face's stable name, used in finding categories and profile table names.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Face::Index => "index",
            Face::Corpus => "corpus",
            Face::Manifest => "manifest",
            Face::ModelData => "model-data",
        }
    }

    /// The face a repository-relative path belongs to, or `None` when it is not a data face.
    #[must_use]
    pub fn of_path(path: &str) -> Option<Face> {
        let components: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        // caretaker's own bookkeeping (the tolerance history, gate inputs) is configuration,
        // not a data face.
        if components.contains(&".caretaker") {
            return None;
        }
        let name = components.last().copied().unwrap_or(path);
        let lower = name.to_ascii_lowercase();
        let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        let in_dir = |names: &[&str]| {
            components[..components.len().saturating_sub(1)]
                .iter()
                .any(|c| names.contains(&c.to_ascii_lowercase().as_str()))
        };

        // Most specific first.
        if lower.contains("manifest") || in_dir(&["manifest", "manifests"]) {
            return Some(Face::Manifest);
        }
        if matches!(
            ext,
            "safetensors"
                | "gguf"
                | "pt"
                | "pth"
                | "onnx"
                | "parquet"
                | "arrow"
                | "bin"
                | "ckpt"
                | "npz"
                | "npy"
        ) || in_dir(&["models", "checkpoints", "model-data"])
        {
            return Some(Face::ModelData);
        }
        if matches!(ext, "idx" | "post" | "pack" | "termdir" | "seg" | "toc")
            || in_dir(&["index", "indexes", "posting", "termdir"])
        {
            return Some(Face::Index);
        }
        if matches!(
            ext,
            "jsonl" | "ndjson" | "json" | "csv" | "tsv" | "txt" | "log" | "wet" | "warc" | "xml"
        ) || in_dir(&["corpus", "corpora"])
        {
            return Some(Face::Corpus);
        }
        None
    }
}

/// Why a file did not become rows.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FaceError {
    /// The file is larger than [`MAX_FILE_BYTES`].
    #[error("file is {size} bytes, over the {max}-byte profile limit")]
    TooLarge {
        /// The file's size.
        size: usize,
        /// The limit.
        max: usize,
    },
    /// The file is not text.
    #[error("not UTF-8 text")]
    NotText,
    /// A structured format did not parse.
    #[error("{format} did not parse at {location}: {why}")]
    Malformed {
        /// The format's name.
        format: &'static str,
        /// Where in the file.
        location: String,
        /// The parser's message.
        why: String,
    },
}

/// Read a changed file as rows, by its extension.
///
/// # Errors
/// [`FaceError::TooLarge`], [`FaceError::NotText`] for a text format that is not UTF-8, or
/// [`FaceError::Malformed`] for a JSON/CSV file that does not parse.
pub fn rows_from_bytes(path: &str, bytes: &[u8]) -> Result<Vec<Row>, FaceError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(FaceError::TooLarge {
            size: bytes.len(),
            max: MAX_FILE_BYTES,
        });
    }
    let ext = path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "jsonl" | "ndjson" => json_lines(bytes),
        "json" => json_document(bytes),
        "csv" => delimited(bytes, b','),
        "tsv" => delimited(bytes, b'\t'),
        _ => text_lines(bytes),
    }
}

fn text(bytes: &[u8]) -> Result<&str, FaceError> {
    std::str::from_utf8(bytes).map_err(|_| FaceError::NotText)
}

fn json_lines(bytes: &[u8]) -> Result<Vec<Row>, FaceError> {
    let text = text(bytes)?;
    let mut rows = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line).map_err(|e| FaceError::Malformed {
            format: "jsonl",
            location: format!("line {}", n + 1),
            why: e.to_string(),
        })?;
        rows.push(as_row(value));
    }
    Ok(rows)
}

fn json_document(bytes: &[u8]) -> Result<Vec<Row>, FaceError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| FaceError::Malformed {
        format: "json",
        location: "document".to_string(),
        why: e.to_string(),
    })?;
    Ok(match value {
        Value::Array(items) => items.into_iter().map(as_row).collect(),
        other => vec![as_row(other)],
    })
}

fn as_row(value: Value) -> Row {
    match value {
        Value::Object(map) => map.into_iter().collect(),
        other => BTreeMap::from([("value".to_string(), other)]),
    }
}

fn delimited(bytes: &[u8], separator: u8) -> Result<Vec<Row>, FaceError> {
    let text = text(bytes)?;
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Ok(Vec::new());
    };
    let names: Vec<&str> = header.split(|c| c as u8 == separator).map(str::trim).collect();
    let mut rows = Vec::new();
    for (n, line) in lines.enumerate() {
        let fields: Vec<&str> = line.split(|c| c as u8 == separator).collect();
        let mut row = Row::new();
        for (i, name) in names.iter().enumerate() {
            let raw = fields.get(i).copied().unwrap_or("").trim();
            let value = if let Ok(n) = raw.parse::<f64>() {
                serde_json::Number::from_f64(n).map_or(Value::Null, Value::Number)
            } else {
                Value::String(raw.to_string())
            };
            row.insert((*name).to_string(), value);
        }
        if fields.len() != names.len() {
            return Err(FaceError::Malformed {
                format: "delimited",
                location: format!("data line {}", n + 1),
                why: format!("{} fields for {} header columns", fields.len(), names.len()),
            });
        }
        rows.push(row);
    }
    Ok(rows)
}

fn text_lines(bytes: &[u8]) -> Result<Vec<Row>, FaceError> {
    let text = text(bytes)?;
    Ok(text
        .lines()
        .map(|line| BTreeMap::from([("line".to_string(), Value::String(line.to_string()))]))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_face_is_classified_most_specific_first() {
        assert_eq!(Face::of_path("corpus/docs.jsonl"), Some(Face::Corpus));
        assert_eq!(
            Face::of_path("data/readme.md"),
            None,
            "markdown is documentation, not corpus"
        );
        assert_eq!(
            Face::of_path("index/shard/post.dat"),
            Some(Face::Index),
            "a directory names the face even for an unknown extension"
        );
        assert_eq!(Face::of_path("index/shard/posting.idx"), Some(Face::Index));
        assert_eq!(Face::of_path("manifests/lake.json"), Some(Face::Manifest));
        assert_eq!(
            Face::of_path("models/manifest.json"),
            Some(Face::Manifest),
            "manifest is more specific than model data"
        );
        assert_eq!(Face::of_path("models/weights.safetensors"), Some(Face::ModelData));
        assert_eq!(Face::of_path("checkpoints/step-1.bin"), Some(Face::ModelData));
        assert_eq!(Face::of_path("src/lib.rs"), None);
        assert_eq!(
            Face::of_path("README.md"),
            None,
            "README.md is documentation, not corpus"
        );
    }

    #[test]
    fn rows_are_read_by_shape() {
        let jsonl = rows_from_bytes("x.jsonl", b"{\"a\": 1}\n{\"a\": 2, \"b\": \"s\"}\n").unwrap();
        assert_eq!(jsonl.len(), 2);
        assert_eq!(jsonl[1].get("b"), Some(&Value::String("s".into())));

        let array = rows_from_bytes("x.json", b"[{\"a\": 1}, {\"a\": 2}]").unwrap();
        assert_eq!(array.len(), 2);
        let object = rows_from_bytes("x.json", b"{\"a\": 1}").unwrap();
        assert_eq!(object.len(), 1);

        let csv = rows_from_bytes("x.csv", b"name,n\nfoo,1.5\nbar,2\n").unwrap();
        assert_eq!(csv.len(), 2);
        assert_eq!(csv[0].get("n"), Some(&serde_json::json!(1.5)));

        let text = rows_from_bytes("x.txt", b"one\ntwo\n").unwrap();
        assert_eq!(text.len(), 2);
        assert_eq!(text[0].get("line"), Some(&Value::String("one".into())));
    }

    #[test]
    fn a_broken_or_oversized_face_is_refused_not_guessed() {
        assert!(matches!(
            rows_from_bytes("x.jsonl", b"{not json}\n"),
            Err(FaceError::Malformed { .. })
        ));
        assert!(matches!(
            rows_from_bytes("x.txt", &[0xff, 0xfe]),
            Err(FaceError::NotText)
        ));
        let big = vec![b'a'; MAX_FILE_BYTES + 1];
        assert!(matches!(
            rows_from_bytes("x.txt", &big),
            Err(FaceError::TooLarge { .. })
        ));
    }
}
