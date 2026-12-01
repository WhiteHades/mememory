//! Meaning search: Snowflake Arctic-embed-XS through ONNX, run locally. Vectors are a cache
//! derived from current memories; without the model, search falls back to keywords.
use anyhow::Result;
use std::path::PathBuf;

/// Folder fastembed and hf-hub create for this model inside the cache directory.
const MODEL_DIR: &str = "models--snowflake--snowflake-arctic-embed-xs";
/// The model was trained with this prefix on queries and none on documents.
const QUERY_PREFIX: &str = "Represent this sentence for searching relevant passages: ";
/// Weight of the keyword ranking against the meaning ranking in the fusion.
/// Measured on 38 queries over a real 99-entry memory set (MRR 0.72 keyword only, 0.94 fused).
pub const KEYWORD_WEIGHT: f64 = 0.35;

pub fn cache_dir() -> PathBuf {
    crate::setting("MEM_MODELS").map(PathBuf::from).unwrap_or_else(|| {
        crate::xdg("XDG_DATA_HOME", ".local/share").join("mememory/models")
    })
}

/// True when the model files are on disk, so loading needs no network.
pub fn installed() -> bool {
    let snaps = cache_dir().join(MODEL_DIR).join("snapshots");
    std::fs::read_dir(snaps).into_iter().flatten().flatten().any(|s| {
        std::fs::read_dir(s.path()).into_iter().flatten().flatten().any(|f| f.file_name() == "tokenizer.json")
            && walk_has_onnx(&s.path())
    })
}

fn walk_has_onnx(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir).into_iter().flatten().flatten().any(|e| {
        let p = e.path();
        if p.is_dir() { walk_has_onnx(&p) } else { p.extension().is_some_and(|x| x == "onnx") }
    })
}

pub struct Embedder(fastembed::TextEmbedding);

impl Embedder {
    /// Load the model; downloads it only when `download` is set.
    pub fn load(download: bool) -> Result<Option<Self>> {
        if !download && !installed() { return Ok(None) }
        let opts = fastembed::TextInitOptions::new(fastembed::EmbeddingModel::SnowflakeArcticEmbedXS)
            .with_cache_dir(cache_dir())
            .with_show_download_progress(false);
        Ok(Some(Embedder(fastembed::TextEmbedding::try_new(opts)?)))
    }

    pub fn documents(&mut self, texts: &[String]) -> Result<Vec<Vec<f32>>> { Ok(self.0.embed(texts, None)?) }

    pub fn query(&mut self, q: &str) -> Result<Vec<f32>> { Ok(self.0.embed([format!("{QUERY_PREFIX}{q}")], None)?.remove(0)) }
}

pub fn to_blob(v: &[f32]) -> Vec<u8> { v.iter().flat_map(|x| x.to_le_bytes()).collect() }

pub fn from_blob(b: &[u8]) -> Vec<f32> { b.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect() }

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let (mut d, mut na, mut nb) = (0f32, 0f32, 0f32);
    for (x, y) in a.iter().zip(b) { d += x * y; na += x * x; nb += y * y; }
    d / (na.sqrt() * nb.sqrt() + 1e-9)
}

/// Cosine against a stored little endian vector, read in place: no decoded copy per row.
pub fn cosine_bytes(a: &[f32], b: &[u8]) -> f32 {
    let (mut d, mut na, mut nb) = (0f32, 0f32, 0f32);
    for (x, c) in a.iter().zip(b.chunks_exact(4)) { let y = f32::from_le_bytes([c[0], c[1], c[2], c[3]]); d += x * y; na += x * x; nb += y * y; }
    d / (na.sqrt() * nb.sqrt() + 1e-9)
}
