//! Meaning search: Snowflake Arctic Embed XS, a six layer BERT encoder run here in plain Rust over int8 weights.
//! A query reads about 11 MB of weights and the vocabulary rows it uses, so it needs no runtime and starts in
//! milliseconds. Vectors are a cache derived from current memories; without the model, search uses keywords.
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::File;

use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::slice::from_ref;

/// The published weights, pinned to one revision and checked by hash before use.
const REPO: &str = "https://huggingface.co/Snowflake/snowflake-arctic-embed-xs/resolve/d8c86521100d3556476a063fc2342036d45c106f";
const SOURCES: [(&str, &str); 2] = [
    ("model.safetensors", "ee789e0b1d6ecbbd5ce37b474af556cc1a1319cee4417d9e3b11f82e90300706"),
    ("vocab.txt", "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3"),
];
/// The converted model: vocabulary, then int8 rows with one scale each.
const FILE: &str = "arctic-embed-xs.i8";
const MAGIC: &[u8; 8] = b"mememo2\n";
/// The model was trained with this prefix on queries and none on documents.
const QUERY_PREFIX: &str = "Represent this sentence for searching relevant passages: ";
/// Weight of the keyword ranking against the meaning ranking in the fusion.
/// Measured on 38 queries over a real 99-entry memory set (MRR 0.72 keyword only, 0.94 fused).
pub const KEYWORD_WEIGHT: f64 = 0.35;
/// In fused search, meaning matches more than this far below the best one are left out.
/// Chosen on LoCoMo conversations 0 to 4 and checked on the rest, on LongMemEval-S and on the 38 queries.
pub const MEANING_SPREAD: f32 = 0.10;

const D: usize = 384;
const FF: usize = 1536;
const LAYERS: usize = 6;
const HEADS: usize = 12;
const MAX_TOKENS: usize = 512;
const ROW: usize = 4 + D;
const CLS: u32 = 101;
const SEP: u32 = 102;
const UNK: u32 = 100;

pub fn cache_dir() -> PathBuf {
    crate::setting("MEM_MODELS").map(PathBuf::from).unwrap_or_else(|| crate::xdg("XDG_DATA_HOME", ".local/share").join("mememory/models"))
}

/// True when the converted model, in this version's format, is on disk, so loading needs no network.
pub fn installed() -> bool {
    let mut m = [0u8; 8];
    File::open(cache_dir().join(FILE)).and_then(|f| f.read_exact_at(&mut m, 0)).is_ok() && &m == MAGIC
}

/// A linear layer stores each weight once, as a signed byte or a widened 16 bit integer.
struct Linear { w: Vec<u8>, wide: Vec<i16>, cols: usize, scale: Vec<f32>, bias: Vec<f32>, gelu: bool }

struct Layer { qkv: [Linear; 3], out: Linear, ln1: [Vec<f32>; 2], up: Linear, down: Linear, ln2: [Vec<f32>; 2] }

struct Query { key: [u8; 32], vector: Vec<f32> }

/// `voc` holds the vocabulary sorted by bytes: `count + 1` offsets, `count` ids, then the text, searched in place.
pub struct Embedder {
    voc: Vec<u8>, count: usize, file: File, words: u64, pos: Linear, kind: Vec<f32>, ln: [Vec<f32>; 2], layers: Vec<Layer>,
    queries: Vec<Query>,
}

impl Embedder {
    /// Load the model; downloads and converts it first only when `download` is set.
    pub fn load(download: bool) -> Result<Option<Self>> {
        if !installed() {
            if !download { return Ok(None) }
            install()?;
        }
        let path = cache_dir().join(FILE);
        let file = File::open(&path)?;
        let mut head = [0u8; 16];
        file.read_exact_at(&mut head, 0)?;
        ensure!(&head[..8] == MAGIC, "{} is not a mememory model; run mememory doctor --fix", path.display());
        let count = u32::from_le_bytes(head[8..12].try_into()?) as usize;
        let mut voc = vec![0u8; 8 * count + 4 + u32::from_le_bytes(head[12..16].try_into()?) as usize];
        file.read_exact_at(&mut voc, 16)?;
        // Word rows are read one at a time when a text needs them. The 37 matrices after them are read by
        // eight threads into their own buffers, so the page faults of 11 MB spread over cores.
        let words = 16 + voc.len() as u64;
        let mut at = words + (count * ROW) as u64;
        let mut plan = Vec::new();
        let mut floats_at = Vec::new();
        let mut lin = |at: &mut u64, rows: usize, cols: usize, bias: bool| { plan.push((*at, rows, cols, bias)); *at += (4 * rows * (1 + usize::from(bias)) + rows * cols) as u64 };
        let mut flo = |at: &mut u64| { floats_at.push(*at); *at += 4 * D as u64 };
        lin(&mut at, MAX_TOKENS, D, false);
        for _ in 0..3 { flo(&mut at) }
        for _ in 0..LAYERS {
            for _ in 0..4 { lin(&mut at, D, D, true) }
            for _ in 0..2 { flo(&mut at) }
            lin(&mut at, FF, D, true);
            lin(&mut at, D, FF, true);
            for _ in 0..2 { flo(&mut at) }
        }
        ensure!(at == file.metadata()?.len(), "{} is damaged; delete it and run mememory doctor --fix", path.display());
        let parts: Vec<Result<Vec<Linear>>> = std::thread::scope(|s| {
            let hs: Vec<_> = plan.chunks(plan.len().div_ceil(8)).map(|c| { let file = &file; s.spawn(move || c.iter().map(|&(o, r, cols, b)| read_linear(file, o, r, cols, b)).collect()) }).collect();
            hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("a loading thread failed")))).collect()
        });
        let mut lins = parts.into_iter().collect::<Result<Vec<_>>>()?.into_iter().flatten();
        let mut fl = floats_at.iter().map(|&o| read_floats(&file, o, D));
        let mut next = || lins.next().context("model layout");
        let mut nf = || fl.next().context("model layout")?;
        let pos = next()?;
        let (kind, ln) = (nf()?, [nf()?, nf()?]);
        let layers = (0..LAYERS).map(|_| Ok(Layer {
            qkv: [next()?, next()?, next()?], out: next()?, ln1: [nf()?, nf()?],
            up: Linear { gelu: true, ..next()? }, down: next()?, ln2: [nf()?, nf()?],
        })).collect::<Result<Vec<_>>>()?;
        Ok(Some(Embedder { voc, count, file, words, pos, kind, ln, layers, queries: Vec::new() }))
    }

    /// Embed documents, one thread per core.
    pub fn documents(&mut self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        let this = &*self;
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(texts.len().max(1));
        let chunk = texts.len().div_ceil(threads).max(1);
        let mut vectors = vec![Vec::new(); texts.len()];
        std::thread::scope(|s| {
            let workers: Vec<_> = texts.chunks(chunk).zip(vectors.chunks_mut(chunk)).map(|(batch, out)| {
                s.spawn(move || -> Result<()> {
                    for (text, slot) in batch.iter().zip(out) { *slot = this.embed(text, 1)? }
                    Ok(())
                })
            }).collect();
            workers.into_iter().try_for_each(|worker| worker.join().map_err(|_| anyhow::anyhow!("an embedding thread failed"))?)
        })?;
        Ok(vectors)
    }

    /// Replace each layer matrix with its widened weights for repeated inference.
    pub fn widen(&mut self) {
        for l in self.layers.iter_mut().flat_map(|l| l.qkv.iter_mut().chain([&mut l.out, &mut l.up, &mut l.down])) {
            if l.w.is_empty() { continue }
            l.wide = std::mem::take(&mut l.w).into_iter().map(|b| i16::from(b as i8)).collect();
        }
    }

    pub fn query(&mut self, q: &str) -> Result<Vec<f32>> {
        // Widened models keep eight query digests and vectors, most recent first. Search still reads the current store.
        let key = (!self.layers[0].out.wide.is_empty()).then(|| Sha256::digest(q).into());
        if let Some(key) = key && let Some(i) = self.queries.iter().position(|entry| entry.key == key) {
            self.queries[..=i].rotate_right(1);
            return Ok(self.queries[0].vector.clone())
        }
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
        let vector = self.embed(&format!("{QUERY_PREFIX}{q}"), threads)?;
        if let Some(key) = key {
            let mut saved = if self.queries.len() == 8 { self.queries.pop().unwrap().vector } else { Vec::new() };
            saved.clone_from(&vector);
            self.queries.insert(0, Query { key, vector: saved });
        }
        Ok(vector)
    }

    /// The [CLS] vector of the encoder's last layer, unit length. With more than one thread, a pool lives for
    /// the whole text and each layer's matrices are split across it by output rows.
    fn embed(&self, text: &str, threads: usize) -> Result<Vec<f32>> {
        use std::sync::{Arc, mpsc};
        if threads <= 1 { return self.encode(text, &|ls, x, t| { let q = quantize(x, t); ls.iter().map(|l| self.rows(l, &q, 0..l.bias.len())).collect() }) }
        let share = |rows: usize, p: usize| { let part = rows.div_ceil(threads); (p * part).min(rows)..((p + 1) * part).min(rows) };
        std::thread::scope(|s| {
            let (done_tx, done) = mpsc::channel::<(usize, Vec<Vec<f32>>)>();
            let compute = |p, ls: &[Linear], x: &Quant| ls.iter().map(|l| self.rows(l, x, share(l.bias.len(), p))).collect();
            let workers: Vec<_> = (1..threads).map(|p| {
                let (tx, rx) = mpsc::channel::<Arc<(&[Linear], Quant)>>();
                let done = done_tx.clone();
                s.spawn(move || for job in rx {
                    let (ls, x) = &*job;
                    if done.send((p, compute(p, ls, x))).is_err() { break }
                });
                tx
            }).collect();
            let out = self.encode(text, &|ls, x, t| {
                let job = Arc::new((ls, quantize(x, t)));
                for w in &workers { let _ = w.send(job.clone()); }
                let mut parts = vec![Vec::new(); threads];
                parts[0] = compute(0, ls, &job.1);
                for _ in &workers { if let Ok((p, out)) = done.recv() { parts[p] = out } }
                ls.iter().enumerate().map(|(i, l)| {
                    let rows = l.bias.len();
                    let mut y = vec![0f32; t * rows];
                    for (p, part) in parts.iter().enumerate() {
                        let (r0, n) = (share(rows, p).start, share(rows, p).len());
                        for r in 0..t { y[r * rows + r0..][..n].copy_from_slice(&part[i][r * n..][..n]) }
                    }
                    y
                }).collect()
            });
            drop(workers);
            out
        })
    }

    /// The encoder itself; `run` multiplies one input by several layers and returns their outputs.
    #[allow(clippy::type_complexity)]
    fn encode<'a>(&'a self, text: &str, run: &dyn Fn(&'a [Linear], &[f32], usize) -> Vec<Vec<f32>>) -> Result<Vec<f32>> {
        let ids = self.tokens(text);
        let t = ids.len();
        let mut x = vec![0f32; t * D];
        let mut row = [0u8; ROW];
        for (i, id) in ids.into_iter().enumerate() {
            self.file.read_exact_at(&mut row, self.words + (id as usize * ROW) as u64)?;
            let s = f32::from_le_bytes(row[..4].try_into()?);
            let p = &self.pos.w[i * D..][..D];
            for j in 0..D { x[i * D + j] = s * f32::from(row[4 + j] as i8) + self.pos.scale[i] * f32::from(p[j] as i8) + self.kind[j] }
        }
        norm(&mut x, &self.ln);
        let (dh, scale) = (D / HEADS, 1.0 / ((D / HEADS) as f32).sqrt());
        let mut scores = vec![0f32; t];
        for (li, l) in self.layers.iter().enumerate() {
            // Only [CLS] is pooled, so the last layer needs every row's keys and values but only row 0's
            // query, attention, residual and feed forward: exact, and 13% fewer multiply adds at 20 tokens.
            let rows = if li + 1 == LAYERS { 1 } else { t };
            let (mut q, k, v) = if rows == t {
                let mut qkv = run(&l.qkv, &x, t).into_iter();
                (qkv.next().unwrap_or_default(), qkv.next().unwrap_or_default(), qkv.next().unwrap_or_default())
            } else {
                let mut kv = run(&l.qkv[1..], &x, t).into_iter();
                (run(&l.qkv[..1], &x[..D], 1).swap_remove(0), kv.next().unwrap_or_default(), kv.next().unwrap_or_default())
            };
            for h in 0..HEADS {
                let r = h * dh..(h + 1) * dh;
                for row in q.chunks_exact_mut(D) {
                    let c = &mut row[r.clone()];
                    for (j, s) in scores.iter_mut().enumerate() { *s = dot(c, &k[j * D..][r.clone()]) * scale }
                    let m = scores.iter().fold(f32::MIN, |a, &b| a.max(b));
                    let z: f32 = scores.iter_mut().map(|s| { *s = (*s - m).exp(); *s }).sum();
                    // No other row or head reads this query slice. Reuse it for the context.
                    c.fill(0.0);
                    for (j, s) in scores.iter().enumerate() { let a = s / z; for (c, v) in c.iter_mut().zip(&v[j * D..][r.clone()]) { *c += a * v } }
                }
            }
            drop((k, v));
            let mut out = run(from_ref(&l.out), &q, rows).swap_remove(0);
            drop(q);
            add(&mut out, &x);
            x = out;
            norm(&mut x, &l.ln1);
            let up = run(from_ref(&l.up), &x, rows).swap_remove(0);
            add(&mut x, &run(from_ref(&l.down), &up, rows)[0]);
            norm(&mut x, &l.ln2);
        }
        let n = x.iter().map(|z| z * z).sum::<f32>().sqrt().max(1e-12);
        for z in &mut x { *z /= n }
        Ok(x)
    }

    /// Output rows `range` for every token, laid out token by token; a GELU layer applies it to its own rows.
    fn rows(&self, l: &Linear, x: &Quant, range: std::ops::Range<usize>) -> Vec<f32> {
        let (n, c, t) = (range.len(), l.cols, x.s.len());
        let mut y = vec![0f32; t * n];
        let mut buf = [0i16; FF];
        for (k, o) in range.enumerate() {
            let w: &[i16] = if l.wide.is_empty() {
                for (w, &b) in buf.iter_mut().zip(&l.w[o * c..][..c]) { *w = i16::from(b as i8) }
                &buf[..c]
            } else { &l.wide[o * c..][..c] };
            for r in 0..t { y[r * n + k] = dot_i16(&x.q[r * c..][..c], w) as f32 * x.s[r] * l.scale[o] + l.bias[o] }
        }
        if l.gelu { for z in &mut y { *z = 0.5 * *z * (1.0 + erf(*z * std::f32::consts::FRAC_1_SQRT_2)) } }
        y
    }

    /// Token ids for `text`, for checking the tokenizer against a reference.
    #[doc(hidden)]
    pub fn token_ids(&self, text: &str) -> Vec<u32> { self.tokens(text) }

    /// BERT word pieces for lower case English: clean, split CJK, strip accents, split on spaces and
    /// punctuation, then longest match first. Truncated to the model's 512 positions.
    fn tokens(&self, text: &str) -> Vec<u32> {
        // The model's own markers count as themselves wherever they appear, before any cleaning.
        const MARKERS: [(&str, u32); 5] = [("[PAD]", 0), ("[UNK]", UNK), ("[CLS]", CLS), ("[SEP]", SEP), ("[MASK]", 103)];
        let mut ids = vec![CLS];
        let mut rest = text;
        while ids.len() < MAX_TOKENS - 1 {
            // Check raw markers as normalization requests characters, leaving the unused tail unread.
            let mut next = None;
            let plain = rest.char_indices().map_while(|(at, c)| {
                if c == '[' && let Some(&(m, id)) = MARKERS.iter().find(|(m, _)| rest[at..].starts_with(m)) {
                    next = Some((&rest[at + m.len()..], id));
                    return None
                }
                Some(c)
            });
            self.words(plain, &mut ids);
            let Some((tail, id)) = next else { break };
            ids.push(id);
            rest = tail;
        }
        ids.truncate(MAX_TOKENS - 1);
        ids.push(SEP);
        ids
    }

    /// Word pieces of plain text in the reference order: drop control and format characters (tab, newline and
    /// return are spaces), decompose, drop nonspacing marks (accents), lower case, then split on spaces,
    /// punctuation and CJK characters.
    fn words(&self, text: impl Iterator<Item = char>, ids: &mut Vec<u32>) {
        use unicode_categories::UnicodeCategories;
        use unicode_normalization::UnicodeNormalization;
        let mut word = String::new();
        let clean = text.filter(|&c| !(c == '\0' || c == '\u{fffd}' || (!matches!(c, '\t' | '\n' | '\r') && c.is_other())));
        for c in clean.nfd().filter(|c| !c.is_mark_nonspacing()).flat_map(char::to_lowercase) {
            let separate = if c.is_ascii() { c.is_ascii_punctuation() } else { c.is_punctuation() || is_cjk(c) };
            if separate || c.is_whitespace() {
                self.pieces(&word, ids);
                word.clear();
                if separate { self.pieces(c.encode_utf8(&mut [0; 4]), ids) }
                if ids.len() >= MAX_TOKENS - 1 { return }
            } else if word.len() <= 100 * 4 {
                // More than 400 bytes guarantees over 100 characters, so `pieces` emits UNK.
                word.push(c)
            }
        }
        self.pieces(&word, ids);
    }

    /// Binary search over the sorted vocabulary, reading the file bytes in place.
    fn id(&self, piece: &[u8]) -> Option<u32> {
        let u = |i: usize| u32::from_le_bytes([self.voc[4 * i], self.voc[4 * i + 1], self.voc[4 * i + 2], self.voc[4 * i + 3]]) as usize;
        let text = 8 * self.count + 4;
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.voc[text + u(mid)..text + u(mid + 1)].cmp(piece) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(u(self.count + 1 + mid) as u32),
            }
        }
        None
    }

    fn pieces(&self, word: &str, ids: &mut Vec<u32>) {
        const MAX_CHARS: usize = 100;
        if word.is_empty() { return }
        if word.len() > MAX_CHARS && word.chars().nth(MAX_CHARS).is_some() { return ids.push(UNK) }
        let mark = ids.len();
        // Reserve two bytes for ## and up to four per character.
        let mut continuation = [b'#'; 2 + 4 * MAX_CHARS];
        let mut start = 0;
        while start < word.len() {
            let rest = &word[start..];
            let (bytes, prefix) = if start == 0 { (rest.as_bytes(), 0) } else {
                continuation[2..2 + rest.len()].copy_from_slice(rest.as_bytes());
                (&continuation[..], 2)
            };
            let found = rest.char_indices().rev().find_map(|(i, c)| {
                let len = i + c.len_utf8();
                self.id(&bytes[..prefix + len]).map(|id| (id, start + len))
            });
            let Some((id, end)) = found else { ids.truncate(mark); return ids.push(UNK) };
            ids.push(id);
            start = end;
        }
    }
}

/// Read a linear layer laid out as scales, then (when `bias`) biases, then int8 rows.
fn read_linear(file: &File, at: u64, rows: usize, cols: usize, bias: bool) -> Result<Linear> {
    let scale = read_floats(file, at, rows)?;
    let bias_at = at + 4 * rows as u64;
    let (bias, w_at) = if bias { (read_floats(file, bias_at, rows)?, bias_at + 4 * rows as u64) } else { (vec![0.0; rows], bias_at) };
    let mut w = vec![0u8; rows * cols];
    file.read_exact_at(&mut w, w_at)?;
    Ok(Linear { w, wide: Vec::new(), cols, scale, bias, gelu: false })
}

fn read_floats(file: &File, at: u64, n: usize) -> Result<Vec<f32>> {
    let mut b = vec![0u8; 4 * n];
    file.read_exact_at(&mut b, at)?;
    Ok(f32s(&b).collect())
}

/// Little endian floats read straight from bytes.
fn f32s(b: &[u8]) -> impl Iterator<Item = f32> + '_ { b.as_chunks::<4>().0.iter().map(|c| f32::from_le_bytes(*c)) }

/// Sixteen running sums (four SSE registers) keep the adder busy while each product waits on the last.
fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0f32; 16];
    let (a, ar) = a.as_chunks::<16>();
    let (b, br) = b.as_chunks::<16>();
    for (x, y) in a.iter().zip(b) { for i in 0..16 { acc[i] += x[i] * y[i] } }
    acc.iter().sum::<f32>() + ar.iter().zip(br).map(|(x, y)| x * y).sum::<f32>()
}

fn add(x: &mut [f32], y: &[f32]) { for (a, b) in x.iter_mut().zip(y) { *a += b } }

/// Layer norm over each row of `D` values.
fn norm(x: &mut [f32], [g, b]: &[Vec<f32>; 2]) {
    for r in x.as_chunks_mut::<D>().0 {
        let m = r.iter().sum::<f32>() / D as f32;
        let v = r.iter().map(|z| (z - m) * (z - m)).sum::<f32>() / D as f32;
        let s = 1.0 / (v + 1e-12).sqrt();
        for i in 0..D { r[i] = (r[i] - m) * s * g[i] + b[i] }
    }
}

/// Error function to within 1.5e-7 (Abramowitz and Stegun 7.1.26), for the exact GELU the model was trained with.
fn erf(x: f32) -> f32 {
    let t = 1.0 / (1.0 + 0.327_591_1 * x.abs());
    let y = 1.0 - (((((1.061_405_4 * t - 1.453_152) * t) + 1.421_413_7) * t - 0.284_496_74) * t + 0.254_829_6) * t * (-x * x).exp();
    y.copysign(x)
}

/// CJK ideographs as the reference tokenizer lists them, including its gap at U+2B820 to U+2B91F.
fn is_cjk(c: char) -> bool {
    matches!(c, '\u{4e00}'..='\u{9fff}' | '\u{3400}'..='\u{4dbf}' | '\u{20000}'..='\u{2a6df}' | '\u{2a700}'..='\u{2b81f}' | '\u{2b920}'..='\u{2ceaf}' | '\u{f900}'..='\u{faff}' | '\u{2f800}'..='\u{2fa1f}')
}

/// Fetch the pinned files, check their hashes, convert them to the int8 model file, then drop the
/// downloads and the model folder earlier versions kept.
pub fn install() -> Result<()> {
    let dir = cache_dir();
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".download-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let result = (|| {
        for (name, sum) in SOURCES {
            let path = tmp.join(name);
            // MEM_MODEL_FILES names a folder that already holds the pinned files, for machines without network.
            let ok = if let Some(dir) = crate::setting("MEM_MODEL_FILES") { std::fs::copy(Path::new(&dir).join(name), &path).is_ok() } else { std::process::Command::new("curl").args(["--fail", "--location", "--silent", "--show-error", "--proto", "=https", "--retry", "2", "--output"])
                .arg(&path).arg(format!("{REPO}/{name}")).status().context("downloading the model needs curl")?.success() };
            ensure!(ok, "could not download {name}");
            let got = hex(&Sha256::digest(std::fs::read(&path)?));
            ensure!(got == sum, "{name} does not match its pinned hash");
        }
        let out = dir.join(format!(".{FILE}-{}", std::process::id()));
        convert(&tmp.join("model.safetensors"), &tmp.join("vocab.txt"), &out)?;
        std::fs::rename(&out, dir.join(FILE))?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    if result.is_ok() { let _ = std::fs::remove_dir_all(dir.join("models--snowflake--snowflake-arctic-embed-xs")); }
    result
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// Write the model file: magic, the vocabulary sorted by bytes (offsets, ids, text), word rows (scale then int8 values), then the dense part
/// in the order `load` reads it. Each weight row gets its own scale, the largest magnitude over 127.
fn convert(weights: &Path, vocab: &Path, out: &Path) -> Result<()> {
    let b = std::fs::read(weights)?;
    let n = u64::from_le_bytes(b[..8].try_into()?) as usize;
    let head: serde_json::Value = serde_json::from_slice(&b[8..8 + n])?;
    let get = |name: &str| -> Result<Vec<f32>> {
        let t = &head[name];
        ensure!(t["dtype"] == "F32", "{name} is not float32");
        let (s, e) = (t["data_offsets"][0].as_u64().context(name.to_string())? as usize, t["data_offsets"][1].as_u64().context(name.to_string())? as usize);
        Ok(f32s(&b[8 + n + s..8 + n + e]).collect())
    };
    let quant = |w: &[f32], cols: usize| -> (Vec<f32>, Vec<u8>) {
        let mut scales = Vec::new();
        let mut q = Vec::with_capacity(w.len());
        for row in w.chunks_exact(cols) {
            let s = row.iter().fold(0f32, |a, x| a.max(x.abs())) / 127.0;
            scales.push(s);
            q.extend(row.iter().map(|x| if s == 0.0 { 0 } else { (x / s).round().clamp(-127.0, 127.0) as i8 as u8 }));
        }
        (scales, q)
    };
    let mut f = Vec::new();
    let put = |f: &mut Vec<u8>, v: &[f32]| f.extend(v.iter().flat_map(|x| x.to_le_bytes()));
    let words = std::fs::read_to_string(vocab)?;
    let words = words.trim_end_matches('\n');
    let mut sorted: Vec<(&str, u32)> = words.split('\n').zip(0u32..).collect();
    sorted.sort_unstable();
    let (mut offs, mut text): (Vec<u32>, Vec<u8>) = (vec![0], Vec::new());
    for (w, _) in &sorted { text.extend(w.as_bytes()); offs.push(text.len() as u32) }
    f.extend(MAGIC);
    f.extend((sorted.len() as u32).to_le_bytes());
    f.extend((text.len() as u32).to_le_bytes());
    for o in offs { f.extend(o.to_le_bytes()) }
    for (_, id) in &sorted { f.extend(id.to_le_bytes()) }
    f.extend(text);
    let (s, q) = quant(&get("embeddings.word_embeddings.weight")?, D);
    ensure!(s.len() == words.split('\n').count(), "vocabulary and weights disagree");
    for (s, row) in s.iter().zip(q.as_chunks::<D>().0) { f.extend(s.to_le_bytes()); f.extend(row) }
    let lin = |f: &mut Vec<u8>, w: &str, cols: usize, bias: Option<&str>| -> Result<()> {
        let (s, q) = quant(&get(w)?, cols);
        put(f, &s);
        if let Some(bias) = bias { put(f, &get(bias)?) }
        f.extend(q);
        Ok(())
    };
    lin(&mut f, "embeddings.position_embeddings.weight", D, None)?;
    put(&mut f, &get("embeddings.token_type_embeddings.weight")?[..D]);
    put(&mut f, &get("embeddings.LayerNorm.weight")?);
    put(&mut f, &get("embeddings.LayerNorm.bias")?);
    for l in 0..LAYERS {
        let p = |s: &str| format!("encoder.layer.{l}.{s}");
        for part in ["attention.self.query", "attention.self.key", "attention.self.value", "attention.output.dense"] {
            lin(&mut f, &p(&format!("{part}.weight")), D, Some(&p(&format!("{part}.bias"))))?;
        }
        put(&mut f, &get(&p("attention.output.LayerNorm.weight"))?);
        put(&mut f, &get(&p("attention.output.LayerNorm.bias"))?);
        lin(&mut f, &p("intermediate.dense.weight"), D, Some(&p("intermediate.dense.bias")))?;
        lin(&mut f, &p("output.dense.weight"), FF, Some(&p("output.dense.bias")))?;
        put(&mut f, &get(&p("output.LayerNorm.weight"))?);
        put(&mut f, &get(&p("output.LayerNorm.bias"))?);
    }
    std::fs::write(out, f)?;
    Ok(())
}

/// A stored vector: one scale, then each value as a signed byte (388 bytes for 384 values). Small enough to
/// sit inside its SQLite row, so a scan reads the table in order with no overflow pages.
pub fn to_blob(v: &[f32]) -> Vec<u8> {
    let mut b = vec![0; 4 + v.len()];
    pack_blob(v, &mut b);
    b
}

pub(super) fn pack_blob(v: &[f32], b: &mut [u8]) {
    debug_assert_eq!(b.len(), 4 + v.len());
    let s = v.iter().fold(0f32, |a, x| a.max(x.abs())) / 127.0;
    let inv = if s > 0.0 { 1.0 / s } else { 0.0 };
    b[..4].copy_from_slice(&s.to_le_bytes());
    for (y, x) in b[4..].iter_mut().zip(v) { *y = (x * inv).round().clamp(-127.0, 127.0) as i8 as u8 }
}

/// Cosine against a stored vector, read in place: the int8 form, or four byte floats written by earlier versions.
pub fn cosine_bytes(a: &[f32], b: &[u8]) -> f32 {
    cosine(a, b, None)
}

pub(super) fn cosine_scorer(a: &[f32]) -> impl Fn(&[u8]) -> f32 + Copy {
    let na = a.iter().fold(0f32, |sum, x| sum + x * x).sqrt();
    move |b| cosine(a, b, Some(na))
}

#[inline]
fn cosine(a: &[f32], b: &[u8], norm: Option<f32>) -> f32 {
    let (mut d, mut na, mut nb) = (0f32, 0f32, 0f32);
    let mut add = |x: &f32, y: f32| {
        d += x * y;
        if norm.is_none() { na += x * x }
        nb += y * y;
    };
    if b.len() == 4 * a.len() {
        for (x, y) in a.iter().zip(f32s(b)) { add(x, y) }
    } else if b.len() == 4 + a.len() {
        for (x, &y) in a.iter().zip(&b[4..]) { add(x, f32::from(y as i8)) }
    } else { return 0.0 }
    d / (norm.unwrap_or_else(|| na.sqrt()) * nb.sqrt() + 1e-9)
}

/// A stored vector in either form as floats.
pub fn from_blob(b: &[u8]) -> Vec<f32> {
    if b.len().is_multiple_of(4) && b.len() != 4 + D { return f32s(b).collect() }
    let s = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    b[4..].iter().map(|&y| f32::from(y as i8) * s).collect()
}

/// Integer dot product in 32 running sums; pairs of 16 bit products map to pmaddwd.
fn dot_i16(a: &[i16], b: &[i16]) -> i32 {
    let mut acc = [0i32; 32];
    let (a, _) = a.as_chunks::<32>();
    let (b, _) = b.as_chunks::<32>();
    for (x, y) in a.iter().zip(b) { for i in 0..32 { acc[i] += i32::from(x[i]) * i32::from(y[i]) } }
    acc.into_iter().fold(0, i32::wrapping_add)
}

/// A layer input as 12 bit integers, one scale per token, so a product of two sums fits 32 bits over
/// 1536 columns and the multiply adds run as integer pairs (pmaddwd).
struct Quant { q: Vec<i16>, s: Vec<f32> }

fn quantize(x: &[f32], t: usize) -> Quant {
    let c = x.len() / t.max(1);
    let mut q = vec![0i16; x.len()];
    let mut s = vec![0f32; t];
    for r in 0..t {
        let row = &x[r * c..][..c];
        let m = row.iter().fold(0f32, |a, v| a.max(v.abs()));
        s[r] = if m > 0.0 { m / 2047.0 } else { 1.0 };
        let inv = 1.0 / s[r];
        for (q, v) in q[r * c..][..c].iter_mut().zip(row) { *q = (v * inv + 0.5f32.copysign(*v)) as i16 }
    }
    Quant { q, s }
}
