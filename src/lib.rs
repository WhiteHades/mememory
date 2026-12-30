//! mememory: local agent memory. One SQLite file holds a signed, append only event log;
//! memories, links and two full text indexes are derived from it and can be rebuilt.
#![forbid(unsafe_code)]

pub mod semantic;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, ToSql, TransactionBehavior, params, params_from_iter};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: i64 = 5;
const REPLAY_SCHEMA: &str = r#"
CREATE TABLE memories(id INTEGER PRIMARY KEY, name TEXT, kind TEXT NOT NULL, title TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '', valid_from INTEGER NOT NULL, valid_to INTEGER, superseded_by INTEGER, seq INTEGER NOT NULL);
CREATE UNIQUE INDEX memories_name ON memories(name) WHERE name IS NOT NULL AND valid_to IS NULL;
CREATE TABLE links(src INTEGER NOT NULL, rel TEXT NOT NULL, dst INTEGER NOT NULL, PRIMARY KEY(src, rel, dst)) WITHOUT ROWID;
CREATE INDEX links_dst ON links(dst, rel, src);
"#;
const SCHEMA: &str = r#"
CREATE TABLE meta(k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE events(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL,
  op TEXT NOT NULL, body BLOB NOT NULL, mac BLOB NOT NULL);
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'events are append only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'events are append only'); END;
CREATE INDEX memories_sup ON memories(superseded_by) WHERE superseded_by IS NOT NULL;
CREATE INDEX memories_facts ON memories(kind, seq, name, title, tags, valid_from, valid_to) WHERE valid_to IS NULL AND kind != 'event';
CREATE INDEX memories_seq ON memories(seq);
CREATE VIRTUAL TABLE fts USING fts5(title, body, tags, name, content='', contentless_delete=1, detail=column, tokenize='porter unicode61');
CREATE VIRTUAL TABLE fts_events USING fts5(title, body, tags, name, content='', contentless_delete=1, detail=column, tokenize='porter unicode61');
"#;
const SECRET_MARKERS: &[&str] = &[
    "ghp_", "gho_", "ghs_", "github_pat_", "glpat-", "sk-ant-", "sk-proj-", "xoxb-", "xoxp-", "hf_", "AKIA", "-----BEGIN",
];
const EXPORT_KINDS: &[&str] = &["feedback", "user", "project", "reference"];
const SESSION_KINDS: [&str; 3] = ["task", "decision", "audit"];
const COMPRESS_OVER: usize = 192;

fn secret_key(key: &str) -> bool {
    let key = key.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
    let suffix = key.bytes().rev().filter(|b| !matches!(b, b'_' | b'-')).map(|b| b.to_ascii_lowercase());
    ["password", "passwd", "passphrase", "secret", "token", "apikey", "bearer", "authorization",
        "privatekey", "secretkey", "secretaccesskey"].iter().any(|word| suffix.clone().take(word.len()).eq(word.bytes().rev()))
}

/// Refuse likely credentials, including short values in explicit assignments and flags.
pub fn looks_secret(text: &str) -> bool {
    if text.len() < 3 { return false }
    if SECRET_MARKERS.iter().any(|m| text.contains(m)) { return true }
    for (i, sep) in text.match_indices(['=', ':']) {
        let key = text[..i].trim_end();
        let value = &text[i + 1..];
        if secret_key(key) {
            if sep == "=" && text[..i].ends_with(char::is_whitespace) && value.starts_with(['=', '>']) { continue }
            let value = value.trim_start();
            if sep == ":" && key.ends_with('"')
                && let Some(rest) = value.strip_prefix("null").or_else(|| value.strip_prefix("\"\""))
                && rest.trim_start().starts_with([',', '}']) { continue }
            if !value.is_empty() { return true }
        }
        if sep == ":" && let Some(url) = value.strip_prefix("//") {
            let authority = url.split(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#')).next().unwrap();
            if authority.rsplit_once('@').is_some_and(|(login, _)| login.contains(':')) { return true }
        }
    }
    let mut words = text.split_whitespace();
    let (mut previous, mut push_options, mut quote) = ("", false, None::<char>);
    while let Some(raw) = words.next() {
        let token = raw;
        let raw = raw.trim_start_matches(['"', '\'', '`']);
        let word = raw.trim_end_matches(['"', '\'', '`']);
        if word.eq_ignore_ascii_case("bearer") {
            let mut rest = words.clone();
            if let Some(value) = rest.next() {
                let noun = value.strip_suffix('s').unwrap_or(value);
                let description = (value == "of" || noun.eq_ignore_ascii_case("token"))
                    && rest.next().is_some_and(|w| w.starts_with(char::is_alphabetic));
                if !description { return true }
            }
        } else if word.starts_with('-') {
            let mut args = words.clone();
            if word.starts_with("--") && secret_key(word) && let Some(value) = args.clone().next() {
                let noun = value.trim_end_matches(|c: char| c.is_ascii_punctuation());
                if !previous.eq_ignore_ascii_case("the") || !matches!(noun, "flag" | "option") { return true }
            }
            let login = match word {
                "-u" if push_options && quote.is_none() && args.clone().next().is_some_and(|s|
                    s.split_once(':').is_some_and(|(host, path)| host.contains('@') && !path.is_empty())) => None,
                "-u" | "--user" => args.next(),
                _ => raw.strip_prefix("-u").or_else(|| raw.strip_prefix("--user=")),
            };
            if let Some(mut login) = login {
                if login.starts_with(['"', '\'']) {
                    let quote = &login[..1];
                    login = &login[1..];
                    while !login.contains(':') && !login.contains(quote) {
                        let Some(part) = args.next() else { break };
                        login = part;
                    }
                }
                if login.split_once(':').is_some_and(|(_, pass)| !pass.starts_with("//")) { return true }
            }
        }
        if push_options {
            // Keep checking the contents of quoted option values for credentials.
            push_options = quote.is_some() || token.starts_with('-') || matches!(previous, "-o" | "--push-option" | "--repo" | "--receive-pack" | "--exec");
            if push_options {
                for c in token.chars() {
                    if quote == Some(c) { quote = None }
                    else if quote.is_none() {
                        if matches!(c, '\'' | '"') { quote = Some(c) }
                        else if matches!(c, ';' | '|' | '&' | '(' | ')' | '`') { push_options = false; break }
                    }
                }
            } else { quote = None }
        }
        if previous == "git" && token == "push" { push_options = true }
        previous = token;
        if word.len() >= 32 && word.split(|c: char| !(c.is_ascii_alphanumeric() || "+_".contains(c))).any(|t| {
            t.len() >= 32 && t.bytes().any(|b| b.is_ascii_uppercase()) && t.bytes().any(|b| b.is_ascii_lowercase()) && t.bytes().any(|b| b.is_ascii_digit())
        }) { return true }
    }
    false
}

fn queued_secret(value: &Value) -> bool {
    match value {
        Value::String(s) => looks_secret(s),
        Value::Array(items) => items.iter().any(queued_secret),
        Value::Object(fields) => fields.iter().any(|(key, v)| {
            (secret_key(key) && !v.is_null() && v != "") || looks_secret(key) || queued_secret(v)
        }),
        _ => false,
    }
}

#[derive(Clone, Default, Debug)]
pub struct Fields {
    pub kind: Option<String>,
    pub title: Option<String>,
    pub body: Option<String>,
    pub name: Option<String>,
    pub source: Option<String>,
    pub tags: Vec<String>,
    pub links: Vec<String>,
    pub valid_from: Option<String>,
}

pub struct Hit {
    pub id: i64,
    pub name: Option<String>,
    pub kind: String,
    pub title: String,
    pub tags: String,
    pub valid_from: i64,
    pub valid_to: Option<i64>,
}

fn read_hit(r: &rusqlite::Row) -> rusqlite::Result<Hit> {
    Ok(Hit { id: r.get(0)?, name: r.get(1)?, kind: r.get(2)?, title: r.get(3)?, tags: r.get(4)?, valid_to: r.get(5)?, valid_from: r.get(6)? })
}

/// A snapshot selects facts valid at an instant. A range lists versions starting in [since, until).
#[derive(Default, Clone, Copy)]
pub struct History<'a> {
    pub as_of: Option<&'a str>,
    pub since: Option<&'a str>,
    pub until: Option<&'a str>,
    pub all: bool,
    pub offset: usize,
}

impl History<'_> {
    pub fn dated(&self) -> bool { self.as_of.is_some() || self.since.is_some() || self.until.is_some() || self.all }
}

pub struct Fact {
    pub id: i64,
    pub name: Option<String>,
    pub kind: String,
    pub title: String,
    pub tags: String,
    pub seq: i64,
}

/// One record of the dense vector file: an 8 byte id, then a stored vector (a scale and 384 signed bytes).
const VEC_REC: usize = 8 + 388;
/// The dense vector file opens with this magic and the generation of the table it copies.
const VEC_MAGIC: &[u8; 8] = b"mmvec\0\0\x01";
const VEC_HEAD: usize = 16;

/// How many rows of each kind a budgeted brief reads. What lies beyond is shown as `+N+ more`, so the brief
/// costs the same at any number of memories; `stats` has the exact counts.
pub const BRIEF_SCAN: usize = 1000;

/// How many new memories a search or recall embeds itself; more wait for doctor, which session start runs in
/// the background. The prompt hook embeds none, so a large unembedded store never blocks a prompt.
const QUICK_EMBED: usize = 8;

struct ExhaustedSearch {
    key: [u8; 32],
    scores: Vec<(f32, i64)>,
}

pub struct Store {
    conn: Connection,
    pub path: PathBuf,
    canonical_path: PathBuf,
    key_path: PathBuf,
    /// Loaded on first meaning search; None inside when the model is not installed.
    embedder: Option<Option<semantic::Embedder>>,
    /// Last search known to have exhausted both dense pools and succeeded on the table.
    exhausted: Option<ExhaustedSearch>,
    /// When set, search, brief and retirement notices show only global memories and those tagged `in-<scope>` for one of these.
    pub scopes: Option<Vec<String>>,
    /// Set by a long running process (the MCP server): the model widens its weights once on load.
    pub warm: bool,
}

/// A memory is global unless it has `in-` tags; then it belongs to those scopes only.
pub fn in_scope(tags: &str, scopes: &[String]) -> bool {
    let mut global = true;
    for own in tags.split(' ').filter_map(|t| t.strip_prefix("in-")) {
        if own.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()) {
            if scopes.iter().any(|s| s == own) { return true }
        } else if scopes.contains(&own.to_lowercase()) { return true }
        global = false;
    }
    global
}

/// A memory's name, or its id when it has none.
pub fn label(name: Option<String>, id: i64) -> String { name.unwrap_or_else(|| hex_id(id)) }

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    push_escaped(&mut out, s);
    out
}

fn push_escaped(out: &mut String, s: &str) {
    let mut start = 0;
    for i in memchr::memchr3_iter(b'&', b'<', b'>', s.as_bytes()) {
        if i > start { out.push_str(&s[start..i]); }
        out.push_str(match s.as_bytes()[i] {
            b'&' => "&amp;",
            b'<' => "&lt;",
            _ => "&gt;",
        });
        start = i + 1;
    }
    out.push_str(&s[start..]);
}

/// Uses per day, oldest first: (YYYY-MM-DD, count).
pub type DayCounts = Vec<(String, u64)>;

pub fn hex_id(id: i64) -> String { format!("{id:012x}") }
fn home() -> PathBuf { PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())) }
/// An XDG base directory: the variable when set, else the fallback under HOME.
pub fn xdg(var: &str, fallback: &str) -> PathBuf { std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| home().join(fallback)) }

/// A setting: the environment variable, else the same key in $XDG_CONFIG_HOME/mememory/config.toml
/// (`MEM_KEY` reads `key`; `~/` expands to HOME). A store chosen through MEM_DB, as in tests, ignores the file.
pub fn setting(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(name) { return Some(v) }
    if std::env::var_os("MEM_DB").is_some() { return None }
    static CONFIG: std::sync::OnceLock<Option<toml_edit::DocumentMut>> = std::sync::OnceLock::new();
    let doc = CONFIG.get_or_init(|| fs::read_to_string(xdg("XDG_CONFIG_HOME", ".config").join("mememory/config.toml")).ok()?.parse().ok());
    let v = doc.as_ref()?.get(&name.strip_prefix("MEM_").unwrap_or(name).to_lowercase())?;
    let home = format!("{}/", home().display());
    v.as_str().map(|s| s.replace("~/", &home)).or_else(|| v.as_integer().map(|n| n.to_string()))
        .or_else(|| v.as_float().map(|n| n.to_string())).or_else(|| v.as_bool().map(|b| b.to_string()))
}

/// An on or off setting: on unless unset, empty, 0, false, no or off.
pub fn flag(name: &str) -> bool { setting(name).is_some_and(|v| !matches!(v.trim().to_lowercase().as_str(), "" | "0" | "false" | "no" | "off")) }

pub fn db_path() -> PathBuf { setting("MEM_DB").map(PathBuf::from).unwrap_or_else(|| xdg("XDG_STATE_HOME", ".local/state").join("mememory/memory.db")) }
fn key_path() -> PathBuf { setting("MEM_KEY").map(PathBuf::from).unwrap_or_else(|| xdg("XDG_CONFIG_HOME", ".config").join("mememory/key")) }

/// Fit `(group, name, data)` items, best first, into `max` bytes counting a newline per line (a token is about
/// 4 bytes). `line` formats an item. The first item that does not fit and every later one fold into one line
/// per group that counts them and names as many as fit, so the output keeps its size at any number of memories
/// and every memory is still reachable by name. Items stream through: only the kept lines and a few names per
/// group are held. A budget too small even for the counts gives one total count line, or nothing. An item with an
/// empty name marks that its group goes on beyond what was read: its count line then reads `+N+ more`.
pub fn fit<T>(items: impl IntoIterator<Item = (String, String, T)>, max: usize, line: impl Fn(&str, &str, T) -> String) -> Vec<String> { fit_named(items, max, line).0 }

/// `fit`, also returning the names its lines show, kept or folded.
pub fn fit_named<T>(items: impl IntoIterator<Item = (String, String, T)>, max: usize, line: impl Fn(&str, &str, T) -> String) -> (Vec<String>, Vec<String>) {
    fit_items(items, max, line)
}

fn fit_items<T, S: std::ops::Deref<Target = str> + Eq + Default>(items: impl IntoIterator<Item = (S, S, T)>, max: usize, line: impl Fn(&str, &str, T) -> String) -> (Vec<String>, Vec<S>) {
    const NAMES: usize = 320;
    #[derive(Default)]
    struct Fold<S> { group: S, count: usize, names: Vec<S>, bytes: usize, more: bool }
    let reserve = (max / 4).min(240);
    let (mut kept, mut used): (Vec<(S, S, String)>, usize) = (Vec::new(), 0);
    let mut folded: Vec<Fold<S>> = Vec::new();
    fn group<S: Eq + Default>(folded: &mut Vec<Fold<S>>, g: S) -> &mut Fold<S> {
        let i = folded.iter().rposition(|f| f.group == g).unwrap_or_else(|| {
            folded.push(Fold { group: g, ..Default::default() });
            folded.len() - 1
        });
        &mut folded[i]
    }
    for (g, name, data) in items {
        if folded.is_empty() && !name.is_empty() {
            let l = line(&g, &name, data);
            if used + l.len() + 1 + reserve <= max { used += l.len() + 1; kept.push((g, name, l)); continue }
        }
        let f = group(&mut folded, g);
        if name.is_empty() { f.more = true; continue }
        f.count += 1;
        if f.bytes < NAMES {
            f.bytes += name.len() + 1;
            f.names.push(name);
        }
    }
    let count_bytes = |f: &Fold<S>| "+0 more :\n".len() + f.group.len() + usize::from(f.more) + f.count.max(1).ilog10() as usize;
    let mut need = folded.iter().map(count_bytes).sum::<usize>();
    // Give back kept lines until the count lines fit.
    while used + need > max {
        let Some((g, n, l)) = kept.pop() else {
            let all = format!("+{}{} more", folded.iter().map(|f| f.count).sum::<usize>(), if folded.iter().any(|f| f.more) { "+" } else { "" });
            return (if all.len() < max { vec![all] } else { Vec::new() }, Vec::new());
        };
        used -= l.len() + 1;
        let f = group(&mut folded, g);
        if f.count != 0 || f.more { need -= count_bytes(f) }
        f.count += 1;
        f.names.insert(0, n);
        need += count_bytes(f);
    }
    // Share what is left between the count lines for names.
    let mut spare = max - used - need;
    let (mut out, mut names): (Vec<_>, Vec<_>) = kept.into_iter().map(|(_, name, line)| (line, name)).unzip();
    let left = folded.len();
    for (i, f) in folded.into_iter().enumerate() {
        let mut l = format!("+{}{} more {}:", f.count, if f.more { "+" } else { "" }, &*f.group);
        let start = l.len();
        let room = start + (spare / (left - i)).min(NAMES);
        let mut shown = 0;
        for n in f.names {
            if l.len() + 1 + n.len() + if shown + 1 < f.count { 4 } else { 0 } > room { break }
            l.push(' ');
            l.push_str(&n);
            names.push(n);
            shown += 1;
        }
        if (shown < f.count || f.more) && l.len() + 4 <= room { l.push_str(" …") }
        spare -= l.len() - start;
        out.push(l);
    }
    (out, names)
}

/// Create a directory as private only when this call creates it.
/// The folder holding `path`: "." for a bare file name, which has an empty parent.
fn folder(path: &Path) -> &Path { path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")) }

fn private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private(path: &Path, data: &[u8], durable: bool) -> Result<()> {
    write_private_with(path, durable, |f| Ok(f.write_all(data)?))
}

/// Write a private file atomically: a freshly created, unpredictable temp file (mode 0600, never an existing
/// path or symlink), then a rename over the target. `durable` files (the anchor) are synced, file and folder;
/// derived files such as exports are not, since the store rebuilds them and each sync costs milliseconds.
fn write_private_with(path: &Path, durable: bool, write: impl FnOnce(&mut fs::File) -> Result<()>) -> Result<()> {
    let mut nonce = [0u8; 8];
    fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let tmp = path.with_file_name(format!(".{}.{}", path.file_name().unwrap_or_default().to_string_lossy(), hex(&nonce)));
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    let placed = write(&mut f).and_then(|()| {
        if durable { f.sync_all()? }
        Ok(fs::rename(&tmp, path)?)
    });
    if placed.is_err() { let _ = fs::remove_file(&tmp); }
    placed?;
    // The rename lives in the directory, so sync it too, or a power cut can bring back the old file.
    if durable { fs::File::open(folder(path))?.sync_all()?; }
    Ok(())
}

/// An update whose text equals a version the store already has, such as an older export a crash brought back.
#[derive(Debug)]
pub struct Identical(i64);
impl std::fmt::Display for Identical {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "an identical memory {} already exists", hex_id(self.0)) }
}
impl std::error::Error for Identical {}

/// The head of an empty chain, as the anchor records it before the first event.
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Read the anchor: None only when it has never been written.
fn read_anchor(path: &Path) -> Result<Option<(i64, String)>> {
    match fs::read_to_string(path) {
        Ok(t) => {
            let (seq, head) = t.trim().split_once(' ').context("malformed anchor")?;
            Ok(Some((seq.parse()?, head.to_string())))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Store {
    pub fn open() -> Result<Self> { Self::open_at(db_path()) }

    pub fn open_at(path: PathBuf) -> Result<Self> {
        private_dir(folder(&path))?;
        if !path.exists() {
            match fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        let conn = Connection::open(&path)?;
        let canonical_path = fs::canonicalize(conn.path().filter(|s| !s.is_empty()).map(Path::new).unwrap_or(&path))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        // Turning a new file into WAL needs it to itself, and SQLite answers busy at once instead of waiting, so wait
        // here (within the same 10 s) while other processes open the same new store.
        let started = std::time::Instant::now();
        while let Err(e) = conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY;") {
            let busy = e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy);
            if !busy || started.elapsed() > std::time::Duration::from_secs(10) { return Err(e.into()) }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        // Version, tables and the legacy column from one snapshot, so a store another process is creating right now
        // reads as either empty or complete.
        conn.execute_batch("BEGIN")?;
        let read = (|| -> rusqlite::Result<(i64, i64, bool)> {
            Ok((conn.query_row("PRAGMA user_version", [], |r| r.get(0))?, conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?,
                conn.query_row("SELECT 1 FROM pragma_table_info('events') WHERE name='prev'", [], |_| Ok(())).optional()?.is_some()))
        })();
        conn.execute_batch("COMMIT")?;
        let (version, tables, legacy) = read?;
        match (version, tables) {
            (VERSION, _) => {}
            // Several processes can open a new store at once: the first to hold the write lock creates the schema,
            // the rest find it there and open again.
            (0, 0) => {
                conn.execute_batch("BEGIN IMMEDIATE")?;
                if conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get::<_, i64>(0))? > 0 {
                    conn.execute_batch("COMMIT")?;
                    drop(conn);
                    return Self::open_at(path);
                }
                conn.execute_batch(&format!("{REPLAY_SCHEMA} {SCHEMA} PRAGMA user_version={VERSION}; COMMIT;"))?
            }
            // Version 5 keeps every column the brief, exports and fact lists read in the facts index, ordered by kind then
            // time, so they read one compact index instead of rows scattered among the events.
            (3 | 4, _) => conn.execute_batch("BEGIN IMMEDIATE; DROP INDEX IF EXISTS memories_facts;
                CREATE INDEX memories_facts ON memories(kind, seq, name, title, tags, valid_from, valid_to) WHERE valid_to IS NULL AND kind != 'event'; PRAGMA user_version=5; COMMIT;")?,
            (0, _) if legacy => {
                drop(conn);
                migrate_v1(&path)?;
                return Self::open_at(path);
            }
            (v, _) => bail!("{}: unsupported schema version {v}", path.display()),
        }
        // Meaning-search vectors: a cache outside the signed log, rebuilt from current memories.
        conn.execute_batch("CREATE TABLE IF NOT EXISTS vectors(id INTEGER PRIMARY KEY, v BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS vector_state(k TEXT PRIMARY KEY, v INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS queue_receipts(hash BLOB PRIMARY KEY, seq INTEGER NOT NULL) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS queue_receipts_seq ON queue_receipts(seq);")?;
        Ok(Store { conn, canonical_path, path, key_path: key_path(), embedder: None, exhausted: None, scopes: None, warm: false })
    }

    /// Open an existing store for reading only: nothing is created, migrated or written, and a store at another
    /// schema version is refused. For tools that only look, such as the viewer.
    pub fn open_read(path: PathBuf) -> Result<Self> {
        let canonical_path = fs::canonicalize(&path).with_context(|| format!("no store at {}", path.display()))?;
        let conn = Connection::open_with_flags(&canonical_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .with_context(|| format!("no store at {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(version == VERSION, "{}: schema version {version}, this build reads {VERSION}; {}", path.display(),
            if version < VERSION { "run any mememory command once to upgrade it" } else { "use a build as new as the store" });
        Ok(Store { conn, canonical_path, path, key_path: key_path(), embedder: None, exhausted: None, scopes: None, warm: false })
    }

    /// The signing key. Created atomically on first use of an empty log; never regenerated for an existing one.
    fn key(&self) -> Result<Vec<u8>> {
        let valid = |t: &str| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit());
        let read = || -> Result<Option<String>> {
            match fs::read_to_string(&self.key_path) {
                Ok(t) => Ok(Some(t.trim().to_string())),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        };
        if let Some(t) = read()? && valid(&t) { return Ok(t.into_bytes()) }
        // Creating or repairing the key is serialized on a lock in the key's folder (stores can share a key),
        // and everything is read again under it, so a key another process just published is used, not refused.
        private_dir(folder(&self.key_path))?;
        // The lock is the key's folder itself: every spelling of the key's name (a folder can ignore case) takes the
        // same one, and no file is made that a key could be named after.
        let dir = folder(&self.key_path);
        let lock = fs::File::open(dir).with_context(|| format!("could not open {}", dir.display()))?;
        lock.lock()?;
        let events: i64 = self.conn.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        let mut random = fs::File::open("/dev/urandom")?;
        match read()? {
            Some(t) if valid(&t) => return Ok(t.into_bytes()),
            // A key cut short by a crash of an earlier build while it was being created: nothing was signed with it.
            Some(_) => {
                ensure!(events == 0, "{} is not a 64 hex digit key", self.key_path.display());
                let mut nonce = [0u8; 8];
                random.read_exact(&mut nonce)?;
                fs::rename(&self.key_path, self.key_path.with_file_name(format!(".key.broken.{}", hex(&nonce))))?;
            }
            None => {
                match fs::symlink_metadata(&self.key_path) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Ok(_) => bail!("{} exists but cannot be read as a key (a dangling link?)", self.key_path.display()),
                    Err(e) => return Err(anyhow::Error::from(e).context(format!("could not check {}", self.key_path.display()))),
                }
                ensure!(events == 0, "signing key {} is missing for a log with {events} events", self.key_path.display());
            }
        }
        // Written and synced under a private name, then put in place: the key appears whole or not at all. A link
        // never replaces anything; only where the filesystem has no hard links does a rename put it in place, which
        // is safe here because the path was just seen empty under the lock every key creator takes.
        let (mut raw, mut nonce) = ([0u8; 32], [0u8; 8]);
        random.read_exact(&mut raw)?;
        random.read_exact(&mut nonce)?;
        let tmp = self.key_path.with_file_name(format!(".key.{}", hex(&nonce)));
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(hex(&raw).as_bytes())?;
        f.sync_all()?;
        let placed = match fs::hard_link(&tmp, &self.key_path) {
            Ok(()) => fs::remove_file(&tmp).map_err(Into::into),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Err(anyhow::anyhow!("{} exists but cannot be read as a key (a dangling link?)", self.key_path.display()))
            }
            Err(e) if e.kind() == ErrorKind::Unsupported || matches!(e.raw_os_error(), Some(1 | 95)) =>
                fs::rename(&tmp, &self.key_path).with_context(|| format!("could not put the signing key at {}", self.key_path.display())),
            Err(e) => Err(anyhow::Error::from(e).context(format!("could not put the signing key at {}", self.key_path.display()))),
        };
        if placed.is_err() { let _ = fs::remove_file(&tmp); }
        placed?;
        fs::File::open(folder(&self.key_path))?.sync_all()?;
        match read()? {
            Some(t) if valid(&t) => Ok(t.into_bytes()),
            _ => bail!("the signing key at {} could not be read back", self.key_path.display()),
        }
    }

    /// The latest (seq, head) is also kept outside the database, so swapping the
    /// file for an older copy is detected.
    fn anchor_path(&self) -> PathBuf {
        self.key_path.with_file_name(format!("anchor-{}", hex(&Sha256::digest(self.canonical_path.to_string_lossy().as_bytes())[..6])))
    }

    /// Run `plan` under the write lock; when it returns an event, sign, append and apply it.
    /// A file lock spans commit and anchor publication, so anchors are written in order, and
    /// a database older than the anchor (restored from a copy) refuses further writes.
    fn commit(&mut self, actor: &str, plan: impl FnOnce(&Connection) -> Result<Option<(&'static str, Value)>>) -> Result<Option<i64>> {
        ensure!(valid_word(actor), "actor names use letters, digits, dot, dash or underscore");
        let key = self.key()?;
        let anchor = self.anchor_path();
        let lock = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(anchor.with_extension("lock"))?;
        lock.lock()?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (last, cur): (i64, Option<Vec<u8>>) = tx.query_row("SELECT (SELECT coalesce(max(seq), 0) FROM events), (SELECT v FROM meta WHERE k='head')", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let found = read_anchor(&anchor)?;
        // A store with events and no anchor at its path was moved or renamed; this write records where it is now.
        let moved = found.is_none() && last > 0;
        match found {
            Some((seq, head)) => ensure!(last > seq || (last == seq && (cur.is_some_and(|c| hex(&c) == head) || (seq == 0 && head == GENESIS))), "the log is older than the last write recorded outside it (rolled back or truncated); run `mememory verify`"),
            // Before the first event, publish the empty chain, so a process that ends between the first commit
            // and its anchor leaves a store that still verifies.
            None if last == 0 => write_private(&anchor, format!("0 {GENESIS}\n").as_bytes(), true)?,
            None => {}
        }
        let drained = Self::drain_into(&tx, &key, last, &self.path, &self.canonical_path)?;
        let signed = if let Some((op, body)) = plan(&tx)? {
            let at = now();
            let (s, head) = append(&tx, &key, actor, op, &body, at, &mut None)?;
            apply(&tx, s, at, op, &body, true)?;
            Some((s, head))
        } else { None };
        let last = match signed {
            None if !drained.is_empty() || moved => Some(tx.query_row("SELECT max(seq), (SELECT v FROM meta WHERE k='head') FROM events",
                [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, [u8; 32]>(1)?)))?),
            _ => signed,
        };
        tx.commit()?;
        if let Some((s, head)) = last { write_private(&anchor, format!("{s} {}\n", hex(&head)).as_bytes(), true)?; }
        for file in drained { let _ = fs::remove_file(file); }
        Ok(signed.map(|(seq, _)| seq))
    }

    /// Where auto logged events wait to be signed: one small file each, in a folder named after the whole
    /// database file name, so `notes.db` and `notes.sqlite` never share a queue.
    fn queue_dir(db: &Path) -> PathBuf { let mut p = db.as_os_str().to_owned(); p.push(".spool"); PathBuf::from(p) }

    /// Queue an auto logged event without signing or syncing it, so a hook returns at once. It is signed,
    /// with its time kept, in the same transaction as the next write or session start. A file is
    /// written under a dot name and renamed, so a reader never sees half of it.
    pub fn spool(&self, actor: &str, f: Fields) -> Result<()> {
        ensure!(valid_word(actor), "actor names use letters, digits, dot, dash or underscore");
        let rec = record(&self.conn, f)?;
        let dir = Self::queue_dir(&self.canonical_path);
        // A queue reached through a link could be another store's; the caller writes directly instead.
        ensure!(fs::symlink_metadata(&dir).map_or(true, |m| m.is_dir()), "{} is not a queue folder", dir.display());
        private_dir(&dir)?;
        let mut nonce = [0u8; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let name = format!("{:020}-{}", SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(), hex(&nonce));
        let tmp = dir.join(format!(".{name}"));
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?.write_all(json!({"actor": actor, "at": now(), "rec": rec}).to_string().as_bytes())?;
        fs::rename(tmp, dir.join(name))?;
        Ok(())
    }

    /// Sign every queued event now (session start does this, so the log is current for the session).
    pub fn drain(&mut self, actor: &str) -> Result<()> { self.commit(actor, |_| Ok(None)).map(|_| ()) }

    /// Append the queued events in time order. Skip a signed event left in the queue after a crash.
    /// Return the files to remove after commit.
    fn drain_into(tx: &Connection, key: &[u8], before: i64, path: &Path, canonical: &Path) -> Result<Vec<PathBuf>> {
        let mut seen = None;
        let mut files = Vec::new();
        for db in std::iter::once(path).chain((path != canonical).then_some(canonical)) {
            let dir = Self::queue_dir(db);
            // Only a real folder is a queue: not a link, which could lead to another store's queue, nor a file.
            // One that cannot be read waits for a later write rather than blocking this one.
            if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) { continue }
            let Ok(dir) = fs::canonicalize(dir) else { continue };
            if seen.as_ref() == Some(&dir) { continue }
            let Ok(entries) = fs::read_dir(&dir) else { continue };
            for entry in entries.flatten() {
                let name = entry.file_name();
                // Other files someone keeps in the folder are left alone.
                if let Some(digits) = queued_name(name.as_bytes()) { files.push((digits, name, entry.path())); }
            }
            seen = Some(dir);
        }
        files.sort_unstable();
        let mut out = Vec::new();
        let mut compressor = None;
        for (_, name, file) in files {
            // A file that cannot be read now waits in place for a later drain.
            let Ok(bytes) = fs::read(&file) else { continue };
            // A receipt names the file and its content, and stays valid when the store and its queue move.
            let mut h = Sha256::new();
            h.update(name.as_bytes());
            h.update([0]);
            h.update(&bytes);
            let receipt = &h.finalize()[..16];
            if tx.prepare_cached("SELECT 1 FROM queue_receipts WHERE hash=?1")?.exists([receipt])? {
                out.push(file);
                continue;
            }
            // Quarantine malformed events and credentials missed by older writers.
            let parsed = serde_json::from_slice::<Value>(&bytes).ok()
                .filter(|v| v["rec"]["kind"] == "event" && v["actor"].as_str().is_some_and(valid_word)
                    && v["rec"]["id"].is_i64() && v["at"].is_i64() && !queued_secret(&v["rec"]));
            let Some(mut v) = parsed else {
                if fs::hard_link(&file, file.with_file_name(format!(".bad-{}", name.to_string_lossy()))).is_ok() { let _ = fs::remove_file(&file); }
                continue;
            };
            let mut rec = v["rec"].take();
            let actor = v["actor"].as_str().unwrap();
            let at = v["at"].as_i64().unwrap();
            // A build without receipts may have signed the file and left it behind.
            let seq = match signed_by_older_build(tx, &rec, actor, at, before)? {
                Some(seq) => seq,
                None => {
                    assign_id(tx, &mut rec, false)?;
                    let (seq, _) = append(tx, key, actor, "add", &rec, at, &mut compressor)?;
                    apply(tx, seq, at, "add", &rec, true)?;
                    seq
                }
            };
            tx.prepare_cached("INSERT INTO queue_receipts(hash, seq) VALUES (?1, ?2)")?.execute(params![receipt, seq])?;
            out.push(file);
        }
        Ok(out)
    }

    pub fn add(&mut self, actor: &str, f: Fields) -> Result<(i64, bool)> {
        let mut id = 0;
        let seq = self.commit(actor, |tx| {
            let mut rec = record(tx, f)?;
            let (assigned, exists) = assign_id(tx, &mut rec, true)?;
            id = assigned;
            if exists { return Ok(None) }
            Ok(Some(("add", rec)))
        })?;
        Ok((id, seq.is_some()))
    }

    pub fn update(&mut self, actor: &str, target: &str, f: Fields) -> Result<i64> {
        let mut id = 0;
        let meta = f.name.is_some() || f.source.is_some() || !f.tags.is_empty() || !f.links.is_empty() || f.valid_from.is_some();
        self.commit(actor, |tx| {
            let old = resolve(tx, target)?;
            let (kind, name, title, tags, _, seq): (String, Option<String>, String, String, i64, i64) = tx.query_row(
                "SELECT kind, name, title, tags, valid_from, seq FROM memories WHERE id=?1 AND valid_to IS NULL", [old],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).optional()?.context("only a current memory can be updated")?;
            let prev = memory_record(tx, old, seq)?;
            let mut all_tags: Vec<String> = tags.split(' ').filter(|t| !t.is_empty()).map(str::to_string).collect();
            all_tags.extend(f.tags.iter().cloned());
            let mut rec = record(tx, Fields {
                kind: f.kind.or(Some(kind)), name: f.name.or(name), title: f.title.or(Some(title)),
                body: f.body.or_else(|| prev["body"].as_str().map(str::to_string)),
                source: f.source.or_else(|| prev["source"].as_str().map(str::to_string)),
                tags: all_tags, links: f.links, valid_from: f.valid_from,
            })?;
            let (assigned, exists) = assign_id(tx, &mut rec, true)?;
            id = assigned;
            if id == old {
                ensure!(!meta, "title, body and kind are unchanged; a new version needs one of them to change (tags: `mem tag`, links: `mem link`)");
                return Ok(None);
            }
            if exists { return Err(Identical(id).into()) }
            Ok(Some(("supersede", json!({"old": old, "new": rec}))))
        })?;
        Ok(id)
    }

    pub fn retire(&mut self, actor: &str, target: &str, reason: &str) -> Result<i64> {
        ensure!(!reason.trim().is_empty(), "a reason is required");
        ensure!(!looks_secret(reason), "refusing to store text that looks like a secret");
        let mut id = 0;
        self.commit(actor, |tx| { id = resolve(tx, target)?; Ok(Some(("retire", json!({"id": id, "reason": reason})))) })?;
        Ok(id)
    }

    pub fn link(&mut self, actor: &str, src: &str, rel: &str, dst: &str, remove: bool) -> Result<()> {
        ensure!(valid_word(rel), "link names use letters, digits, dot, dash or underscore");
        self.commit(actor, |tx| Ok(Some((if remove { "unlink" } else { "link" }, json!({"src": resolve(tx, src)?, "rel": rel, "dst": resolve(tx, dst)?})))))?;
        Ok(())
    }

    pub fn tag(&mut self, actor: &str, target: &str, tag: &str) -> Result<()> {
        ensure!(valid_word(tag), "tags use letters, digits, dot, dash or underscore");
        self.commit(actor, |tx| Ok(Some(("tag", json!({"id": resolve(tx, target)?, "tag": tag})))))?;
        Ok(())
    }

    pub fn resolve(&self, s: &str) -> Result<i64> { resolve(&self.conn, s) }

    /// Search current memories by meaning and keywords together (reciprocal rank fusion).
    /// History searches, event searches and a missing model use keywords alone, so search always answers.
    pub fn search(&mut self, query: &str, kind: Option<&str>, tag: Option<&str>, as_of: Option<&str>, all: bool, limit: usize) -> Result<Vec<Hit>> {
        self.search_history(query, kind, tag, History { as_of, all, ..Default::default() }, limit)
    }

    pub fn search_history(&mut self, query: &str, kind: Option<&str>, tag: Option<&str>, history: History<'_>, limit: usize) -> Result<Vec<Hit>> {
        let query = query.trim();
        let meaning = limit > 0 && !query.is_empty() && !history.dated() && kind != Some("event") && !flag("MEM_NO_VECTORS");
        ensure!(history.offset == 0 || query.is_empty() || history.dated() || kind == Some("event"),
            "use offset for a listing, events, a date search or all versions");
        // A single exact name needs only the current name index.
        if limit == 1 && kind != Some("event") && !history.dated() && history.offset == 0 && !query.is_empty() && query.len() <= 64
            && !query.contains(char::is_whitespace) {
            let mut stmt = self.conn.prepare_cached("SELECT id, name, kind, title, tags, valid_to, valid_from FROM memories WHERE name = ? AND valid_to IS NULL")?;
            if let Some(h) = stmt.query_row([query], read_hit).optional()?
                && kind.map_or(h.kind != "event", |k| k == h.kind)
                && tag.is_none_or(|t| h.tags.split(' ').any(|x| x == t))
                && self.scopes.as_deref().is_none_or(|s| in_scope(&h.tags, s)) { return Ok(vec![h]) }
        }
        if !meaning || self.embedder().is_none() {
            return self.keyword_history(query, kind, tag, history, limit);
        }
        let keyword = self.keyword_history(query, kind, tag, history, limit.max(20))?;
        let Ok(q) = self.sync_vectors(false, QUICK_EMBED).and_then(|_| self.embedder().context("model unloaded")?.query(query)) else {
            return Ok(keyword.into_iter().take(limit).collect());
        };
        let mut eligible = self.nearest(&q, kind, tag, 20, f32::MIN)?;
        // A meaning match far below the best one is noise that would crowd out a strong keyword match.
        let floor = eligible.first().map_or(f32::MIN, |best| best.1 - semantic::MEANING_SPREAD);
        eligible.retain(|candidate| candidate.1 >= floor);
        let mut fused: std::collections::HashMap<i64, (f64, Hit)> = std::collections::HashMap::new();
        for (rank, h) in keyword.into_iter().enumerate() { fused.entry(h.id).or_insert((0.0, h)).0 += semantic::KEYWORD_WEIGHT / (61.0 + rank as f64) }
        for (rank, (h, _)) in eligible.into_iter().take(20).enumerate() { fused.entry(h.id).or_insert((0.0, h)).0 += 1.0 / (61.0 + rank as f64) }
        let mut out: Vec<(f64, Hit)> = fused.into_values().collect();
        out.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.id.cmp(&b.1.id)));
        Ok(out.into_iter().take(limit).map(|x| x.1).collect())
    }

    fn embedder(&mut self) -> Option<&mut semantic::Embedder> {
        if self.embedder.is_none() {
            let mut e = semantic::Embedder::load(false).ok().flatten();
            if self.warm && let Some(e) = e.as_mut() { e.widen() }
            self.embedder = Some(e);
        }
        self.embedder.as_mut().and_then(Option::as_mut)
    }

    // Keep the head statement on its row until the related reads finish. SQLite holds the same
    // read snapshot for that whole interval, even if another connection commits in WAL mode.
    fn with_head<T>(&self, read: impl FnOnce(i64) -> Result<T>) -> Result<T> {
        self.conn.query_row_and_then("SELECT coalesce(max(seq), 0) FROM events", [], |r| read(r.get(0)?))
    }

    pub fn max_seq(&self) -> Result<i64> { self.with_head(Ok) }

    /// Return the checkpoint and the changes it covers, with one extra fact to signal overflow.
    pub fn prompt_changes(&self, last: i64) -> Result<(i64, Vec<Fact>, Vec<String>)> {
        self.with_head(|seq| {
            if seq == last { return Ok((seq, Vec::new(), Vec::new())) }
            let changed = self.facts(&[], last, 11, |f| self.scopes.as_deref().is_none_or(|s| in_scope(&f.tags, s)))?;
            Ok((seq, changed, self.retired_since(last)?))
        })
    }

    /// Current memories other than events written after event `since`, newest first: only `kinds` when given,
    /// and at most `limit` of those `keep` accepts. Rows stream until then, so memories `keep` turns away, such
    /// as newer ones from other projects, never push out one it wants.
    pub fn facts(&self, kinds: &[&str], since: i64, limit: usize, keep: impl Fn(&Fact) -> bool) -> Result<Vec<Fact>> {
        let mut stmt;
        let rows = if since == 0 && kinds == SESSION_KINDS {
            // Merge ordered ranges of the facts index. The last three keep the padded string
            // match for any older records whose kind contains spaces.
            stmt = self.conn.prepare_cached("WITH facts AS NOT MATERIALIZED (
                SELECT id, name, kind, title, tags, seq FROM memories WHERE valid_to IS NULL AND kind != 'event' AND seq > 0)
                SELECT * FROM facts WHERE kind = ?1
                UNION ALL SELECT * FROM facts WHERE kind = ?2
                UNION ALL SELECT * FROM facts WHERE kind = ?3
                UNION ALL SELECT * FROM facts WHERE kind = ?1 || ' ' || ?2
                UNION ALL SELECT * FROM facts WHERE kind = ?2 || ' ' || ?3
                UNION ALL SELECT * FROM facts WHERE kind = ?1 || ' ' || ?2 || ' ' || ?3
                ORDER BY seq DESC")?;
            stmt.query(SESSION_KINDS)?
        } else {
            let kinds = format!(" {} ", kinds.join(" "));
            // Use the smaller facts index for a full read and the sequence index for a delta.
            let order = if since == 0 { "+seq" } else { "seq" };
            stmt = self.conn.prepare_cached(&format!("SELECT id, name, kind, title, tags, seq FROM memories WHERE valid_to IS NULL AND kind != 'event' AND {order} > ?1
                AND (?2 = '  ' OR instr(?2, ' ' || kind || ' ') > 0) ORDER BY {order} DESC"))?;
            stmt.query(params![since, kinds])?
        };
        Ok(rows.mapped(|r| Ok(Fact { id: r.get(0)?, name: r.get(1)?, kind: r.get(2)?, title: r.get(3)?, tags: r.get(4)?, seq: r.get(5)? }))
            .filter(|f| f.as_ref().map_or(true, &keep)).take(limit).collect::<rusqlite::Result<_>>()?)
    }

    /// The current memories closest in meaning to the query vector `q`, best first: at most `k`, each scoring at
    /// least `min`, within the store's scope. Vectors stream through a bounded buffer, so memory stays flat.
    fn nearest(&mut self, q: &[f32], kind: Option<&str>, tag: Option<&str>, k: usize, min: f32) -> Result<Vec<(Hit, f32)>> {
        let score = semantic::cosine_scorer(q);
        let mut probe = None;
        let file = if self.warm && let Some(kind) = kind {
            let _snapshot = self.conn.unchecked_transaction()?;
            let file = self.vec_open()?;
            if let Some((f, n)) = &file && *n > 4096 && k <= 20
                && let Ok(Some(key)) = self.kind_probe(f, q, kind, tag, k, min) {
                probe = Some(key);
                // The kind index can miss entries. Reuse only scores and ids from the
                // full search and read the current memories again by primary key.
                if let Some(cached) = &self.exhausted && cached.key == key {
                    if let Ok(hits) = self.passing(cached.scores.clone(), Some(kind), tag, k)
                        && hits.len() == cached.scores.len() { return Ok(hits) }
                    self.exhausted = None;
                }
            }
            file
        } else { self.vec_open()? };
        // First the vectors alone, read in file order with no lookups, keeping the best `pool` by meaning. When at
        // least `k` of them pass the checks, they are exactly the best `k` that pass: anything outside the pool
        // scores lower. Otherwise the pool grows once, then the scan joins every memory as before.
        let mut pool = (4 * k + 64).max(512);
        for _ in 0..2 {
            // Each worker keeps its best pool and counts all qualifying rows to detect truncation.
            // A read error falls back to the table.
            let dense = file.as_ref().and_then(|(f, n)| {
                let threads = std::thread::available_parallelism().map_or(1, |t| t.get()).min(n / 4096 + 1);
                let per = n.div_ceil(threads).max(1);
                std::thread::scope(|s| {
                    let hs: Vec<_> = (0..threads).map(|p| s.spawn(move || -> std::io::Result<(Vec<(f32, i64)>, usize)> {
                        use std::os::unix::fs::FileExt;
                        let batch = 2048.min(*n);
                        let (mut best, mut seen, mut buf) = (Vec::new(), 0, vec![0u8; batch * VEC_REC]);
                        let (mut at, end) = (p * per, ((p + 1) * per).min(*n));
                        while at < end {
                            let len = (end - at).min(batch);
                            let chunk = &mut buf[..len * VEC_REC];
                            f.read_exact_at(chunk, (VEC_HEAD + at * VEC_REC) as u64)?;
                            at += len;
                            for (id, v) in chunk.as_chunks::<VEC_REC>().0.iter().filter_map(|rec| rec.split_first_chunk::<8>()) {
                                let sc = score(v);
                                if sc >= min { seen += 1; best.push((sc, i64::from_le_bytes(*id))); if best.len() >= 2 * pool { top(&mut best, pool) } }
                            }
                        }
                        top(&mut best, pool);
                        Ok((best, seen))
                    })).collect();
                    hs.into_iter().map(|h| h.join().ok().and_then(Result::ok)).collect::<Option<Vec<_>>>()
                })
            });
            let (mut best, seen) = match dense {
                Some(parts) => parts.into_iter().fold((Vec::new(), 0), |(mut b, s), (part, n)| { b.extend(part); (b, s + n) }),
                None => {
                    probe = None;
                    let (mut best, mut seen) = (Vec::new(), 0);
                    let mut stmt = self.conn.prepare_cached("SELECT id, v FROM vectors")?;
                    let mut rows = stmt.query([])?;
                    while let Some(r) = rows.next()? {
                        let sc = score(r.get_ref(1)?.as_blob()?);
                        if sc >= min { seen += 1; best.push((sc, r.get(0)?)); if best.len() >= 2 * pool { top(&mut best, pool) } }
                    }
                    (best, seen)
                }
            };
            let full = seen <= pool;
            top(&mut best, pool);
            let hits = self.passing(best, kind, tag, k)?;
            if hits.len() >= k || full { return Ok(hits) }
            pool *= 8;
        }
        let mut best: Vec<(f32, i64)> = Vec::new();
        {
            // CROSS JOIN reads the vectors in file order and looks each memory up by id: 4x faster than the reverse.
            let mut stmt = self.conn.prepare_cached("SELECT v.id, v.v, m.tags FROM vectors v CROSS JOIN memories m ON m.id = v.id
                WHERE m.valid_to IS NULL AND m.kind != 'event' AND (?1 IS NULL OR m.kind = ?1) AND (?2 IS NULL OR instr(' ' || m.tags || ' ', ?2) > 0)")?;
            let mut rows = stmt.query(params![kind, tag.map(|t| format!(" {t} "))])?;
            while let Some(r) = rows.next()? {
                let tags = r.get_ref(2)?.as_str()?;
                if self.scopes.as_deref().is_some_and(|s| !in_scope(tags, s)) { continue }
                let s = score(r.get_ref(1)?.as_blob()?);
                if s >= min { best.push((s, r.get(0)?)); if best.len() >= 4 * k + 64 { top(&mut best, k) } }
            }
        }
        let hits = self.passing(best, kind, tag, k)?;
        self.exhausted = probe.map(|key| ExhaustedSearch {
            key,
            scores: hits.iter().map(|(h, s)| (*s, h.id)).collect(),
        });
        Ok(hits)
    }

    // Even unrelated rows can fail to decode in passing. Skip the scans only after
    // the same search exhausted them successfully on unchanged inputs.
    fn kind_probe(&self, file: &fs::File, q: &[f32], kind: &str, tag: Option<&str>, k: usize, min: f32) -> Result<Option<[u8; 32]>> {
        // Probe before filtering so even a missing tag costs at most 21 index entries.
        if self.conn.prepare_cached("SELECT 1 FROM memories WHERE valid_to IS NULL AND kind != 'event' AND kind = ?1 LIMIT 1 OFFSET 20")?.exists([kind])? {
            return Ok(None)
        }
        // data_version tracks other connections, total_changes tracks our own.
        let version: i64 = self.conn.prepare_cached("PRAGMA data_version")?.query_row([], |r| r.get(0))?;
        let mut hash = Sha256::new();
        for x in q { hash.update(x.to_le_bytes()) }
        serde_json::to_writer(&mut hash, &(kind, tag, &self.scopes, k, min.to_bits(), version, self.conn.total_changes(), stamp(&file.metadata()?)))?;
        Ok(Some(hash.finalize().into()))
    }

    /// The candidates, best first, that are current, of `kind`, carry `tag` and are in scope; at most `k`.
    fn passing(&self, mut best: Vec<(f32, i64)>, kind: Option<&str>, tag: Option<&str>, k: usize) -> Result<Vec<(Hit, f32)>> {
        best.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut stmt = self.conn.prepare_cached("SELECT id, name, kind, title, tags, valid_to, valid_from FROM memories WHERE id = ?1 AND valid_to IS NULL AND kind != 'event'")?;
        let mut hits = Vec::new();
        for (s, id) in best {
            if hits.len() == k { break }
            let mut rows = stmt.query([id])?;
            let Some(r) = rows.next()? else { continue };
            // Validate even rejected rows. Let read_hit report the original column error on bad text.
            let id = r.get(0)?;
            let hit = match (r.get_ref(1)?.as_str_or_null(), r.get_ref(2)?.as_str(), r.get_ref(3)?.as_str(), r.get_ref(4)?.as_str()) {
                (Ok(name), Ok(actual), Ok(title), Ok(tags)) => {
                    let valid_from = r.get(6)?;
                    if kind.is_some_and(|k| actual != k) || tag.is_some_and(|t| !tags.split(' ').any(|x| x == t))
                        || self.scopes.as_deref().is_some_and(|sc| !in_scope(tags, sc)) { continue }
                    Hit { id, name: name.map(str::to_owned), kind: actual.into(), title: title.into(), tags: tags.into(), valid_to: None, valid_from }
                }
                _ => read_hit(r)?,
            };
            hits.push((hit, s));
        }
        Ok(hits)
    }

    fn change_ids(&self, sql: &str, seq: i64, mut visit: impl FnMut(i64) -> Result<()>) -> Result<()> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let mut rows = stmt.query([seq])?;
        let mut result = Ok(());
        while let Some(row) = rows.next()? {
            let value = row.get_ref(0)?;
            let rusqlite::types::ValueRef::Blob(body) = value else {
                let name = row.as_ref().column_name(0)?;
                return Err(rusqlite::Error::InvalidColumnType(0, name.into(), value.data_type()).into())
            };
            // A row error takes precedence over an earlier decode or lookup error.
            result = result.and_then(|()| {
                let event: Value = serde_json::from_slice(&unpack(body)?)?;
                visit(event["id"].as_i64().unwrap_or(0))
            });
        }
        result
    }

    /// Ids of memories tagged after event `seq`.
    fn tagged_since(&self, seq: i64) -> Result<std::collections::HashSet<i64>> {
        let mut ids = std::collections::HashSet::new();
        self.change_ids("SELECT body FROM events WHERE seq > ?1 AND op = 'tag'", seq, |id| {
            ids.insert(id);
            Ok(())
        })?;
        Ok(ids)
    }

    /// Names (or titles) of memories in scope retired after event `seq`.
    pub fn retired_since(&self, seq: i64) -> Result<Vec<String>> {
        let mut names = Vec::new();
        let mut lookup = None;
        self.change_ids("SELECT body FROM events WHERE seq > ?1 AND op = 'retire' ORDER BY seq", seq, |id| {
            let stmt = match &mut lookup {
                Some(stmt) => stmt,
                None => lookup.insert(self.conn.prepare_cached("SELECT coalesce(name, title), tags FROM memories WHERE id=?1")?),
            };
            if let Some(row) = stmt.query([id])?.next()? {
                if let Some(scopes) = &self.scopes && !in_scope(row.get_ref(1)?.as_str()?, scopes) { return Ok(()) }
                names.push(row.get(0)?);
            } else {
                names.push(hex_id(id));
            }
            Ok(())
        })?;
        Ok(names)
    }

    /// Names that stopped being current after event `seq`: the old names of memories renamed or retired since.
    fn names_left_since(&self, seq: i64) -> Result<std::collections::HashSet<String>> {
        let mut out = std::collections::HashSet::new();
        let mut stmt = self.conn.prepare_cached("SELECT body FROM events WHERE seq > ?1 AND op IN ('supersede', 'retire')")?;
        let mut rows = stmt.query([seq])?;
        while let Some(r) = rows.next()? {
            let v: Value = serde_json::from_slice(&unpack(r.get_ref(0)?.as_blob()?)?)?;
            let Some(id) = v.get("old").or_else(|| v.get("id")).and_then(Value::as_i64) else { continue };
            let name: Option<String> = self.conn.prepare_cached("SELECT name FROM memories WHERE id=?1")?.query_row([id], |r| r.get(0)).optional()?.flatten();
            out.extend(name);
        }
        Ok(out)
    }

    /// Fast structural check of the database file, for routine health checks.
    pub fn quick_check(&self) -> Result<()> {
        let ok: String = self.conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        ensure!(ok == "ok", "sqlite quick_check: {ok}");
        Ok(())
    }

    /// Whether meaning search can run now (the model is installed and loads).
    pub fn meaning_ready(&mut self) -> bool { self.embedder().is_some() }


    /// The dense copy of the vectors that meaning search scans: a header (magic, then the generation it holds),
    /// then per memory its id and stored vector, one fixed size record each, in a file beside the database.
    /// Every change to the vectors table gives `gen` a new random value in `vector_state` in the same transaction, and the file is
    /// written before that transaction commits, so a file whose generation or length disagrees with the table
    /// (a crash, a writer that lost a race, an old copy) is stale: search then reads the table, and the next
    /// full sync rebuilds the file. Writers of the table and the file hold `<db>.vec.lock`.
    fn vec_path(&self) -> PathBuf { let mut p = self.path.clone().into_os_string(); p.push(".vec"); PathBuf::from(p) }

    fn vec_lock(&self) -> Result<fs::File> {
        let mut p = self.vec_path().into_os_string();
        p.push(".lock");
        let lock = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(p)?;
        lock.lock()?;
        Ok(lock)
    }

    /// Give the table a new random generation inside `tx` and return it. Random, not counted, so a file written
    /// for a transaction that never committed (a crash) matches a later generation only by a 1 in 2^64 chance.
    fn vec_bump(tx: &Connection) -> Result<i64> {
        Ok(tx.query_row("INSERT INTO vector_state(k, v) VALUES ('gen', random()) ON CONFLICT(k) DO UPDATE SET v = random() RETURNING v", [], |r| r.get(0))?)
    }

    fn vec_head(generation: i64) -> [u8; VEC_HEAD] {
        let mut h = [0u8; VEC_HEAD];
        h[..8].copy_from_slice(VEC_MAGIC);
        h[8..].copy_from_slice(&generation.to_le_bytes());
        h
    }

    /// Rewrite the dense file from the table. Call with the vector lock held.
    fn vec_rebuild(&mut self) -> Result<()> {
        let path = self.vec_path();
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let generation = Self::vec_bump(&tx)?;
        let mut rows = 0i64;
        write_private_with(&path, false, |file| {
            let mut buf = std::io::BufWriter::with_capacity(64 * 1024, file);
            buf.write_all(&Self::vec_head(generation))?;
            let mut stmt = tx.prepare("SELECT id, v FROM vectors")?;
            let mut q = stmt.query([])?;
            while let Some(r) = q.next()? {
                let v = r.get_ref(1)?.as_blob()?;
                if v.len() != VEC_REC - 8 { continue }
                buf.write_all(&r.get::<_, i64>(0)?.to_le_bytes())?;
                buf.write_all(v)?;
                rows += 1;
            }
            Ok(buf.flush()?)
        })?;
        tx.execute("INSERT INTO vector_state(k, v) VALUES ('rows', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v", [rows])?;
        tx.commit()?;
        Ok(())
    }

    /// The dense file and its record count when its generation and length match the table, else None.
    fn vec_open(&self) -> Result<Option<(fs::File, usize)>> {
        let (rows, generation): (Option<i64>, Option<i64>) = self.conn.prepare_cached(
            "SELECT (SELECT v FROM vector_state WHERE k = 'rows'), (SELECT v FROM vector_state WHERE k = 'gen')")?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let (Some(rows), Some(generation)) = (rows, generation) else { return Ok(None) };
        let Ok(mut f) = fs::File::open(self.vec_path()) else { return Ok(None) };
        let mut head = [0u8; VEC_HEAD];
        if f.read_exact(&mut head).is_err() || head != Self::vec_head(generation) || f.metadata()?.len() != (VEC_HEAD + rows as usize * VEC_REC) as u64 { return Ok(None) }
        Ok(Some((f, rows as usize)))
    }

    fn vec_fresh(&self) -> Result<bool> { Ok(self.vec_open()?.is_some()) }

    /// Whether current memories wait for a vector beyond what a quick sync embeds.
    pub fn vectors_pending(&self) -> Result<bool> {
        let done: i64 = self.conn.query_row("SELECT v FROM vector_state WHERE k = 'seq'", [], |r| r.get(0)).optional()?.unwrap_or(0);
        let stale_file = !self.vec_fresh()? && self.conn.query_row("SELECT 1 FROM vectors LIMIT 1", [], |_| Ok(())).optional()?.is_some();
        Ok(stale_file || self.conn.query_row("SELECT 1 FROM memories WHERE seq > ?1 AND valid_to IS NULL AND +kind != 'event' AND id NOT IN (SELECT id FROM vectors) LIMIT 1", [done], |_| Ok(())).optional()?.is_some())
    }

    /// Embed current memories that have no vector yet. Only memories written since the last sync are looked at,
    /// so a sync with nothing new costs one lookup at any size; `full` looks at every memory and also drops
    /// vectors of memories that ended, which search already ignores. Returns how many were embedded.
    /// Safe to call any time; it only touches the cache.
    pub fn sync_vectors(&mut self, full: bool, limit: usize) -> Result<usize> {
        if limit == 0 { return Ok(0) }
        let (done, head): (i64, i64) = if full {
            (0, self.max_seq()?)
        } else {
            self.conn.prepare_cached("SELECT coalesce((SELECT v FROM vector_state WHERE k = 'seq'), 0) AS v, coalesce(max(seq), 0) FROM events")?
                .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?
        };
        if done >= head { return Ok(0) }
        if full {
            // Vectors of memories that ended go, and vectors earlier versions stored as four byte floats take the
            // compact form in place; no model is needed.
            let _lock = self.vec_lock()?;
            let old: Vec<(i64, Vec<u8>)> = self.conn.prepare("SELECT id, v FROM vectors WHERE length(v) != 388")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM vectors WHERE id NOT IN (SELECT id FROM memories WHERE valid_to IS NULL AND kind != 'event')", [])?;
            for (id, v) in old { tx.execute("UPDATE vectors SET v = ?2 WHERE id = ?1", params![id, semantic::to_blob(&semantic::from_blob(&v))])?; }
            Self::vec_bump(&tx)?;
            tx.commit()?;
        }
        // `+kind` keeps SQLite on the seq index, so only the new part of the log is read.
        // Snapshot the work once. Validate titles before writing, but read them with each body from the
        // immutable event so only one batch of text stays in memory.
        let rows: Vec<(i64, i64)> = self.conn.prepare_cached(
            "SELECT id, title, seq FROM memories WHERE seq > ?1 AND valid_to IS NULL AND +kind != 'event' AND id NOT IN (SELECT id FROM vectors) ORDER BY seq LIMIT ?2")?
            .query_map(params![done, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
                r.get_ref(1)?.as_str()?;
                Ok((r.get(0)?, r.get(2)?))
            })?.collect::<rusqlite::Result<_>>()?;
        for batch in rows.chunks(256) {
            let texts = batch.iter().map(|&(id, seq)| {
                let rec = memory_record(&self.conn, id, seq)?;
                Ok(format!("{}\n{}", rec["title"].as_str().unwrap_or(""), rec["body"].as_str().unwrap_or("")))
            }).collect::<Result<Vec<String>>>()?;
            let vecs = self.embedder().context("the meaning search model is not installed; run mememory doctor --fix")?.documents(&texts)?;
            let _lock = self.vec_lock()?;
            // Only a dense file that matches the table is extended; any other stays stale until a full sync.
            let file = self.vec_open()?;
            let path = self.vec_path();
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // A sync running at the same time may have embedded some already, so only rows inserted here count. Any
            // other error stops the sync before its checkpoint moves past the memory.
            let mut buf = Vec::new();
            let mut blob = [0; VEC_REC - 8];
            let mut insert = tx.prepare("INSERT OR IGNORE INTO vectors(id, v) VALUES (?1, ?2)")?;
            for ((id, _), v) in batch.iter().zip(vecs) {
                semantic::pack_blob(&v, &mut blob);
                if insert.execute(params![id, &blob[..]])? == 1 && file.is_some() {
                    if buf.is_empty() { buf.reserve_exact(batch.len() * VEC_REC) }
                    buf.extend(id.to_le_bytes());
                    buf.extend_from_slice(&blob);
                }
            }
            drop(insert);
            let generation = Self::vec_bump(&tx)?;
            if let Some((_, n)) = file {
                use std::os::unix::fs::FileExt;
                tx.execute("UPDATE vector_state SET v = v + ?1 WHERE k = 'rows'", [(buf.len() / VEC_REC) as i64])?;
                let f = fs::OpenOptions::new().write(true).open(&path)?;
                f.write_all_at(&buf, (VEC_HEAD + n * VEC_REC) as u64)?;
                f.write_all_at(&Self::vec_head(generation), 0)?;
            }
            tx.commit()?;
        }
        // The checkpoint only moves forward, so a slow sync that ends late cannot undo a newer one. A sync cut
        // short by `limit` stops it at the last memory embedded, so the next one continues from there.
        let count = rows.len();
        let reached = if count == limit { rows.last().map_or(head, |r| r.1) } else { head };
        drop(rows);
        if full { let _lock = self.vec_lock()?; self.vec_rebuild()? }
        self.conn.execute("INSERT INTO vector_state(k, v) VALUES ('seq', ?1) ON CONFLICT(k) DO UPDATE SET v = max(v, excluded.v)", [reached])?;
        Ok(count)
    }

    /// Keyword search: BM25 over the full text index, then a typo tolerant pass when nothing matches.
    pub fn keyword_search(&self, query: &str, kind: Option<&str>, tag: Option<&str>, as_of: Option<&str>, all: bool, limit: usize) -> Result<Vec<Hit>> {
        self.keyword_history(query, kind, tag, History { as_of, all, ..Default::default() }, limit)
    }

    fn keyword_history(&self, query: &str, kind: Option<&str>, tag: Option<&str>, history: History<'_>, limit: usize) -> Result<Vec<Hit>> {
        let History { as_of, since, until, all, offset } = history;
        let since = since.map(parse_time).transpose()?;
        let until = until.map(parse_time).transpose()?;
        let ranged = since.is_some() || until.is_some();
        ensure!(!ranged || as_of.is_none(), "use either as_of or a date range");
        ensure!(since.zip(until).is_none_or(|(a, b)| a < b), "since must precede until");
        let as_of = as_of.map(parse_time).transpose()?;
        if limit == 0 { return Ok(Vec::new()) }
        let tag = tag.map(|t| [" ", t, " "].concat());
        // Two date bounds, kind and tag.
        let mut args: [&dyn ToSql; 4] = [&kind; 4];
        let mut count = 0;
        let mut bind = |value| { args[count] = value; count += 1; };
        let filter = [
            if since.is_some() { bind(&since); "m.valid_from >= ? AND " } else { "" },
            if until.is_some() { bind(&until); "m.valid_from < ? AND " } else { "" },
            if as_of.is_some() { bind(&as_of); bind(&as_of); "m.valid_from <= ? AND (m.valid_to IS NULL OR m.valid_to > ?) AND " }
            else if !all && !ranged { "m.valid_to IS NULL AND " } else { "" },
            // Keep the partial facts index available for other kinds.
            if let Some(k) = kind {
                bind(&kind);
                if k == "event" { "m.kind = ?" } else { "m.kind = ? AND m.kind != 'event'" }
            } else { "m.kind != 'event'" },
            if tag.is_some() { bind(&tag); " AND instr(' ' || m.tags || ' ', ?) > 0" } else { "" },
        ].concat();
        let args = args[..count].iter();
        let cols = "m.id, m.name, m.kind, m.title, m.tags, m.valid_to, m.valid_from";
        // Check scope before counting a hit. No fixed amount of overfetch can cover a busy sibling project.
        let visible = |r: &rusqlite::Row| -> rusqlite::Result<bool> {
            let Some(scopes) = self.scopes.as_deref() else { return Ok(true) };
            Ok(in_scope(r.get_ref(4)?.as_str()?, scopes))
        };
        // Count ranked rows separately from eligible matches. A page past the last
        // match is empty, even when the full scan had to replace the first pool.
        let page = |mut rows: rusqlite::Rows<'_>| -> Result<(Vec<Hit>, usize, bool)> {
            let (mut out, mut seen, mut skip) = (Vec::new(), 0, offset);
            while out.len() < limit && let Some(row) = rows.next()? {
                seen += 1;
                if row.get_ref(0)?.data_type() == rusqlite::types::Type::Null || !visible(row)? { continue }
                if skip > 0 { skip -= 1; continue }
                out.push(read_hit(row)?);
            }
            Ok((out, seen, skip < offset))
        };
        let run = |sql: &str, first: Option<&str>| {
            let mut stmt = self.conn.prepare_cached(sql)?;
            page(stmt.query(params_from_iter(first.iter().map(|q| q as &dyn ToSql).chain(args.clone().copied())))?)
        };
        // Stemming already joins forms of a word, so only the last word, the one still being typed, matches as a
        // prefix: a short earlier word such as "read" would otherwise expand to most of the store's terms.
        let mut words = query.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).peekable();
        // Merge ordered ranges of the facts index. Bound the query size for stores with many custom kinds.
        let _snapshot;
        if kind.is_none() && !history.dated() && words.peek().is_none() {
            const MAX_KINDS: usize = 8;
            _snapshot = self.conn.unchecked_transaction()?;
            let kinds = self.current_kinds(MAX_KINDS + 1)?;
            if kinds.is_empty() { return Ok(Vec::new()) }
            if kinds.len() <= MAX_KINDS {
                // Unary plus on the parameter keeps SQLite with STAT4 from replanning the merge on every bind.
                let arms = vec!["SELECT * FROM facts WHERE kind = +?"; kinds.len()].join(" UNION ALL ");
                let mut stmt = self.conn.prepare_cached(&format!(
                    "WITH facts AS NOT MATERIALIZED (SELECT {cols}, m.seq FROM memories m WHERE {filter})
                     {arms} ORDER BY seq DESC"))?;
                return page(stmt.query(params_from_iter(tag.iter().chain(&kinds)))?).map(|p| p.0);
            }
        }
        let Some(first) = words.next() else {
            // The facts index orders each kind by sequence. Only a listing across current kinds needs a sort.
            let order = if ranged { "m.valid_from DESC, m.seq" } else if kind.is_some() || history.dated() { "m.seq" } else { "+m.seq" };
            return run(&format!("SELECT {cols} FROM memories m WHERE {filter} ORDER BY {order} DESC"), None).map(|page| page.0);
        };
        let mut matched = String::with_capacity(first.len() + 3);
        matched.push('"');
        matched.push_str(first);
        for word in words {
            matched.push_str("\" \"");
            matched.push_str(word);
        }
        matched.push_str("\"*");
        // Auto-logged events have their own index, so a growing log never slows fact search.
        let t = if kind == Some("event") { "fts_events" } else { "fts" };
        // Rank inside the index first and look up only the best `pool`: a common word matches most memories, and
        // reading each one's row to check the filter cost more than ranking them all. When at least `limit` of the
        // pool pass the filter they are exactly the best `limit` that pass; otherwise the full query runs.
        let pool = limit.saturating_mul(4).saturating_add(64).clamp(512, i64::MAX as usize);
        let rank = format!("bm25({t}, 4.0, 1.0, 2.0, 3.0)");
        // A memory the filter turns away comes back as a row of nulls, so one pass both fills the hits and counts the
        // pool: a pool that was not full held every match.
        let (mut hits, seen, mut skipped) = run(&format!("WITH f AS MATERIALIZED (SELECT rowid AS id, {rank} AS r FROM {t} WHERE {t} MATCH ? ORDER BY r, id LIMIT {pool})
             SELECT {cols} FROM f LEFT JOIN memories m ON m.id = f.id AND {filter} ORDER BY f.r, f.id"), Some(&matched))?;
        if hits.len() < limit && seen == pool {
            (hits, _, skipped) = run(&format!("SELECT {cols} FROM {t} JOIN memories m ON m.id = {t}.rowid
                WHERE {t} MATCH ? AND {filter} ORDER BY {rank}, m.id"), Some(&matched))?;
        }
        if !hits.is_empty() || skipped || kind == Some("event") { return Ok(hits) }
        // Rank borrowed text and read only the requested page of hits from the same snapshot.
        let snapshot = self.conn.unchecked_transaction()?;
        // The matcher breaks ties by input position. Keep current facts in index order.
        let order = if history.dated() { "m.seq DESC" } else { "m.kind, m.seq" };
        let mut stmt = snapshot.prepare_cached(&format!("SELECT {cols}, coalesce(m.name,'') || ' ' || m.title || ' ' || m.tags FROM memories m WHERE {filter} ORDER BY {order}"))?;
        let mut stream = stmt.query(args.as_slice())?;
        let config = neo_frizbee::Config { max_typos: Some((query.chars().count() / 4).min(3) as u16), ..Default::default() };
        let mut matcher = neo_frizbee::Matcher::from_query(query, &config);
        let end = offset.saturating_add(limit);
        let mut best = std::collections::BinaryHeap::new();
        for index in 0usize.. {
            let Some(r) = stream.next()? else { break };
            if !visible(r)? { continue }
            let Some(rank) = matcher.match_one(r.get_ref(7)?.as_str()?, index.try_into()?) else { continue };
            let candidate = (rank, r.get::<_, i64>(0)?);
            if best.len() < end { best.push(candidate) }
            else if let Some(mut worst) = best.peek_mut() && candidate < *worst { *worst = candidate }
        }
        if best.len() <= offset { return Ok(hits) }
        let mut by_id = snapshot.prepare_cached(&format!("SELECT {cols} FROM memories m WHERE m.id = ?"))?;
        Ok(best.into_sorted_vec().into_iter().skip(offset).map(|(_, id)| by_id.query_row([id], read_hit)).collect::<rusqlite::Result<_>>()?)
    }

    // The distinct current fact kinds, one index seek each.
    fn current_kinds(&self, limit: usize) -> rusqlite::Result<Vec<String>> {
        self.conn.prepare_cached(
            "WITH RECURSIVE k(x) AS (SELECT min(kind) FROM memories WHERE valid_to IS NULL AND kind != 'event'
               UNION ALL SELECT (SELECT min(kind) FROM memories WHERE valid_to IS NULL AND kind != 'event' AND kind > x) FROM k WHERE x IS NOT NULL)
             SELECT x FROM k WHERE x IS NOT NULL")?.query_map([], |r| r.get(0))?.take(limit).collect()
    }

    /// What an agent needs first, one line each: tasks, decisions, rules, other facts by kind, then the three
    /// newest audits; newest first within each kind. With a tag, only memories carrying it. With a budget, about
    /// that many tokens: whatever does not fit is named in one line per kind (see `fit`), so the size stays fixed
    /// as memories grow. Each kind reads the facts index in order.
    pub fn brief(&self, tag: Option<&str>, budget: Option<usize>) -> Result<String> {
        let t = format!(" {} ", tag.unwrap_or_default());
        let mut kinds = self.current_kinds(usize::MAX)?;
        kinds.sort_by_key(|k| ["task", "decision", "feedback"].iter().position(|x| x == k).unwrap_or(if k == "audit" { 4 } else { 3 }));
        let mut stmt = self.conn.prepare_cached(
            "SELECT coalesce(name, printf('%012x', id)), title, valid_from, tags FROM memories
             WHERE valid_to IS NULL AND kind = ?1 AND kind != 'event' AND (?2 = '  ' OR instr(' ' || tags || ' ', ?2) > 0) ORDER BY seq DESC")?;
        let max = budget.map_or(usize::MAX, |b| b.saturating_mul(4));
        let mut remaining = max;
        let (mut lines, mut groups) = (Vec::new(), Vec::new());
        for k in kinds {
            // Count only visible rows. One more marks that the kind goes on.
            let (mut found, mut kept) = (stmt.query(params![k, t])?, 0);
            let mut names = Vec::new();
            while let Some(r) = found.next()? {
                if let Some(scopes) = &self.scopes && !in_scope(r.get_ref(3)?.as_str()?, scopes) { continue }
                if budget.is_some() && kept == BRIEF_SCAN { names.push(Box::default()); remaining = 0; break }
                let name: Box<str> = r.get(0)?;
                let from = r.get(2)?;
                let title = r.get_ref(1)?.as_str()?;
                // After the first line over budget, fit only uses names. Its reserve can only move that point earlier.
                if remaining > 0 {
                    let line = format!("{k} {name} ({}): {}", &fmt_time(from)[..10], clip(title, 100));
                    remaining = remaining.saturating_sub(line.len() + 1);
                    lines.push(line);
                }
                if budget.is_some() { names.push(name) }
                kept += 1;
                if kept == 3 && k == "audit" { break }
            }
            if !names.is_empty() { groups.push((k, names)) }
        }
        if budget.is_some() {
            let names = groups.iter().flat_map(|(k, names)| names.iter().map(move |n| (k.as_str(), n.as_ref())));
            let mut rendered = lines.into_iter();
            lines = fit_items(names.map(|(k, n)| (k, n, rendered.next().unwrap_or_default())), max, |_, _, line| line).0;
            drop(groups);
        }
        Ok(lines.join("\n"))
    }

    /// Memories whose meaning is close to `query` (cosine at least `min`), best first, within the store's scope.
    /// Empty when the meaning model is not installed: recall never guesses from keywords.
    pub fn recall(&mut self, query: &str, limit: usize, min: f32) -> Result<Vec<(Hit, f32)>> {
        if query.trim().is_empty() || flag("MEM_NO_VECTORS") || self.embedder().is_none() { return Ok(Vec::new()) }
        self.sync_vectors(false, QUICK_EMBED)?;
        self.recall_made(query, limit, min)
    }

    /// Recall over the vectors already made, embedding nothing: what a prompt hook can afford.
    fn recall_made(&mut self, query: &str, limit: usize, min: f32) -> Result<Vec<(Hit, f32)>> {
        if query.trim().is_empty() || flag("MEM_NO_VECTORS") || self.embedder().is_none() { return Ok(Vec::new()) }
        let q = self.embedder().context("model unloaded")?.query(query)?;
        self.nearest(&q, None, None, limit, min)
    }

    pub fn show(&self, target: &str) -> Result<Value> { self.show_id(self.resolve(target)?) }

    /// A memory by its exact id, with no name or prefix lookup.
    pub fn show_id(&self, id: i64) -> Result<Value> {
        let (name, kind, title, tags, vf, vt, sup, seq): (Option<String>, String, String, String, i64, Option<i64>, Option<i64>, i64) =
            self.conn.prepare_cached("SELECT name, kind, title, tags, valid_from, valid_to, superseded_by, seq FROM memories WHERE id=?1")?
                .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))
                .optional()?.with_context(|| format!("no memory {}", hex_id(id)))?;
        let (mut rec, actor, at): (_, String, i64) = {
            use rusqlite::Error;
            let mut stmt = self.conn.prepare_cached("SELECT op, body, actor, at FROM events WHERE seq=?1")?;
            let mut rows = stmt.query([seq])?;
            let row = rows.next()?.ok_or(Error::QueryReturnedNoRows)?;
            let rec = decode_memory_record(row, id, seq)?;
            // Keep the column numbers reported by the original actor and time query.
            let metadata_error = |e| match e {
                Error::InvalidColumnType(i, name, ty) => Error::InvalidColumnType(i - 2, name, ty),
                Error::Utf8Error(i, err) => Error::Utf8Error(i - 2, err),
                e => e,
            };
            (rec, row.get(2).map_err(metadata_error)?, row.get(3).map_err(metadata_error)?)
        };
        let mut stmt = self.conn.prepare_cached(
            "SELECT 'out', l.rel, l.dst, m.title FROM links l LEFT JOIN memories m ON m.id=l.dst WHERE l.src=?1
             UNION ALL SELECT 'in', l.rel, l.src, m.title FROM links l LEFT JOIN memories m ON m.id=l.src WHERE l.dst=?1")?;
        let links = stmt.query_map([id], |r| {
            let mut link = json!({});
            link["dir"] = Value::String(r.get(0)?);
            link["rel"] = Value::String(r.get(1)?);
            link["id"] = hex_id(r.get(2)?).into();
            link["title"] = r.get::<_, Option<String>>(3)?.into();
            Ok(link)
        })?.collect::<rusqlite::Result<_>>()?;
        let (mut history, mut cur) = (Vec::new(), id);
        let mut predecessor = self.conn.prepare_cached("SELECT id, valid_from, valid_to FROM memories WHERE superseded_by=?1")?;
        while let Some((p, pvf, pvt)) = predecessor
            .query_row([cur], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<i64>>(2)?))).optional()? {
            let mut previous = json!({});
            previous["id"] = hex_id(p).into();
            previous["valid_from"] = fmt_time(pvf).into();
            previous["valid_to"] = pvt.map(fmt_time).into();
            history.push(previous);
            cur = p;
        }
        let mut out = json!({});
        out["id"] = hex_id(id).into();
        out["name"] = name.into();
        out["kind"] = kind.into();
        out["title"] = title.into();
        out["tags"] = tags.into();
        out["body"] = rec.get_mut("body").map(Value::take).into();
        out["source"] = rec.get_mut("source").map(Value::take).into();
        out["actor"] = actor.into();
        out["created_at"] = fmt_time(at).into();
        out["valid_from"] = fmt_time(vf).into();
        out["valid_to"] = vt.map(fmt_time).into();
        out["superseded_by"] = sup.map(hex_id).into();
        out["links"] = Value::Array(links);
        out["history"] = Value::Array(history);
        Ok(out)
    }

    /// Count operations before a UTC day without reading or unpacking signed bodies.
    pub fn daily_log(&self, before: &str, limit: usize) -> Result<String> {
        use std::fmt::Write as _;
        ensure!(before.len() == 10, "expected a UTC date in YYYY-MM-DD format");
        let cutoff = parse_time(before)?;
        if limit == 0 { return Ok(String::new()) }
        const OPS: [&str; 6] = ["add", "supersede", "retire", "tag", "link", "unlink"];
        let mut days = std::collections::BTreeMap::new();
        let mut stmt = self.conn.prepare("SELECT at, op FROM events WHERE at < ?1")?;
        let mut rows = stmt.query([cutoff])?;
        // Queued events can arrive out of order. Keep only the newest requested days.
        while let Some(row) = rows.next()? {
            let at: i64 = row.get(0)?;
            ensure!(at >= -62167219200, "log timestamp outside calendar range");
            let day = at.div_euclid(86_400);
            if days.len() == limit && day < *days.first_key_value().unwrap().0 { continue }
            let op = row.get_ref(1)?.as_str()?;
            let index = OPS.iter().position(|&name| name == op).context("unknown log operation")?;
            days.entry(day).or_insert([0u64; OPS.len()])[index] += 1;
            if days.len() > limit { days.pop_first(); }
        }
        let mut out = String::new();
        for (day, counts) in days.into_iter().rev() {
            out.push_str(&fmt_time(day * 86_400)[..10]);
            for (op, count) in OPS.into_iter().zip(counts) {
                if count > 0 { write!(out, "  {op} {count}")? }
            }
            out.push('\n');
        }
        Ok(out)
    }

    pub fn log(&self, limit: usize) -> Result<Vec<String>> {
        use rusqlite::{Error, types::ValueRef};
        use std::fmt::Write as _;
        let mut stmt = self.conn.prepare_cached("SELECT seq, at, actor, op, body FROM events ORDER BY seq DESC LIMIT ?1")?;
        stmt.query_and_then([limit as i64], |r| {
            let (seq, at) = (r.get::<_, i64>(0)?, r.get(1)?);
            let text = |i| match r.get_ref(i)? {
                ValueRef::Text(s) => std::str::from_utf8(s).map_err(|e| Error::Utf8Error(i, e)),
                v => Err(Error::InvalidColumnType(i, r.as_ref().column_name(i)?.into(), v.data_type())),
            };
            let (actor, op) = (text(2)?, text(3)?);
            let body = r.get_ref(4)?;
            let stored = body.as_blob().map_err(|_| Error::InvalidColumnType(4, "body".into(), body.data_type()))?;
            let v: Value = serde_json::from_slice(&unpack(stored)?)?;
            let title = v.get("title").or_else(|| v.get("new")?.get("title")).and_then(Value::as_str);
            // The prefix takes 48 bytes with a standard timestamp and fields that fit their widths in ASCII.
            let mut line = String::with_capacity(48 + title.map_or(80, str::len));
            write!(line, "{seq:>6}  {}  {actor:<7} {op:<9} ", fmt_time(at))?;
            if let Some(s) = title { line.push_str(s) } else { line.extend(v.to_string().chars().take(80)) }
            Ok(line)
        })?.collect()
    }

    /// Check every signature and the chain, the outside anchor, and that the derived
    /// tables equal a fresh replay of the log, all against one consistent snapshot.
    pub fn verify(&mut self) -> Result<String> { self.check(true) }

    fn check(&mut self, anchor_required: bool) -> Result<String> {
        let key = self.key()?;
        let anchor = read_anchor(&self.anchor_path())?;
        let tx = self.conn.transaction()?;
        let replay = Connection::open_in_memory()?;
        replay.execute_batch(REPLAY_SCHEMA)?;
        // Each search row has its memory id, including retired and superseded memories.
        replay.execute_batch("CREATE VIEW fts AS SELECT id AS rowid FROM memories WHERE kind != 'event';
            CREATE VIEW fts_events AS SELECT id AS rowid FROM memories WHERE kind = 'event';")?;
        // An anchor at the empty chain is the one published before the first write; any later log extends it.
        let (mut head, mut seen, mut anchored) = ([0u8; 32], 0i64, anchor.as_ref().is_some_and(|(s, h)| *s == 0 && h == GENESIS));
        // The replay is private and thrown away, so one transaction holds all of it instead of one per statement.
        replay.execute_batch("BEGIN")?;
        {
            let mut stmt = tx.prepare("SELECT seq, at, actor, op, body, mac FROM events ORDER BY seq")?;
            let mut rows = stmt.query([])?;
            let mut scratch = Vec::new();
            while let Some(r) = rows.next()? {
                let (seq, at) = (r.get(0)?, r.get(1)?);
                let actor = r.get_ref(2)?.as_str()?;
                let op = r.get_ref(3)?.as_str()?;
                let stored = r.get_ref(4)?.as_blob()?;
                let mac = r.get_ref(5)?.as_blob()?;
                ensure!(seq == seen + 1, "event {} is missing", seen + 1);
                let raw = unpack_into(stored, Some(&mut scratch))?;
                let (next, sig) = chain(&key, &head, seq, at, actor, op, &raw);
                ensure!(sig == mac, "event {seq}: content, order or signature changed after it was written");
                (head, seen) = (next, seq);
                if let Some((s, h)) = &anchor && *s == seq { anchored |= *h == hex(&head) }
                apply(&replay, seq, at, op, &serde_json::from_slice(&raw)?, false)?;
            }
        }
        ensure!(anchored || (anchor.is_none() && (seen == 0 || !anchor_required)), "the anchor is missing for a log with events, or the log is older than the last write recorded outside it (rolled back or truncated)");
        let stored: Option<Vec<u8>> = tx.query_row("SELECT v FROM meta WHERE k='head'", [], |r| r.get(0)).optional()?;
        ensure!(seen == 0 || stored.as_deref() == Some(&head[..]), "log head does not match its events");
        for q in ["SELECT * FROM memories ORDER BY id", "SELECT * FROM links ORDER BY src, rel, dst", "SELECT rowid FROM fts ORDER BY rowid", "SELECT rowid FROM fts_events ORDER BY rowid"] {
            ensure!(rows_match(&tx, &replay, q)?, "derived data differs from a replay of the log ({q})");
        }
        let ok: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(ok == "ok", "sqlite integrity_check: {ok}");
        let mut unchecked = Vec::new();
        for t in ["fts", "fts_events"] {
            if !pragma_checks_fts(&tx, t)? { unchecked.push(t) }
        }
        drop(tx);
        for t in unchecked { self.conn.execute(&format!("INSERT INTO {t}({t}) VALUES('integrity-check')"), [])?; }
        Ok(format!("ok: {seen} events, chain, signatures and anchor valid, replay matches"))
    }

    /// Sync the folder and return the scoped session lines within the given byte budget.
    /// Reuse them while the signed head, settings and export files match.
    pub fn session_lines(&mut self, actor: &str, dir: Option<&Path>, scopes: &[String], tag: &str, bytes: Option<usize>) -> Result<(i64, Vec<String>)> {
        let view = serde_json::to_vec(&(scopes, tag, bytes, setting("MEM_INDEX_TOKENS")))?;
        let mut location = Sha256::new();
        location.update(self.path.as_os_str().as_encoded_bytes());
        location.update([0]);
        if let Some(d) = dir { location.update(d.as_os_str().as_encoded_bytes()); }
        location.update(serde_json::to_vec(scopes)?);
        let cache = self.path.with_file_name(format!("start-{}.json", hex(&location.finalize()[..12])));
        let lock = dir.and_then(|d| lock_export_dir(d).ok());
        let ready = dir.is_none() || lock.is_some();
        let before = bytes.filter(|_| ready).and_then(|_| self.start_snapshot(dir, &view).ok());
        let key = before.as_ref().filter(|(seq, _)| *seq > 0).and_then(|_| self.key().ok());
        let signature = |key: &[u8], snapshot: &str, lines: &[String]| -> Result<String> {
            let message = serde_json::to_vec(&("session", snapshot, lines))?;
            Ok(hex(&hmac(key, &message)))
        };
        if let (Some((seq, snapshot)), Some(key)) = (&before, &key)
            && let Ok(file) = fs::OpenOptions::new().read(true).custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32).open(&cache)
            && file.metadata().is_ok_and(|m| m.is_file())
            && let Ok((saved, lines)) = serde_json::from_reader::<_, (String, Vec<String>)>(std::io::BufReader::new(file))
            && saved == signature(key, snapshot, &lines)? {
            return Ok((*seq, lines))
        }
        let synced = ready && dir.is_none_or(|d| self.sync_locked(actor, d, Some(scopes), Some(tag)).is_ok());
        let limit = if bytes.is_some() { BRIEF_SCAN } else { usize::MAX };
        let (seq, facts) = self.with_head(|seq| {
            Ok((seq, self.facts(&SESSION_KINDS, 0, limit, |f| in_scope(&f.tags, scopes))?))
        })?;
        let more = if facts.len() == limit { vec![("task".to_string(), String::new(), String::new()), ("decision".to_string(), String::new(), String::new())] } else { Vec::new() };
        let mut audits = 0;
        let items = facts.into_iter()
            .filter(|f| f.kind != "audit" || { audits += 1; audits == 1 })
            .map(|f| (f.kind, label(f.name, f.id), f.title)).chain(more);
        let line = |kind: &str, name: &str, title: String| {
            let title = if title.len() <= 100 { title } else { clip(&title, 100) };
            let mut out = String::with_capacity(kind.len() + name.len() + 3 + title.len());
            out.push_str(kind);
            out.push(' ');
            out.push_str(name);
            out.push_str(": ");
            push_escaped(&mut out, &title);
            out
        };
        let lines = match bytes {
            Some(b) => fit(items, b, line),
            None => items.map(|(k, n, t)| line(&k, &n, t)).collect(),
        };
        // A change during sync or rendering needs another full pass.
        if let (Some(before), Some(key)) = (before, key) && synced && self.start_snapshot(dir, &view).ok().as_ref() == Some(&before) {
            let bytes = serde_json::to_vec(&(signature(&key, &before.1, &lines)?, &lines))?;
            let _ = write_private(&cache, &bytes, false);
        }
        Ok((seq, lines))
    }

    fn start_snapshot(&self, dir: Option<&Path>, view: &[u8]) -> Result<(i64, String)> {
        let (seq, mac): (i64, String) = self.conn.query_row("SELECT seq, hex(mac) FROM events ORDER BY seq DESC LIMIT 1",
            [], |r| Ok((r.get(0)?, r.get(1)?))).optional()?.unwrap_or_default();
        let mut hash = Sha256::new();
        hash.update(view);
        hash.update(mac);
        hash.update(stamp(&fs::metadata(std::env::current_exe()?)?).to_string());
        if let Some(dir) = dir {
            let mut files = std::collections::BTreeMap::new();
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let name = entry.file_name();
                if Path::new(&name).extension().is_none_or(|ext| ext != "md") && name != ".mem-export.json" { continue }
                // Ordinary sync follows a linked note to its target.
                let meta = entry.metadata()?;
                ensure!(!meta.is_symlink(), "linked export");
                files.insert(name, stamp(&meta));
            }
            for (name, stamp) in files {
                hash.update(name.as_encoded_bytes());
                hash.update([0]);
                hash.update(stamp.to_string());
            }
        }
        Ok((seq, hex(&hash.finalize())))
    }

    /// Two-way sync of one agent memory folder. Files still matching what this store last wrote
    /// (recorded in `.mem-export.json`) are refreshed from the store; any other file is an edit or a
    /// new memory written by an agent or a person, and is stored first: an edit becomes a new version,
    /// a new name becomes a memory tagged `in-<scope_tag>`. Then the scoped export is written.
    /// Returns (stored from files, exported).
    pub fn sync_dir(&mut self, actor: &str, dir: &Path, scopes: Option<&[String]>, scope_tag: Option<&str>) -> Result<(usize, usize)> {
        let _lock = lock_export_dir(dir)?;
        self.sync_locked(actor, dir, scopes, scope_tag)
    }

    fn sync_locked(&mut self, actor: &str, dir: &Path, scopes: Option<&[String]>, scope_tag: Option<&str>) -> Result<(usize, usize)> {
        // The manifest keeps, per file this store wrote or read, its hash, size and change time, and `seq`, the newest
        // event already exported. A file with the same size and time is unchanged, so a sync reads only what changed
        // and writes only memories newer than `seq`.
        // The mark is read before anything else, so a write that lands during this sync stays newer than it.
        let upto = self.max_seq()?;
        // A manifest of the wrong shape counts as none, so every file is read again and nothing is taken as settled.
        // So does one marked past this log's end: it came from another store or an older copy of this one.
        let old: Value = fs::read_to_string(dir.join(".mem-export.json")).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .filter(|v| v["files"].is_object() && v["seq"].as_i64().is_some_and(|s| (0..=upto).contains(&s)) && (v.get("keep").is_none() || v["keep"].as_array().is_some_and(|k| k.iter().all(Value::is_string))))
            .unwrap_or(Value::Null);
        let known = &old["files"];
        let since = old.get("seq").and_then(Value::as_i64);
        // Export checks for missing files. Only mark exports a crash left empty or stale here.
        let mut rewrite = std::collections::HashSet::new();
        // A tag changes a memory in place, without a newer seq, so memories tagged since the mark count as changed.
        let tagged = since.map(|w| self.tagged_since(w)).transpose()?.unwrap_or_default();
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "md") && p.file_name().is_some_and(|n| n != "MEMORY.md")).collect();
        entries.sort();
        let mut stored = 0;
        // Files the cleanup must leave alone: those this sync could not store (a secret, no header, a name it cannot
        // place). They stay kept while unchanged, so a refused edit is never deleted; an edit brings them back here.
        let kept_before: std::collections::HashSet<String> = old.get("keep").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
        let mut keep = std::collections::HashSet::new();
        for path in entries {
            let Some(meta) = fs::metadata(&path).ok().filter(|m| m.is_file()) else { continue };
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            let seen = known.get(&file);
            let text = if seen.is_some_and(|k| k[1] == stamp(&meta)) { None } else { Some(fs::read_to_string(&path)?) };
            let Some(text) = text.filter(|t| seen.is_none_or(|k| k[0] != hex(&Sha256::digest(t.as_bytes())))) else {
                if kept_before.contains(&file) { keep.insert(file); }
                continue
            };
            let Some((front, body)) = split_frontmatter(&text) else {
                if seen.is_some() && text.trim().is_empty() { rewrite.insert(file); } else { keep.insert(file); }
                continue
            };
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            let name = front_value(front, "name").filter(|n| valid_word(n)).unwrap_or(stem);
            let (title, body) = (front_value(front, "description").unwrap_or_else(|| name.clone()), body.trim().to_string());
            if looks_secret(&title) || looks_secret(&body) { keep.insert(file); continue }
            let current = self.conn.prepare_cached("SELECT id, title, seq, tags FROM memories WHERE name=?1 AND valid_to IS NULL")?
                .query_row([&name], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))).optional()?;
            match current {
                Some((id, old_title, seq, tags)) => {
                    let own: Vec<String> = tags.split(' ').filter_map(|t| t.strip_prefix("in-")).map(str::to_lowercase).collect();
                    let visible = scopes.is_none_or(|s| own.is_empty() || own.iter().any(|o| s.contains(o)));
                    if visible {
                        if old_title == title && memory_record(&self.conn, id, seq)?["body"].as_str().unwrap_or("").trim() == body { continue }
                        // A file equal to a version the store already has (such as an older export a crash brought back)
                        // is replaced by the current version. Any other failure stops the sync, so the edit is kept.
                        match self.update(actor, &name, Fields { title: Some(title), body: Some(body), ..Default::default() }) {
                            Ok(_) => {}
                            Err(e) if e.is::<Identical>() => { rewrite.insert(file); continue }
                            Err(e) => return Err(e),
                        }
                    } else {
                        // Same name as another project's memory: keep both under a scoped name.
                        let Some(tag) = scope_tag else { keep.insert(file); continue };
                        let renamed = format!("{tag}-{name}");
                        if self.resolve(&renamed).is_ok() { keep.insert(file); continue }
                        let kind = front_value(front, "type").unwrap_or_else(|| "reference".into());
                        self.add(actor, Fields { kind: Some(kind.clone()), title: Some(title), body: Some(body), name: Some(renamed), tags: vec![kind, format!("in-{tag}")], ..Default::default() })?;
                    }
                }
                None => {
                    let kind = front_value(front, "type").filter(|k| valid_word(k)).unwrap_or_else(|| "reference".into());
                    let mut tags = vec![kind.clone()];
                    if let Some(t) = scope_tag { tags.push(format!("in-{t}")) }
                    self.add(actor, Fields { kind: Some(kind), title: Some(title), body: Some(body), name: Some(name), tags, ..Default::default() })?;
                }
            }
            stored += 1;
        }
        let n = self.export_since(dir, scopes, since, &rewrite, &tagged, Some(&keep))?;
        let mut files = serde_json::Map::new();
        for e in fs::read_dir(dir)?.flatten() {
            let file = e.file_name().to_string_lossy().into_owned();
            if !file.ends_with(".md") || !e.file_type()?.is_file() { continue }
            let st = stamp(&e.metadata()?);
            let hash = match known.get(&file) { Some(k) if k[1] == st => k[0].clone(), _ => json!(hex(&Sha256::digest(&fs::read(e.path())?))) };
            files.insert(file, json!([hash, st]));
        }
        // Rewritten only when a file changed: an older `seq` is always safe, it only means a few more checks next time.
        // Also rewritten when the mark falls 1,000 events behind, so the next sync reads few events for names that left.
        if since.is_none_or(|s| upto - s > 1000) || known.as_object() != Some(&files) || keep != kept_before {
            let mut keep: Vec<_> = keep.into_iter().collect();
            keep.sort();
            write_if_changed(&dir.join(".mem-export.json"), &json!({"seq": upto, "files": files, "keep": keep}).to_string())?;
        }
        Ok((stored, n))
    }

    /// Export every current memory of the exported kinds, whatever its scope.
    pub fn export(&self, dir: &Path) -> Result<usize> { let _lock = lock_export_dir(dir)?; self.export_since(dir, None, None, &Default::default(), &Default::default(), None) }

    /// Export the memories one project should see (global ones, with no `in-` tag, plus those tagged `in-<scope>`
    /// for one of its scopes) as a `MEMORY.md` index kept to a token budget, and one file for each memory the index
    /// names. Each kind is read newest first, at most `BRIEF_SCAN` rows, so a sync costs the same at any number of
    /// memories; the rest stay one `mememory show` away. Files this store generated earlier and no longer names are
    /// removed; files it does not know are left for `import_md`. With `since`, a named file is written again only
    /// when its memory is newer than that event, was tagged since (`tagged`), is in `rewrite`, or is missing.
    /// A budget of 0 exports every memory.
    pub fn export_since(&self, dir: &Path, scopes: Option<&[String]>, since: Option<i64>, rewrite: &std::collections::HashSet<String>, tagged: &std::collections::HashSet<i64>, keep: Option<&std::collections::HashSet<String>>) -> Result<usize> {
        fs::create_dir_all(dir)?;
        let budget: usize = setting("MEM_INDEX_TOKENS").and_then(|v| v.parse().ok()).unwrap_or(500);
        // Rules first, then the person, projects and references; newest first within each. With a budget each kind
        // keeps at most BRIEF_SCAN rows in scope, counted after the scope check so other projects' newer memories
        // never push one out; one more in scope only marks that the kind goes on.
        let mut stmt = self.conn.prepare_cached("SELECT id, name, title, seq, tags FROM memories
            WHERE valid_to IS NULL AND kind = ?1 AND kind != 'event' AND name IS NOT NULL ORDER BY seq DESC")?;
        let mut rows: Vec<(&str, String, i64, String, i64)> = Vec::new();
        for &kind in EXPORT_KINDS {
            let (mut found, mut kept) = (stmt.query([kind])?, 0);
            while let Some(r) = found.next()? {
                if scopes.is_some_and(|s| !in_scope(r.get_ref(4).ok().and_then(|v| v.as_str().ok()).unwrap_or(""), s)) { continue }
                if budget > 0 && kept == BRIEF_SCAN { rows.push((kind, String::new(), 0, String::new(), 0)); break }
                kept += 1;
                let name: String = r.get(1)?;
                ensure!(valid_word(&name) && !name.eq_ignore_ascii_case("memory"), "memory name {name:?} is not a safe file name");
                rows.push((kind, name, r.get(0)?, r.get(2)?, r.get(3)?));
            }
        }
        const FOOTER: &str = "Memories named here are files; open one by name. Any other: mememory show NAME, or mememory search WORDS.";
        let line = |_: &str, name: &str, title: &str| format!("* [{name}]({name}.md): {}", clip(title, 100));
        let max = budget.saturating_mul(4);
        let footer = budget == 0 || FOOTER.len() < max;
        let items = rows.iter().map(|(k, n, _, t, _)| (*k, n.as_str(), t.as_str()));
        let (lines, names) = if budget == 0 {
            items.map(|(k, n, t)| (line(k, n, t), n)).unzip()
        } else {
            fit_items(items, if footer { max - FOOTER.len() - 1 } else { max }, line)
        };
        // Files first and the index last, so an index never names a file not yet written. A file sync keeps (a
        // refused edit, a note with no header) is never written over.
        let named: std::collections::HashSet<_> = names.into_iter().collect();
        for (kind, name, id, title, seq) in &rows {
            if !named.contains(name.as_str()) { continue }
            let file = format!("{name}.md");
            if keep.is_some_and(|k| k.contains(&file)) { continue }
            if since.is_none_or(|w| *seq > w) || rewrite.contains(&file) || tagged.contains(id) || !dir.join(&file).exists() {
                let body = memory_record(&self.conn, *id, *seq)?.get_mut("body").map(Value::take).unwrap_or_default();
                let body = body.as_str().unwrap_or("").trim_end();
                write_if_changed(&dir.join(&file), &format!("---\nname: {name}\ndescription: {}\nmetadata:\n  type: {kind}\n---\n\n{body}\n", yaml_str(title)))?;
            }
        }
        {
            let parts = lines.iter().map(String::as_str).chain(footer.then_some(FOOTER));
            let mut index = String::with_capacity(parts.clone().map(|s| s.len() + 1).sum());
            for part in parts { index.push_str(part); index.push('\n') }
            if index.is_empty() { index.push('\n') }
            write_if_changed(&dir.join("MEMORY.md"), &index)?;
        }
        // Files of memories not named in the index go. A current name is one indexed lookup. A name only in history
        // would need the whole log, so a plain export checks those together in one pass. A sync never needs that
        // pass: every file it saw changed was stored (so its name is current) or is in `keep`, and a file the last
        // sync left could only have become a past name through a rename or retire since, which the newer events
        // name. So a folder of unrelated notes costs no pass over history.
        let left = match (since, keep) { (Some(s), Some(_)) => Some(self.names_left_since(s)?), _ => None };
        let mut past = std::collections::HashMap::new();
        for e in fs::read_dir(dir)?.flatten() {
            let file = e.file_name().to_string_lossy().into_owned();
            let Some(stem) = file.strip_suffix(".md") else { continue };
            if file == "MEMORY.md" || named.contains(stem) || keep.is_some_and(|k| k.contains(&file)) || !e.file_type()?.is_file() { continue }
            let current = self.conn.prepare_cached("SELECT 1 FROM memories WHERE name=?1 AND valid_to IS NULL LIMIT 1")?.query_row([stem], |_| Ok(())).optional()?.is_some();
            if current || left.as_ref().is_some_and(|l| l.contains(stem)) { fs::remove_file(e.path())? }
            else if left.is_none() { past.insert(stem.to_string(), e.path()); }
        }
        if !past.is_empty() {
            let mut stmt = self.conn.prepare("SELECT name FROM memories WHERE name IS NOT NULL AND valid_to IS NOT NULL")?;
            let mut names = stmt.query([])?;
            while let Some(r) = names.next()? {
                if let Some(path) = past.remove(r.get_ref(0)?.as_str()?) { fs::remove_file(path)? }
                if past.is_empty() { break }
            }
        }
        Ok(named.len())
    }

    pub fn import_md(&mut self, actor: &str, dir: &Path) -> Result<usize> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?.filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "md") && p.file_name().is_some_and(|n| n != "MEMORY.md")).collect();
        entries.sort();
        let (mut n, mut pending) = (0, Vec::new());
        let mut targets = Vec::new();
        for path in &entries {
            let text = fs::read_to_string(path)?;
            let Some((front, body)) = split_frontmatter(&text) else { continue };
            let name = front_value(front, "name").unwrap_or_else(|| path.file_stem().unwrap().to_string_lossy().into_owned());
            if self.resolve(&name).is_ok() { continue }
            let kind = front_value(front, "type").unwrap_or_else(|| "reference".into());
            let (_, created) = self.add(actor, Fields { kind: Some(kind.clone()), title: Some(front_value(front, "description").unwrap_or_else(|| name.clone())), body: Some(body.trim().to_string()),
                name: Some(name.clone()), source: Some(format!("~/{}", path.strip_prefix(home()).unwrap_or(path).display())), tags: vec![kind], ..Default::default() })?;
            n += usize::from(created);
            let start = targets.len();
            targets.extend(wiki_links(body));
            let count = targets.len() - start;
            if count != 0 { pending.push((name, count)) }
        }
        let mut targets = targets.into_iter();
        for (src, count) in pending {
            for dst in targets.by_ref().take(count) {
                if self.resolve(&src).is_ok() && self.resolve(&dst).is_ok() { self.link(actor, &src, "relates", &dst, false)? }
            }
        }
        Ok(n)
    }

    pub fn stats(&self) -> Result<Vec<String>> { Ok(self.stats_inner(false)?.0) }

    /// `stats`, plus lifetime use per day from the same read, so the two always agree.
    pub fn stats_with_days(&self) -> Result<(Vec<String>, DayCounts)> { self.stats_inner(true) }

    fn stats_inner(&self, with_days: bool) -> Result<(Vec<String>, DayCounts)> {
        let mut stmt = self.conn.prepare("SELECT kind, sum(valid_to IS NULL), count(*) FROM memories GROUP BY kind ORDER BY kind")?;
        let mut out: Vec<String> = stmt.query_map([], |r| Ok(format!("{:<10} {:>7} current {:>9} total", r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let (events, links, bytes): (i64, i64, i64) = self.conn.query_row(
            "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM links), (SELECT page_count * page_size FROM pragma_page_count, pragma_page_size)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        out.push(format!("events {events}, links {links}, {} KB, {}", bytes / 1024, self.path.display()));
        let mut days = Vec::new();
        match self.usage_totals() {
            Ok(t) => { out.extend(t.lines()); days = t.per_day(with_days)? }
            Err(e) => out.push(format!("usage unreadable: {e}")),
        }
        Ok((out, days))
    }

    fn usage_path(&self, suffix: &str) -> PathBuf { let mut p = self.path.clone().into_os_string(); p.push(suffix); PathBuf::from(p) }

    /// Note what an agent was shown or opened: one line in `<db>.usage` with the time, the action and the memory
    /// ids. One append and no sync, so a hook stays fast; a line lost in a crash costs a count, never a memory.
    /// The open never follows a link and never waits, so a pipe or link at that path costs a count, not a hung
    /// hook. A shared lock keeps the line out of a segment a fold is reading; if a fold renamed the log after this
    /// open, the line goes to the new log instead.
    pub fn note_use(&self, what: &str, ids: &[i64]) {
        use std::fmt::Write as _;
        use std::os::unix::fs::MetadataExt;
        let path = self.usage_path(".usage");
        for _ in 0..16 {
            let Ok(f) = fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(no_wait()).open(&path) else { return };
            let Ok(m) = f.metadata() else { return };
            // A fold holds a sealed log for a few milliseconds; anything holding it longer costs this count, never the hook.
            if !m.is_file() || !try_for(&f, true, 50, std::time::Duration::from_micros(200)) { return }
            if fs::symlink_metadata(&path).is_ok_and(|p| p.ino() == m.ino() && p.dev() == m.dev()) {
                // The time is taken under the lock, so lines reach the log in time order.
                // Allow 20 timestamp bytes, two spaces, a newline and up to 16 hex digits plus a comma per id.
                let mut line = String::with_capacity(23 + what.len() + 17 * ids.len());
                write!(line, "{} {what} ", now()).unwrap();
                for (i, id) in ids.iter().enumerate() {
                    if i != 0 { line.push(',') }
                    write!(line, "{id:012x}").unwrap();
                }
                line.push('\n');
                let _ = (&f).write_all(line.as_bytes());
                drop(f);
                // Past 64 KB the log is sealed and old lines fold, so it never grows without bound however rarely
                // stats or doctor run. The hook never waits for this: if a fold is already running, it moves on.
                if m.len() > 64 << 10 { let _ = self.fold_usage(false); }
                return
            }
        }
    }

    /// Regular sealed logs, oldest first. Each `<db>.usage.<nanoseconds>-<pid>` is unique. Earlier builds used `<db>.usage.old`.
    fn usage_segments(&self) -> Result<Vec<(String, PathBuf)>> {
        let base = format!("{}.usage.", self.path.file_name().unwrap_or_default().to_string_lossy());
        let mut out: Vec<_> = fs::read_dir(folder(&self.path))?.flatten().filter_map(|e| {
            let file = e.file_name();
            let name = file.to_string_lossy();
            let seg = name.strip_prefix(&base)?;
            let numbered = seg.as_bytes().first()?.is_ascii_digit() && seg.bytes().all(|b| b.is_ascii_digit() || b == b'-');
            ((numbered || seg == "old") && e.file_type().ok()?.is_file()).then(|| (seg.to_string(), e.path()))
        }).collect();
        out.sort_unstable();
        Ok(out)
    }

    /// Fold sealed usage into the lifetime totals in `<db>.usage-total`, so the logs stay small and stats still
    /// cover all time. The active log is sealed under a new name first. A sealed log folds once every line in it is
    /// over two days old: a shown memory counts as opened when a show of it follows within a day, and every newer
    /// log is read for those shows. The totals, with the names of the logs they now hold, replace the old file in
    /// one rename before those logs are removed, so a crash can neither lose a line nor count one twice. With
    /// `wait` false, as in a hook, anything busy (another fold, a writer, a pipe) ends the fold for this time.
    pub fn fold_usage(&self, wait: bool) -> Result<()> {
        let total = self.usage_path(".usage-total");
        let lock = fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(no_wait()).open(self.usage_path(".usage.lock"))?;
        ensure!(lock.metadata()?.is_file(), "usage lock is not a file");
        if wait { lock.lock()? } else if lock.try_lock().is_err() { return Ok(()) }
        let mut t = Usage::read(&read_plain(&total)?);
        // Logs the totals already hold are what a crash or a failed removal left: they go uncounted, and their
        // names stay in the totals until the files are really gone.
        let mut segs = Vec::new();
        let mut still = Vec::new();
        for (name, path) in self.usage_segments()? {
            let key = segment_key(&name, &path)?;
            // A log folds under the key readers look for, so a fold stopped before the removal never counts it twice.
            if !t.folded.contains(&key) { segs.push((key, path)) } else if fs::remove_file(&path).is_err() { still.push(key) }
        }
        let log = self.usage_path(".usage");
        if fs::symlink_metadata(&log).is_ok_and(|m| m.is_file() && m.len() > 0) {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
            let name = format!("{nanos:020}-{}", std::process::id());
            let path = self.usage_path(&format!(".usage.{name}"));
            fs::rename(&log, &path)?;
            segs.push((name, path));
        }
        // Each sealed log is read under an exclusive lock, which waits for any writer that opened it before the rename.
        let mut lines = Vec::new();
        let mut latest = vec![None; segs.len()];
        for (i, (_, path)) in segs.iter().enumerate() {
            let Some(f) = open_plain(path)? else { continue };
            if wait { f.lock()? } else if f.try_lock().is_err() { return Ok(()) }
            let mut s = String::new();
            (&f).read_to_string(&mut s)?;
            for line in s.lines().filter_map(use_line) {
                latest[i] = latest[i].max(Some(line.0));
                lines.push((i, line));
            }
        }
        let cutoff = now() - 2 * 86_400;
        let fold: Vec<bool> = latest.into_iter().map(|at| at.is_none_or(|t| t < cutoff)).collect();
        // Rows an earlier format kept inside the totals count once old enough, like any sealed line.
        let raw = std::mem::take(&mut t.raw);
        if !fold.contains(&true) && raw.iter().all(|l| l.0 >= cutoff) && still.len() == t.folded.len() { return Ok(()) }
        let (old, young): (Vec<_>, Vec<_>) = raw.into_iter().partition(|l| l.0 < cutoff);
        let shows = Shows::new(lines.iter().map(|(_, l)| l).chain(&old).chain(&young));
        for (_, l) in lines.iter().filter(|(i, _)| fold[*i]) { t.count(l, &shows) }
        for l in &old { t.count(l, &shows) }
        drop(shows);
        t.raw = young;
        t.folded = still.into_iter().chain(segs.iter().zip(&fold).filter(|(_, f)| **f).map(|((n, _), _)| n.clone())).collect();
        write_private(&total, t.write().as_bytes(), false)?;
        for ((_, path), _) in segs.iter().zip(&fold).filter(|(_, f)| **f) { let _ = fs::remove_file(path); }
        Ok(())
    }

    /// Every use ever counted: the small totals file plus the logs not folded yet, about two days of lines
    /// however long the store is used.
    fn usage_totals(&self) -> Result<Usage> {
        // Under the fold lock, so a fold never removes a log between reading the totals and reading the logs.
        let lock = fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(no_wait()).open(self.usage_path(".usage.lock"))?;
        ensure!(lock.metadata()?.is_file(), "usage lock is not a file");
        ensure!(try_for(&lock, false, 200, std::time::Duration::from_millis(10)), "a fold is still running");
        let mut t = Usage::read(&read_plain(&self.usage_path(".usage-total"))?);
        let mut lines = std::mem::take(&mut t.raw);
        for (name, path) in self.usage_segments()? {
            if !t.folded.contains(&segment_key(&name, &path)?) { lines.extend(read_plain(&path)?.lines().filter_map(use_line)) }
        }
        lines.extend(read_plain(&self.usage_path(".usage"))?.lines().filter_map(use_line));
        let shows = Shows::new(lines.iter());
        for l in &lines { t.count(l, &shows) }
        Ok(t)
    }
}

/// Take a shared or exclusive lock without blocking, trying `n` times `gap` apart.
fn try_for(f: &fs::File, shared: bool, n: u32, gap: std::time::Duration) -> bool {
    (0..n).any(|i| {
        if i > 0 { std::thread::sleep(gap) }
        if shared { f.try_lock_shared().is_ok() } else { f.try_lock().is_ok() }
    })
}

/// Open flags for files beside the store that a hook touches: never follow a link, never wait on a pipe.
fn no_wait() -> i32 { (rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW).bits() as i32 }

/// A file beside the store, opened for reading without following a link or waiting; a missing file is `None`
/// and anything but a regular file is an error.
fn open_plain(path: &Path) -> Result<Option<fs::File>> {
    match fs::OpenOptions::new().read(true).custom_flags(no_wait()).open(path) {
        Ok(f) => { ensure!(f.metadata()?.is_file(), "{} is not a regular file", path.display()); Ok(Some(f)) }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// How the totals name a sealed log once counted: by its name, or for the `old` log an earlier build sealed, by the
/// SHA-256 of its text, which that build recorded after counting it.
fn segment_key(name: &str, path: &Path) -> Result<String> {
    Ok(if name == "old" { hex(&Sha256::digest(read_plain(path)?.as_bytes())) } else { name.to_string() })
}

fn read_plain(path: &Path) -> Result<String> {
    let mut s = String::new();
    if let Some(f) = open_plain(path)? { (&f).read_to_string(&mut s)?; }
    Ok(s)
}

/// One usage line: time, action and memory ids; `None` for anything malformed.
type UseLine = (i64, String, String);

fn use_ids(ids: &str) -> impl Iterator<Item = &str> {
    ids.split(',').filter(|s| !s.is_empty())
}

fn use_line(l: &str) -> Option<UseLine> {
    let mut f = l.split(' ');
    let at = f.next()?.parse().ok().filter(|t| (0..=253_402_300_799).contains(t))?;
    let what = f.next().filter(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()))?;
    let ids = f.next().unwrap_or("");
    (f.next().is_none() && ids.bytes().all(|b| b == b',' || b.is_ascii_hexdigit())).then(|| (at, what.to_string(), ids.to_string()))
}

/// When each memory was opened with show, sorted, to ask whether a show follows an offer within a day.
struct Shows<'a>(std::collections::HashMap<&'a str, Vec<i64>>);

impl<'a> Shows<'a> {
    fn new(lines: impl Iterator<Item = &'a UseLine>) -> Self {
        let mut m: std::collections::HashMap<&str, Vec<i64>> = Default::default();
        for (at, what, ids) in lines { if what == "show" { for id in use_ids(ids) { m.entry(id).or_default().push(*at) } } }
        for v in m.values_mut() { v.sort_unstable() }
        Shows(m)
    }
    fn opened(&self, id: &str, at: i64) -> bool {
        self.0.get(id).is_some_and(|v| v.get(v.partition_point(|t| *t < at)).is_some_and(|t| *t - at <= 86_400))
    }
}

/// Lifetime usage: per day and action, the times it ran, the memories it touched, and for recall and search how
/// many shown memories there were and how many of them were opened within a day; plus the logs folded last.
#[derive(Default)]
struct Usage { folded: Vec<String>, days: std::collections::BTreeMap<(String, String), [u64; 4]>, raw: Vec<UseLine> }

impl Usage {
    /// Use for all time and for the last 7 days: how often each action ran, how many memories it touched, and
    /// how often a memory that recall or search showed was opened with show within a day; then each month.
    fn lines(&self) -> Vec<String> {
        use std::{collections::BTreeMap, fmt::Write};
        let Some((first, _)) = self.days.keys().next() else { return Vec::new() };
        let week = &fmt_time(now() - 6 * 86_400)[..10];
        let add = |sum: &mut [u64; 4], c: &[u64; 4]| { for (a, b) in sum.iter_mut().zip(c) { *a += b } };
        let (mut all, mut recent, mut counts) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        let mut out = vec![String::new(); 2];
        let mut rows = self.days.iter().peekable();
        while let Some(((day, _), _)) = rows.peek() {
            let month = &day[..7];
            while let Some(((day, what), c)) = rows.next_if(|((d, _), _)| d.starts_with(month)) {
                add(counts.entry(what.as_str()).or_default(), c);
                if day.as_str() >= week { add(recent.entry(what.as_str()).or_default(), c) }
            }
            if rows.peek().is_none() && month == &first[..7] { all = counts; break }
            let mut line = String::with_capacity(11 + counts.len() * 12);
            write!(line, "  {month}: ").unwrap();
            while let Some((w, c)) = counts.pop_first() {
                add(all.entry(w).or_default(), &c);
                write!(line, "{w} {}", c[0]).unwrap();
                if !counts.is_empty() { line += ", " }
            }
            out.push(line);
        }
        let line = |mut label: String, s: &BTreeMap<&str, [u64; 4]>| {
            label += ": ";
            for (i, (w, &[n, memories, ..])) in s.iter().enumerate() {
                if i > 0 { label += ", " }
                write!(label, "{w} {n}").unwrap();
                if memories > 0 { write!(label, " ({memories} memories)").unwrap() }
            }
            let mut sep = "; ";
            for w in ["recall", "search"] {
                if let Some(&[_, _, shown, opened]) = s.get(w) && shown > 0 {
                    write!(label, "{sep}{w} {opened} of {shown} opened ({:.0}%)", 100.0 * opened as f64 / shown as f64).unwrap();
                    sep = ", ";
                }
            }
            label
        };
        out[0] = line(format!("usage since {first}"), &all);
        out[1] = line("last 7 days".into(), &recent);
        out
    }

    /// Use per day up to today, oldest first, at least the last 30 days, idle days as zero: (day, times any
    /// action ran). Empty before the first use.
    fn per_day(&self, with_days: bool) -> Result<DayCounts> {
        let Some(first) = self.days.keys().find_map(|(day, _)| parse_time(day).ok()) else { return Ok(Vec::new()) };
        let end = parse_time(&fmt_time(now())[..10])?;
        // Summary callers still get the same date errors, but need no idle days.
        if !with_days { return Ok(Vec::new()) }
        let mut at = first.min(end - 29 * 86_400);
        let mut out = Vec::with_capacity(((end - at) / 86_400 + 1) as usize);
        let idle = |from, to| (from..to).step_by(86_400).map(|t| (fmt_time(t)[..10].to_string(), 0));
        let mut rows = self.days.iter().peekable();
        while let Some(((day, _), c)) = rows.next() {
            let Ok(date) = parse_time(day) else { continue };
            let mut count = c[0];
            while let Some((_, c)) = rows.next_if(|((d, _), _)| d == day) { count += c[0] }
            if date <= end {
                out.extend(idle(at, date));
                out.push((day.clone(), count));
                at = date + 86_400;
            }
        }
        out.extend(idle(at, end + 86_400));
        Ok(out)
    }
    /// Rows that do not parse are skipped, so a damaged file loses those counts, never the rest.
    fn read(text: &str) -> Self {
        let mut u = Usage::default();
        'rows: for l in text.lines() {
            let mut f = l.split(' ');
            match f.next() {
                Some("raw") => u.raw.extend(l.strip_prefix("raw ").and_then(use_line)),
                Some("folded") => u.folded = f.filter(|n| !n.is_empty()).map(str::to_string).collect(),
                Some("day") => {
                    let (Some(day), Some(what)) = (f.next(), f.next()) else { continue };
                    if day.len() != 10 || !day.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() }) { continue }
                    let mut n = [0; 4];
                    for count in &mut n {
                        let Some(value) = f.next().and_then(|s| s.parse::<u64>().ok()) else { continue 'rows };
                        *count = value;
                    }
                    if f.next().is_some() { continue }
                    let c = u.days.entry((day.to_string(), what.to_string())).or_default();
                    for (a, b) in c.iter_mut().zip(n) { *a = a.saturating_add(b) }
                }
                _ => {}
            }
        }
        u
    }

    fn write(&self) -> String {
        use std::fmt::Write as _;
        // A typical day row or folded name takes about 32 bytes.
        let mut s = String::with_capacity(32 * (1 + self.folded.len() + self.days.len() + self.raw.len()));
        s.push_str("mememory usage 2\nfolded ");
        for (i, name) in self.folded.iter().enumerate() {
            if i != 0 { s.push(' ') }
            s.push_str(name);
        }
        s.push('\n');
        for ((day, what), [runs, touched, shown, opened]) in &self.days {
            writeln!(s, "day {day} {what} {runs} {touched} {shown} {opened}").unwrap();
        }
        for (at, what, ids) in &self.raw {
            let mut ids = use_ids(ids);
            write!(s, "raw {at} {what} {}", ids.next().unwrap_or("")).unwrap();
            for id in ids { s.push(','); s.push_str(id) }
            s.push('\n')
        }
        s
    }

    fn count(&mut self, (at, what, ids): &UseLine, shows: &Shows) {
        let c = self.days.entry((fmt_time(*at)[..10].to_string(), what.clone())).or_default();
        c[0] += 1;
        let offered = what == "recall" || what == "search";
        for id in use_ids(ids) {
            c[1] += 1;
            if offered {
                c[2] += 1;
                c[3] += u64::from(shows.opened(id, *at));
            }
        }
    }
}

// SQLite emits VCheck only for virtual tables with an integrity callback.
// For FTS5 that callback runs the same check as the explicit command.
fn pragma_checks_fts(conn: &Connection, table: &str) -> Result<bool> {
    let fts5: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name=?1 AND sql GLOB 'CREATE VIRTUAL TABLE ' || ?1 || ' USING fts5(*)')",
        [table], |r| r.get(0))?;
    if !fts5 { return Ok(false) }
    let Ok(mut plan) = conn.prepare(&format!("EXPLAIN PRAGMA main.integrity_check('{table}')")) else { return Ok(false) };
    let mut rows = plan.query([])?;
    while let Some(row) = rows.next()? {
        if row.get_ref(1)?.as_str()? == "VCheck" { return Ok(true) }
    }
    Ok(false)
}

fn rows_match(stored: &Connection, replay: &Connection, sql: &str) -> Result<bool> {
    use rusqlite::types::ValueRef;
    let mut stored = stored.prepare(sql)?;
    let mut replay = replay.prepare(sql)?;
    let columns = replay.column_count();
    if stored.column_count() != columns { return Ok(false) }
    let mut stored = stored.query([])?;
    let mut replay = replay.query([])?;
    loop {
        let (a, b) = match (stored.next()?, replay.next()?) {
            (Some(a), Some(b)) => (a, b),
            (None, None) => return Ok(true),
            _ => return Ok(false),
        };
        for i in 0..columns {
            let equal = match (a.get_ref(i)?, b.get_ref(i)?) {
                (ValueRef::Real(x), ValueRef::Real(y)) => x.to_bits() == y.to_bits(),
                (x, y) => x == y,
            };
            if !equal { return Ok(false) }
        }
    }
}

fn valid_word(s: &str) -> bool { !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && !looks_secret(s) }

/// Accept a name of a current memory, a 12-digit id, or a unique id prefix.
fn resolve(conn: &Connection, s: &str) -> Result<i64> {
    if let Some(id) = conn.prepare_cached("SELECT id FROM memories WHERE name=?1 AND valid_to IS NULL")?.query_row([s], |r| r.get::<_, i64>(0)).optional()? {
        return Ok(id);
    }
    ensure!((4..=12).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()), "no memory named {s}");
    let span = 1_i64 << (4 * (12 - s.len()));
    let lo = i64::from_str_radix(s, 16)? * span;
    let mut stmt = conn.prepare_cached("SELECT id FROM memories WHERE id BETWEEN ?1 AND ?2 LIMIT 2")?;
    let mut ids = stmt.query_map([lo, lo + span - 1], |r| r.get::<_, i64>(0))?;
    let Some(id) = ids.next().transpose()? else { bail!("no memory matches {s}") };
    ensure!(ids.next().transpose()?.is_none(), "{s} matches more than one memory");
    Ok(id)
}

/// The stored record of a memory, read from the event that created it.
fn memory_record(conn: &Connection, id: i64, seq: i64) -> Result<Value> {
    let mut stmt = conn.prepare_cached("SELECT op, body FROM events WHERE seq=?1")?;
    let mut rows = stmt.query([seq])?;
    let row = rows.next()?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    decode_memory_record(row, id, seq)
}

fn decode_memory_record(row: &rusqlite::Row<'_>, id: i64, seq: i64) -> Result<Value> {
    let op: String = row.get(0)?;
    let data = row.get_ref(1)?;
    let bytes = data.as_blob().map_err(|_| rusqlite::Error::InvalidColumnType(1, "body".into(), data.data_type()))?;
    let mut v: Value = serde_json::from_slice(&unpack(bytes)?)?;
    let rec = if op == "supersede" { v.get_mut("new").map(Value::take).unwrap_or_default() } else { v };
    ensure!(rec["id"].as_i64() == Some(id), "event {seq} does not hold memory {}", hex_id(id));
    Ok(rec)
}

/// Sign and insert one event; returns its sequence number and the new head.
fn append(conn: &Connection, key: &[u8], actor: &str, op: &str, body: &Value, at: i64,
    compressor: &mut Option<zstd::bulk::Compressor<'static>>) -> Result<(i64, [u8; 32])> {
    let mut stored = Vec::with_capacity(64);
    stored.push(0);
    serde_json::to_writer(&mut stored, body)?;
    // Keep the storage marker out of the signed JSON.
    let raw = &stored[1..];
    let head: Vec<u8> = conn.query_row("SELECT v FROM meta WHERE k='head'", [], |r| r.get(0)).optional()?.unwrap_or_else(|| vec![0u8; 32]);
    let seq: i64 = conn.query_row("SELECT coalesce(max(seq), 0) + 1 FROM events", [], |r| r.get(0))?;
    let (next, mac) = chain(key, &head, seq, at, actor, op, raw);
    if raw.len() > COMPRESS_OVER {
        let mut compressed = std::io::Cursor::new(Vec::new());
        compressed.get_mut().try_reserve_exact(1 + zstd::compress_bound(raw.len()))?;
        compressed.write_all(&[1])?;
        let encoder = match compressor { Some(c) => c, None => compressor.insert(zstd::bulk::Compressor::new(9)?) };
        encoder.compress_to_buffer(raw, &mut compressed)?;
        // Release the workspace of an unusually large event before indexing it.
        if raw.len() > 64 << 10 { *compressor = None }
        stored = compressed.into_inner();
    }
    conn.prepare_cached("INSERT INTO events(seq, at, actor, op, body, mac) VALUES (?1,?2,?3,?4,?5,?6)")?.execute(params![seq, at, actor, op, stored, &mac[..]])?;
    conn.prepare_cached("INSERT INTO meta(k, v) VALUES ('head', ?1) ON CONFLICT(k) DO UPDATE SET v=excluded.v")?.execute([&next[..]])?;
    Ok((seq, next))
}

/// Apply one event to the derived tables. Used by writes and by replay.
/// Replay derives the search row ids from the reconstructed memories.
fn apply(conn: &Connection, seq: i64, at: i64, op: &str, b: &Value, text: bool) -> Result<()> {
    let i = |v: &Value, k: &str| v.get(k).and_then(Value::as_i64);
    match op {
        "add" => insert_memory(conn, seq, at, b, text)?,
        "supersede" => {
            let (old, new) = (i(b, "old").context("supersede without old")?, &b["new"]);
            let new_id = i(new, "id").context("supersede without new id")?;
            let ends = i(new, "valid_from").unwrap_or(at);
            let n = conn.prepare_cached("UPDATE memories SET valid_to=?2, superseded_by=?3 WHERE id=?1 AND valid_to IS NULL AND valid_from <= ?2")?.execute(params![old, ends, new_id])?;
            ensure!(n == 1, "event {seq}: {} is not a current memory, or the new version would start before it", hex_id(old));
            insert_memory(conn, seq, at, new, text)?;
            conn.prepare_cached("INSERT OR IGNORE INTO links(src, rel, dst) SELECT src, rel, ?2 FROM links WHERE dst=?1 AND rel != 'supersedes'")?.execute([old, new_id])?;
            conn.prepare_cached("INSERT OR IGNORE INTO links(src, rel, dst) SELECT ?2, rel, dst FROM links WHERE src=?1 AND rel != 'supersedes'")?.execute([old, new_id])?;
            conn.prepare_cached("INSERT OR IGNORE INTO links(src, rel, dst) VALUES (?1, 'supersedes', ?2)")?.execute([new_id, old])?;
        }
        "retire" => { conn.prepare_cached("UPDATE memories SET valid_to=?2 WHERE id=?1 AND valid_to IS NULL")?.execute(params![i(b, "id"), at])?; }
        "link" => { conn.prepare_cached("INSERT OR IGNORE INTO links(src, rel, dst) VALUES (?1,?2,?3)")?.execute(params![i(b, "src"), b["rel"].as_str(), i(b, "dst")])?; }
        "unlink" => { conn.prepare_cached("DELETE FROM links WHERE src=?1 AND rel=?2 AND dst=?3")?.execute(params![i(b, "src"), b["rel"].as_str(), i(b, "dst")])?; }
        "tag" => {
            let id = i(b, "id").context("tag without id")?;
            let (kind, title, name, tags, mseq): (String, String, Option<String>, String, i64) = conn
                .prepare_cached("SELECT kind, title, name, tags, seq FROM memories WHERE id=?1")?
                .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
            let mut all: Vec<&str> = tags.split(' ').filter(|t| !t.is_empty()).chain(b["tag"].as_str()).collect();
            all.sort();
            all.dedup();
            let tags = all.join(" ");
            conn.prepare_cached("UPDATE memories SET tags=?2 WHERE id=?1")?.execute(params![id, tags])?;
            if text {
                let rec = memory_record(conn, id, mseq)?;
                index(conn, id, &kind, &title, rec["body"].as_str().unwrap_or(""), &tags, name.as_deref(), true)?;
            }
        }
        other => bail!("unknown event op {other}"),
    }
    Ok(())
}

fn insert_memory(conn: &Connection, seq: i64, at: i64, r: &Value, text: bool) -> Result<()> {
    let id = r["id"].as_i64().context("memory without id")?;
    let fields = r["tags"].as_array().into_iter().flatten().filter_map(Value::as_str);
    let mut tags = String::with_capacity(fields.clone().map(|t| t.len() + 1).sum::<usize>().saturating_sub(1));
    for (i, tag) in fields.enumerate() {
        if i != 0 { tags.push(' ') }
        tags.push_str(tag);
    }
    let (kind, title, name) = (r["kind"].as_str().unwrap_or(""), r["title"].as_str().unwrap_or(""), r["name"].as_str());
    conn.prepare_cached("INSERT INTO memories(id, name, kind, title, tags, valid_from, seq) VALUES (?1,?2,?3,?4,?5,?6,?7)")?
        .execute(params![id, name, kind, title, tags, r["valid_from"].as_i64().unwrap_or(at), seq])?;
    for l in r["links"].as_array().into_iter().flatten() {
        conn.prepare_cached("INSERT OR IGNORE INTO links(src, rel, dst) VALUES (?1,?2,?3)")?.execute(params![id, l[0].as_str(), l[1].as_i64()])?;
    }
    if text { index(conn, id, kind, title, r["body"].as_str().unwrap_or(""), &tags, name, false)? }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn index(conn: &Connection, id: i64, kind: &str, title: &str, body: &str, tags: &str, name: Option<&str>, replace: bool) -> Result<()> {
    macro_rules! statements {
        ($table:literal) => { (
            concat!("DELETE FROM ", $table, " WHERE rowid=?1"),
            concat!("INSERT INTO ", $table, "(rowid, title, body, tags, name) VALUES (?1,?2,?3,?4,?5)"),
        ) };
    }
    let (delete, insert) = if kind == "event" { statements!("fts_events") } else { statements!("fts") };
    if replace { conn.prepare_cached(delete)?.execute([id])?; }
    conn.prepare_cached(insert)?.execute(params![id, title, body, tags, name.unwrap_or("")])?;
    Ok(())
}

/// The event an older build signed for this queued file before a crash left the file behind: one at its exact
/// requested ID (those builds never moved an ID), signed before this drain, matching it, and not already
/// claimed by another queued file's receipt.
fn signed_by_older_build(conn: &Connection, rec: &Value, actor: &str, at: i64, before: i64) -> Result<Option<i64>> {
    let found: Option<(i64, Vec<u8>)> = conn.prepare_cached("SELECT e.seq, e.body FROM memories m JOIN events e ON e.seq=m.seq
        WHERE m.id=?1 AND e.op='add' AND e.actor=?2 AND e.at=?3 AND e.seq<=?4 AND NOT EXISTS (SELECT 1 FROM queue_receipts WHERE seq=e.seq)")?
        .query_row(params![rec["id"].as_i64(), actor, at, before], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    let Some((seq, body)) = found else { return Ok(None) };
    Ok((serde_json::from_slice::<Value>(&unpack(&body)?)? == *rec).then_some(seq))
}

/// A file name the queue writes: at least 20 digits of time, a dash, then 32 hex digits (12 from older
/// builds). Returns the digit count, so names sort in time order.
fn queued_name(name: &[u8]) -> Option<usize> {
    let digits = name.iter().take_while(|b| b.is_ascii_digit()).count();
    let hex = &name[digits..];
    (digits >= 20 && hex.first() == Some(&b'-') && matches!(hex.len() - 1, 12 | 32)
        && hex[1..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))).then_some(digits)
}

/// Choose an ID under the write lock. Foreground writes can reuse an identical memory.
fn assign_id(conn: &Connection, rec: &mut Value, reuse_identical: bool) -> Result<(i64, bool)> {
    let mut id = rec["id"].as_i64().context("memory without id")?;
    let mut lookup = conn.prepare_cached("SELECT seq FROM memories WHERE id=?1")?;
    while let Some(seq) = lookup.query_row([id], |r| r.get(0)).optional()? {
        if reuse_identical {
            let stored = memory_record(conn, id, seq)?;
            if ["kind", "title", "body"].iter().all(|&field| stored[field] == rec[field]) { return Ok((id, true)) }
        }
        id = id.wrapping_add(1) & 0xffff_ffff_ffff;
        rec["id"] = id.into();
    }
    Ok((id, false))
}

/// Validate fields and build the stored record, with an id derived from kind, title and body.
fn record(conn: &Connection, f: Fields) -> Result<Value> {
    let kind = f.kind.context("--kind is required")?;
    let title = f.title.context("--title is required")?;
    let body = f.body.unwrap_or_default();
    ensure!(valid_word(&kind), "kind uses letters, digits, dot, dash or underscore");
    let mut tags = f.tags;
    tags.retain(|t| !t.is_empty());
    ensure!(tags.iter().all(|t| valid_word(t)), "tags use letters, digits, dot, dash or underscore");
    if let Some(n) = &f.name { ensure!(valid_word(n) && !n.eq_ignore_ascii_case("memory"), "names use letters, digits, dot, dash or underscore, and MEMORY is reserved") }
    for text in [Some(&title), Some(&body), f.source.as_ref()].into_iter().flatten() {
        ensure!(!looks_secret(text), "refusing to store text that looks like a secret");
    }
    let mut seed = Sha256::new();
    for part in [kind.as_bytes(), &[0], title.as_bytes(), &[0], body.as_bytes()] { seed.update(part) }
    if kind == "event" { write!(seed, "\0{}\0{}", SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(), std::process::id())? }
    let d = seed.finalize();
    tags.sort();
    tags.dedup();
    let mut v = json!({"id": i64::from_be_bytes([0, 0, d[0], d[1], d[2], d[3], d[4], d[5]]), "kind": kind, "title": title, "body": body, "tags": tags});
    if let Some(n) = f.name { v["name"] = json!(n) }
    if let Some(s) = f.source { v["source"] = json!(s) }
    if let Some(t) = f.valid_from { v["valid_from"] = json!(parse_time(&t)?) }
    if !f.links.is_empty() {
        let links = f.links.iter().map(|l| {
            let (rel, dst) = l.split_once(':').context("--link takes REL:TARGET")?;
            ensure!(valid_word(rel), "link names use letters, digits, dot, dash or underscore");
            Ok(json!([rel, resolve(conn, dst)?]))
        }).collect::<Result<Vec<_>>>()?;
        v["links"] = json!(links);
    }
    Ok(v)
}

/// Next head hash and the 16-byte HMAC-SHA256 signature for an event.
fn chain(key: &[u8], head: &[u8], seq: i64, at: i64, actor: &str, op: &str, raw: &[u8]) -> ([u8; 32], [u8; 16]) {
    let mut h = Sha256::new();
    for part in [head, &seq.to_be_bytes(), &at.to_be_bytes(), actor.as_bytes(), &[0], op.as_bytes(), &[0], raw] { h.update(part) }
    let next: [u8; 32] = h.finalize().into();
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&hmac(key, &next)[..16]);
    (next, mac)
}

fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 { k[..32].copy_from_slice(&Sha256::digest(key)) } else { k[..key.len()].copy_from_slice(key) }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn unpack(stored: &[u8]) -> Result<Cow<'_, [u8]>> {
    unpack_into(stored, None)
}

fn unpack_into<'a>(stored: &'a [u8], scratch: Option<&'a mut Vec<u8>>) -> Result<Cow<'a, [u8]>> {
    match stored.split_first() {
        Some((0, rest)) => Ok(Cow::Borrowed(rest)),
        Some((1, rest)) => {
            // One context per thread: making one per event cost most of a replay's decompression time.
            thread_local! { static DCTX: std::cell::RefCell<Option<zstd::bulk::Decompressor<'static>>> = const { std::cell::RefCell::new(None) }; }
            match zstd::zstd_safe::get_frame_content_size(rest) {
                Ok(Some(n)) if n <= 64 << 20 => DCTX.with_borrow_mut(|d| {
                    let d = match d { Some(d) => d, None => d.insert(zstd::bulk::Decompressor::new()?) };
                    // Keep large events short lived. Preserve the exact output limit and multi-frame errors.
                    if let Some(buf) = scratch && n <= 64 << 10
                        && zstd::zstd_safe::find_frame_compressed_size(rest) == Ok(rest.len()) {
                        let size = n as usize;
                        if size > buf.len() {
                            buf.try_reserve_exact(size - buf.len()).map_err(|_| std::io::Error::from(ErrorKind::OutOfMemory))?;
                            buf.resize(size, 0);
                        }
                        let written = d.decompress_to_buffer(rest, &mut buf[..size])?;
                        return Ok(Cow::Borrowed(&buf[..written]))
                    }
                    Ok(Cow::Owned(d.decompress(rest, n as usize)?))
                }),
                _ => Ok(Cow::Owned(zstd::stream::decode_all(rest)?)),
            }
        }
        _ => bail!("unknown body encoding"),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

pub fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) }

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * ((m + 9) % 12) + 2) / 5 + d - 1 - 719_468
}

/// Unix seconds to YYYY-MM-DDTHH:MM:SSZ (Howard Hinnant's civil date algorithm).
pub fn fmt_time(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", yoe + era * 400 + i64::from(m <= 2), rem / 3600, rem % 3600 / 60, rem % 60)
}

/// YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ to Unix seconds; impossible dates are rejected.
pub fn parse_time(s: &str) -> Result<i64> {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).is_some_and(|x| x.iter().all(u8::is_ascii_digit));
    ensure!((s.len() == 10 || (s.len() == 20 && b[10] == b'T' && b[13] == b':' && b[16] == b':' && b[19] == b'Z' && digits(11..13) && digits(14..16) && digits(17..19))) && b[4] == b'-' && b[7] == b'-' && digits(0..4) && digits(5..7) && digits(8..10),
        "dates are YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ, got {s}");
    let n = |a: usize, e: usize| -> Result<i64> { Ok(s[a..e].parse::<i64>()?) };
    let (y, m, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let (hh, mm, ss) = if s.len() == 20 { (n(11, 13)?, n(14, 16)?, n(17, 19)?) } else { (0, 0, 0) };
    let last_day = match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    ensure!((1..=last_day).contains(&d) && hh < 24 && mm < 60 && ss < 60, "{s} is not a real date");
    Ok(days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn split_frontmatter(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix("---\n")?;
    let end = rest.find("\n---")?;
    Some((&rest[..end], rest[end + 4..].trim_start_matches('\n')))
}

fn front_value(front: &str, key: &str) -> Option<String> {
    front.lines().find_map(|line| line.trim_start().strip_prefix(key)?.strip_prefix(':').map(yaml_unstr))
}

fn wiki_links(body: &str) -> impl Iterator<Item = Box<str>> {
    body.split("[[").skip(1).filter_map(|s| s.split_once("]]").map(|(t, _)| t.trim().into()))
}

fn yaml_str(s: &str) -> Cow<'_, str> {
    use std::fmt::Write as _;
    let quote = s.starts_with(['-', '[', '{', '*', '&', '!', '|', '>', '\''])
        || s.chars().any(|c| matches!(c, '"' | ':' | '#') || c.is_control());
    if !quote { return Cow::Borrowed(s) }
    // Double quoted, with every control character escaped, so the value stays on one line.
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => write!(out, "\\x{:02X}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    Cow::Owned(out)
}

/// The value `yaml_str` wrote, or an agent wrote in YAML's double quoted form: exactly the outer quotes go, and
/// each escape (`\"`, `\\`, `\n`, `\t`, `\xXX`, `\uXXXX`, `\UXXXXXXXX` and the rest) becomes its character.
fn yaml_unstr(v: &str) -> String {
    let v = v.trim();
    let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else { return v.to_string() };
    let (mut out, mut chars) = (String::with_capacity(inner.len()), inner.chars());
    while let Some(c) = chars.next() {
        if c != '\\' { out.push(c); continue }
        let Some(e) = chars.next() else { break };
        let hex = |n: usize, chars: &mut std::str::Chars| { let h: String = chars.by_ref().take(n).collect(); u32::from_str_radix(&h, 16).ok().and_then(char::from_u32) };
        out.extend(match e {
            'n' => Some('\n'), 't' => Some('\t'), 'r' => Some('\r'), '0' => Some('\0'), 'a' => Some('\x07'), 'b' => Some('\x08'),
            'e' => Some('\x1b'), 'f' => Some('\x0c'), 'v' => Some('\x0b'), '_' => Some('\u{a0}'), 'N' => Some('\u{85}'),
            'L' => Some('\u{2028}'), 'P' => Some('\u{2029}'), 'x' => hex(2, &mut chars), 'u' => hex(4, &mut chars), 'U' => hex(8, &mut chars),
            other => Some(other),
        });
    }
    out
}

/// Atomic replace; a symlink at the destination is replaced, never followed.
fn write_if_changed(path: &Path, text: &str) -> Result<()> {
    let data = text.as_bytes();
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() == data.len() as u64)
        && let Ok(Some(mut file)) = open_plain(path)
    {
        let mut buf = [0; 8192];
        let mut rest = data;
        loop {
            match file.read(&mut buf) {
                Ok(0) if rest.is_empty() => return Ok(()),
                Ok(n) if n != 0 && rest.starts_with(&buf[..n]) => rest = &rest[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                _ => break,
            }
        }
    }
    write_private(path, data, false)
}

/// Version 1 to 3: verify the old chain with the existing key and, while holding the old
/// file's exclusive lock, replay it into a new file in one transaction, verify that, keep a
/// hard linked backup and atomically rename the new file into place.
fn migrate_v1(path: &Path) -> Result<()> {
    let tmp = path.with_extension("migrating.db");
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)
        .with_context(|| format!("{} exists: another migration is running, or remove it after a crash", tmp.display()))?;
    let result = migrate_v1_into(path, &tmp);
    if result.is_err() { for s in ["", "-wal", "-shm"] { let _ = fs::remove_file(format!("{}{s}", tmp.display())); } }
    result
}

fn migrate_v1_into(path: &Path, tmp: &Path) -> Result<()> {
    let old = Connection::open(path)?;
    old.busy_timeout(std::time::Duration::from_secs(10))?;
    old.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); BEGIN EXCLUSIVE;")?;
    let key = fs::read_to_string(key_path()).context("the signing key is needed to verify the old log")?.trim().as_bytes().to_vec();
    let mut store = Store::open_at(tmp.to_path_buf())?;
    let id = |v: &Value| -> Result<i64> { Ok(i64::from_str_radix(v.as_str().context("v1 id")?, 16)?) };
    let fix = |tx: &Connection, r: &Value| -> Result<Value> {
        let mut v = json!({"id": id(&r["id"])?, "kind": r["kind"], "title": r["title"], "body": r["body"], "tags": r["tags"]});
        for k in ["name", "source"] { if r[k].is_string() { v[k] = r[k].clone() } }
        if let Some(t) = r["valid_from"].as_str() { v["valid_from"] = json!(parse_time(t)?) }
        // v1 links hold a name or an id; resolve them the same way the CLI does.
        let links = r["links"].as_array().into_iter().flatten().map(|l| Ok(json!([l[0], resolve(tx, l[1].as_str().context("v1 link")?)?]))).collect::<Result<Vec<_>>>()?;
        if !links.is_empty() { v["links"] = json!(links) }
        Ok(v)
    };
    {
        let tx = store.conn.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let mut stmt = old.prepare("SELECT seq, at, actor, op, body, prev, hash, mac FROM events ORDER BY seq")?;
        let mut rows = stmt.query([])?;
        let mut prev = "0".repeat(64);
        while let Some(r) = rows.next()? {
            let (seq, at, actor, op, body, p, h, m): (i64, String, String, String, String, String, String, String) =
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?);
            ensure!(p == prev && hex(&Sha256::digest(format!("{p}\n{at}\n{actor}\n{op}\n{body}").as_bytes())) == h && hex(&hmac(&key, h.as_bytes())) == m,
                "v1 event {seq} fails verification; migration stopped and nothing was changed");
            prev = h;
            let b: Value = serde_json::from_str(&body)?;
            let nb = match op.as_str() {
                "add" => fix(&tx, &b)?,
                "supersede" => json!({"old": id(&b["old"])?, "new": fix(&tx, &b["new"])?}),
                "retire" => json!({"id": id(&b["id"])?, "reason": b["reason"]}),
                "link" | "unlink" => json!({"src": id(&b["src"])?, "rel": b["rel"], "dst": id(&b["dst"])?}),
                "tag" => json!({"id": id(&b["id"])?, "tag": b["tag"]}),
                other => bail!("unknown v1 op {other}"),
            };
            let at = parse_time(&at)?;
            let (s, _) = append(&tx, &key, &actor, &op, &nb, at, &mut None)?;
            apply(&tx, s, at, &op, &nb, true)?;
        }
        tx.commit()?;
    }
    store.check(false)?;
    let (seq, head): (Option<i64>, Option<Vec<u8>>) = store.conn.query_row("SELECT max(seq), (SELECT v FROM meta WHERE k='head') FROM events", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    drop(store);
    fs::hard_link(path, path.with_extension(format!("v1-{}.db", now())))?;
    fs::rename(tmp, path)?;
    drop(old);
    if let (Some(seq), Some(head)) = (seq, head) {
        write_private(&Store::open_at(path.to_path_buf())?.anchor_path(), format!("{seq} {}\n", hex(&head)).as_bytes(), true)?;
    }
    Ok(())
}

/// At most `max` characters, cut at a word and marked with an ellipsis.
pub fn clip(s: &str, max: usize) -> String {
    // Count short titles in bulk. The usual 100 Unicode scalars need at most 400 bytes.
    if s.len() <= max || (s.len() <= 400 && s.chars().count() <= max) { return s.to_string() }
    let Some((end, _)) = s.char_indices().nth(max) else { return s.to_string() };
    let cut = &s[..end];
    let word = cut.rsplit_once(' ').map_or(cut, |(a, _)| a);
    [word.trim_end_matches([',', ';', ':']), "…"].concat()
}

impl Store {
    /// Recall only when one memory clearly stands out: the best score must beat the mean of the next nine by
    /// `gap`, so fewer than ten memories never recall. Small talk scores flat, a real question peaks. Returns the best match and any within 0.03 of it.
    pub fn recall_peak(&mut self, query: &str, limit: usize, gap: f32) -> Result<Vec<(Hit, f32)>> {
        if query.trim().is_empty() || flag("MEM_NO_VECTORS") { return Ok(Vec::new()) }
        // Scope and retirement can only reduce the number of eligible vectors.
        if let Ok(None) = self.conn.query_row("SELECT 1 FROM vectors LIMIT 1 OFFSET 9", [], |_| Ok(())).optional() { return Ok(Vec::new()) }
        let hits = self.recall_made(query, 10, f32::MIN)?;
        let Some(top) = hits.first().map(|h| h.1) else { return Ok(hits) };
        let rest = &hits[1..];
        if rest.len() < 9 || top - rest.iter().map(|h| h.1).sum::<f32>() / (rest.len() as f32) < gap { return Ok(Vec::new()) }
        Ok(hits.into_iter().filter(|h| h.1 >= top - 0.03).take(limit).collect())
    }
}

/// A replacement changes the inode. Editing a file and restoring its modification time still changes its inode change time.
fn stamp(m: &fs::Metadata) -> Value {
    use std::os::unix::fs::MetadataExt;
    json!([m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()])
}

/// Keep the `n` best scores, best first.
fn top(best: &mut Vec<(f32, i64)>, n: usize) {
    if best.len() > n { best.select_nth_unstable_by(n, |a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1))); best.truncate(n) }
}

/// An exclusive lock on a memory folder, held until the returned file closes. The lock file is never followed
/// through a link or waited on as a pipe, and another sync is waited for two seconds at most.
fn lock_export_dir(dir: &Path) -> Result<fs::File> {
    fs::create_dir_all(dir)?;
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    let f = fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(flags).open(dir.join(".mem-export.lock"))?;
    ensure!(f.metadata()?.is_file(), "{} is not a regular file", dir.join(".mem-export.lock").display());
    for _ in 0..200 {
        if f.try_lock().is_ok() { return Ok(f) }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    bail!("another sync of {} is still running", dir.display())
}
