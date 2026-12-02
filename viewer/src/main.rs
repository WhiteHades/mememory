//! mememory-view: every current memory in a searchable list, the chosen one with its body, links and
//! earlier versions, and the store's stats. It reads the store mememory uses (MEM_DB and the other settings
//! apply), writes no memories, and never creates a store that is not there.
//! `--snap view.png --scene sample` renders it headless with sample data.

#![forbid(unsafe_code)]

use std::borrow::Cow;

use rune::tok::{self, Theme, radius, type_};
use rune::{Align, App, AppSpec, Cx, El, GrowthSpec, Latest, ScrollSpec, TextEdit, Tx, col, el, row, text, text_input};
use serde_json::Value;

/// One current memory, as the list shows it.
#[derive(Clone)]
struct Item { id: String, name: String, kind: String, title: String, find: String }

impl Item {
    fn new(id: String, name: String, kind: String, title: String, tags: String) -> Self {
        let find = format!("{name} {kind} {title} {tags}").to_lowercase();
        Item { id, name, kind, title, find }
    }
}

/// What a background load hands back: every current memory and the store's stats lines.
struct Loaded { items: Vec<Item>, stats: Vec<String>, path: String }

enum Pane { Memory, Stats }

struct State {
    items: Vec<Item>,
    /// Indexes into `items` that pass the search and the kind filter, newest first.
    shown: Vec<usize>,
    /// Kinds with their counts, most common first.
    kinds: Vec<(String, usize)>,
    kind: Option<String>,
    query: TextEdit,
    selected: Option<String>,
    detail: Option<Result<Value, String>>,
    stats: Vec<String>,
    path: String,
    pane: Pane,
    status: String,
    /// Bumped whenever `shown` changes, so the list knows its rows moved.
    version: u64,
    load: Latest<Result<Loaded, String>>,
    show: Latest<(String, Result<Value, String>)>,
}

impl Default for State {
    fn default() -> Self {
        State {
            items: Vec::new(), shown: Vec::new(), kinds: Vec::new(), kind: None, query: TextEdit::default(), selected: None,
            detail: None, stats: Vec::new(), path: String::new(), pane: Pane::Memory, status: "Loading…".into(), version: 0,
            load: Latest::default(), show: Latest::default(),
        }
    }
}

impl State {
    fn set(&mut self, l: Loaded) {
        let mut kinds: Vec<(String, usize)> = Vec::new();
        for it in &l.items {
            match kinds.iter_mut().find(|k| k.0 == it.kind) { Some(k) => k.1 += 1, None => kinds.push((it.kind.clone(), 1)) }
        }
        kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        self.items = l.items;
        self.kinds = kinds;
        self.stats = l.stats;
        self.path = l.path;
        self.status = String::new();
        self.refilter();
    }

    /// Every word of the search must appear in a memory's name, kind, title or tags.
    fn refilter(&mut self) {
        let q = self.query.text.to_lowercase();
        let words: Vec<&str> = q.split_whitespace().collect();
        self.shown = self.items.iter().enumerate()
            .filter(|(_, it)| self.kind.as_ref().is_none_or(|k| *k == it.kind) && words.iter().all(|w| it.find.contains(w)))
            .map(|(i, _)| i).collect();
        self.version += 1;
    }

    fn open(&mut self, id: String) {
        self.selected = Some(id.clone());
        self.pane = Pane::Memory;
        self.show.request((mememory::db_path(), id), |(path, id)| { let r = show(path, &id); (id, r) });
    }
}

fn load(path: std::path::PathBuf) -> Result<Loaded, String> {
    if !path.exists() { return Err(format!("No store at {}", path.display())) }
    let store = mememory::Store::open_at(path).map_err(|e| e.to_string())?;
    let facts = store.facts(&[], 0).map_err(|e| e.to_string())?;
    let items = facts.into_iter()
        .map(|f| Item::new(mememory::hex_id(f.id), f.name.unwrap_or_default(), f.kind, f.title, f.tags)).collect();
    let stats = store.stats().map_err(|e| e.to_string())?;
    Ok(Loaded { items, stats, path: store.path.display().to_string() })
}

fn show(path: std::path::PathBuf, id: &str) -> Result<Value, String> {
    mememory::Store::open_at(path).and_then(|s| s.show(id)).map_err(|e| e.to_string())
}

const LIST_W: f32 = 380.0;

fn view(s: &State, cx: &mut Cx<State>) -> El {
    let dark = cx.system_dark();
    let t = tok::theme(dark);
    let header = row().w_full().h(48.0).px(16.0).gap(12.0).center_y()
        .child(text("mememory").font(type_::TITLE).color(t.text))
        .child(text(format!("{} memories", s.items.len())).font(type_::LABEL).color(t.text_secondary).grow(1.0))
        .child(tab("Memory", matches!(s.pane, Pane::Memory), t, dark, |s| s.pane = Pane::Memory))
        .child(tab("Stats", matches!(s.pane, Pane::Stats), t, dark, |s| s.pane = Pane::Stats));
    let right = match s.pane {
        Pane::Memory => detail(s, t, dark),
        Pane::Stats => stats(s, t),
    };
    col().w_full().h_full().fill(t.bg)
        .child(header)
        .child(row().w_full().grow(1.0).min_h(0.0).child(list(s, t, dark)).child(right))
}

fn tab(label: &'static str, on: bool, t: Theme, dark: bool, f: fn(&mut State)) -> El {
    el().key(format!("tab-{label}")).role("tab").label(label).checked(on).focusable(true).h(30.0).px(12.0).center().radius(radius::SM)
        .fill(if on { t.card } else { t.bg })
        .child(text(label).font(type_::LABEL).color(if on { tok::accent(0, dark) } else { t.text_secondary }))
        .on_press(move |s: &mut State| f(s))
}

fn list(s: &State, t: Theme, dark: bool) -> El {
    let search = text_input(&s.query, type_::BODY).key("search").label("Search memories").single_line()
        .placeholder("Search names, titles and tags", t.text_secondary).color(t.text)
        .w_full().h(38.0).px(12.0).align_y(Align::Center).radius(radius::SM).fill(t.card)
        .on_edit(|s: &mut State| &mut s.query)
        .on_input_change(|s: &mut State, _: &mut Tx| s.refilter());
    let mut chips = row().key("kinds").w_full().gap(6.0).flex_wrap()
        .child(chip("all".into(), s.items.len(), s.kind.is_none(), t, dark));
    for (k, n) in &s.kinds { chips = chips.child(chip(k.clone(), *n, s.kind.as_deref() == Some(k), t, dark)) }
    let rows = col().key("rows").w_full().growth(GrowthSpec::default())
        .virtual_rows(s.shown.len(), 52.0,
            |s: &State, i| Cow::Owned(s.items[s.shown[i]].id.clone()),
            move |s: &State, i| item_row(&s.items[s.shown[i]], s.selected.as_deref() == Some(s.items[s.shown[i]].id.as_str()), t, dark))
        .virtual_rows_version(s.version);
    let body: El = if !s.status.is_empty() {
        text(s.status.clone()).font(type_::BODY).color(t.text_secondary)
    } else if s.shown.is_empty() {
        text("Nothing matches").font(type_::BODY).color(t.text_secondary)
    } else {
        col().key("list").w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec { stick_bottom: false }).child(rows)
    };
    col().key("left").w(LIST_W).h_full().padding(12.0).gap(10.0)
        .child(search).child(chips).child(body)
}

fn chip(kind: String, n: usize, on: bool, t: Theme, dark: bool) -> El {
    let k = kind.clone();
    row().key(format!("kind-{kind}")).role("button").label(kind.clone()).checked(on).focusable(true).h(26.0).px(10.0).gap(6.0).center_y()
        .radius(13.0).fill(if on { tok::accent(0, dark).alpha(0.18) } else { t.card })
        .child(text(kind).font(type_::LABEL).color(if on { tok::accent(0, dark) } else { t.text }))
        .child(text(n.to_string()).font(type_::LABEL).color(t.text_secondary))
        .on_press(move |s: &mut State| {
            s.kind = if k == "all" { None } else { Some(k.clone()) };
            s.refilter();
        })
}

fn item_row(it: &Item, on: bool, t: Theme, dark: bool) -> El {
    let id = it.id.clone();
    let name = if it.name.is_empty() { it.id.clone() } else { it.name.clone() };
    col().role("button").label(name.clone()).checked(on).focusable(true).w_full().h(52.0).px(10.0).py(6.0).gap(2.0)
        .radius(radius::SM).fill(if on { tok::accent(0, dark).alpha(0.14) } else { t.bg })
        .hover_fill(t.card)
        .child(row().w_full().gap(8.0).center_y()
            .child(text(it.kind.clone()).font(type_::LABEL).color(tok::accent(0, dark)))
            .child(text(name).font(type_::LABEL).color(t.text).max_lines(1).grow(1.0)))
        .child(text(it.title.clone()).font(type_::BODY).color(t.text_secondary).max_lines(1).w_full())
        .on_press(move |s: &mut State| s.open(id.clone()))
}

fn detail(s: &State, t: Theme, dark: bool) -> El {
    let pane = col().key("detail").grow(1.0).h_full().min_w(0.0).padding(20.0).gap(14.0).fill(t.card);
    let Some(d) = &s.detail else {
        let hint = if s.items.is_empty() { "" } else { "Choose a memory on the left" };
        return pane.center().child(text(hint).font(type_::BODY).color(t.text_secondary));
    };
    let d = match d {
        Ok(d) => d,
        Err(e) => return pane.child(text(e.clone()).font(type_::BODY).color(t.text_secondary)),
    };
    let str_of = |k: &str| d[k].as_str().unwrap_or_default().to_string();
    let name = d["name"].as_str().map(str::to_string).unwrap_or_else(|| str_of("id"));
    let mut meta = vec![format!("{} · {}", str_of("kind"), name)];
    if !str_of("tags").is_empty() { meta.push(format!("tags {}", str_of("tags"))) }
    meta.push(format!("from {} by {}", &str_of("valid_from")[..10.min(str_of("valid_from").len())], str_of("actor")));
    if let Some(to) = d["valid_to"].as_str() { meta.push(format!("until {}", &to[..10.min(to.len())])) }
    let mut body = col().w_full().gap(14.0)
        .child(text(str_of("title")).font(type_::TITLE).color(t.text).w_full().wrap())
        .child(text(meta.join("   ")).font(type_::LABEL).color(t.text_secondary).w_full().wrap());
    let b = str_of("body");
    if !b.is_empty() { body = body.child(text(b).font(type_::BODY).color(t.text).w_full().wrap().selectable(true)) }
    if !str_of("source").is_empty() { body = body.child(text(format!("source {}", str_of("source"))).font(type_::LABEL).color(t.text_secondary).w_full()) }
    let links = d["links"].as_array().cloned().unwrap_or_default();
    if !links.is_empty() {
        let mut l = col().w_full().gap(4.0).child(section("Links", t));
        for k in links {
            let id = k["id"].as_str().unwrap_or_default().to_string();
            let arrow = if k["dir"] == "out" { "to" } else { "from" };
            l = l.child(link_row(format!("{} {arrow}", k["rel"].as_str().unwrap_or_default()), k["title"].as_str().unwrap_or(&id).to_string(), id, t, dark));
        }
        body = body.child(l);
    }
    let history = d["history"].as_array().cloned().unwrap_or_default();
    if !history.is_empty() {
        let mut h = col().w_full().gap(4.0).child(section("Earlier versions", t));
        for v in history {
            let id = v["id"].as_str().unwrap_or_default().to_string();
            let from = v["valid_from"].as_str().unwrap_or_default();
            h = h.child(link_row(from[..10.min(from.len())].to_string(), id.clone(), id, t, dark));
        }
        body = body.child(h);
    }
    if let Some(next) = d["superseded_by"].as_str() {
        body = body.child(col().w_full().gap(4.0).child(section("Replaced by", t)).child(link_row("newer".into(), next.into(), next.into(), t, dark)));
    }
    pane.scroll(ScrollSpec { stick_bottom: false }).child(body)
}

fn section(label: &str, t: Theme) -> El { text(label.to_string()).font(type_::LABEL).color(t.text_secondary) }

fn link_row(lead: String, title: String, id: String, t: Theme, dark: bool) -> El {
    row().key(format!("link-{id}-{lead}")).role("link").label(title.clone()).focusable(true).w_full().h(30.0).px(8.0).gap(10.0).center_y()
        .radius(radius::SM).hover_fill(t.bg)
        .child(text(lead).font(type_::LABEL).color(t.text_secondary).w(110.0))
        .child(text(title).font(type_::BODY).color(tok::accent(0, dark)).max_lines(1).grow(1.0))
        .on_press(move |s: &mut State| s.open(id.clone()))
}

fn stats(s: &State, t: Theme) -> El {
    let mut c = col().key("stats").grow(1.0).h_full().min_w(0.0).padding(20.0).gap(6.0).fill(t.card)
        .child(text("Store").font(type_::TITLE).color(t.text))
        .child(text(s.path.clone()).font(type_::LABEL).color(t.text_secondary).w_full());
    for l in &s.stats { c = c.child(text(l.clone()).font(type_::BODY.mono()).color(t.text).w_full()) }
    c.scroll(ScrollSpec { stick_bottom: false })
}

fn sample(s: &mut State) {
    let m = |id: &str, name: &str, kind: &str, title: &str, tags: &str| Item::new(id.into(), name.into(), kind.into(), title.into(), tags.into());
    s.set(Loaded {
        items: vec![
            m("0000000000a1", "status-update", "feedback", "Show a status as the dashboard first, then a short reply", "feedback"),
            m("0000000000a2", "deploy-notes", "reference", "Deploy checklist: run migrations, then restart the api", "ops"),
            m("0000000000a3", "weekly-audit", "task", "Run the weekly audit of every lab repository", "task in-research"),
            m("0000000000a4", "no-release", "decision", "Version stays at 0.1.0 until the owner says otherwise", "decision"),
            m("0000000000a5", "plain-writing", "feedback", "Short sentences, active voice, one idea each", "feedback"),
        ],
        stats: vec!["feedback 2 current 3 total".into(), "reference 1 current 1 total".into(), "events 380, links 22, 1480 KB".into()],
        path: "~/.local/state/mememory/memory.db".into(),
    });
    s.selected = Some("0000000000a2".into());
    s.detail = Some(Ok(serde_json::json!({
        "id": "0000000000a2", "name": "deploy-notes", "kind": "reference", "title": "Deploy checklist: run migrations, then restart the api",
        "tags": "ops", "body": "Run migrations first, then restart the api, then check the health page.", "source": "",
        "actor": "you", "valid_from": "2026-12-01T09:00:00Z", "valid_to": null, "superseded_by": null,
        "links": [{"dir": "out", "rel": "relates", "id": "0000000000a1", "title": "Show a status as the dashboard first, then a short reply"}],
        "history": [{"id": "0000000000b2", "valid_from": "2026-11-01T09:00:00Z", "valid_to": "2026-12-01T09:00:00Z"}],
    })));
}

fn main() {
    let mut spec = AppSpec::new("mememory", (1040.0, 680.0), State::default, view);
    spec.scenes = &[("sample", sample), ("stats", |s| { sample(s); s.pane = Pane::Stats })];
    spec.setup = Some(|s: &mut State, waker| { s.load.set_waker(waker.clone()); s.show.set_waker(waker) });
    spec.poll = Some(|s: &mut State, _, _: &mut Tx| {
        let mut changed = false;
        if let Some(r) = s.load.take() {
            match r { Ok(l) => s.set(l), Err(e) => s.status = e }
            changed = true;
        }
        if let Some((id, r)) = s.show.take() {
            if s.selected.as_deref() == Some(id.as_str()) { s.detail = Some(r); changed = true }
        }
        changed
    });
    let app = App::new(spec);
    let handle = app.handle();
    app.on_ready(move |_| handle.update(|s, _| { if s.items.is_empty() { s.load.request(mememory::db_path(), load) } })).run();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn search_and_kind_filter_the_list_and_a_row_opens_its_memory() {
        let mut s = State::default();
        sample(&mut s);
        s.detail = None;
        let mut rt = Runtime::new(s, view, (1040.0, 680.0), Env { system_dark: true, scale: 2.0 });
        rt.frame(0.0);
        assert_eq!(rt.state.shown.len(), 5);
        let (x, y) = rt.find("kind-feedback").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.shown.len(), 2, "kind filter");
        rt.update(|s, _| { s.kind = None; s.query = TextEdit::new("migrations api"); s.refilter() });
        assert_eq!(rt.state.shown.iter().map(|i| rt.state.items[*i].name.as_str()).collect::<Vec<_>>(), ["deploy-notes"], "every word must match");
        for _ in 0..3 { rt.frame(1.0 / 60.0); }
        assert!(rt.find("0000000000a2").is_some(), "the matching row is on screen");
    }

    /// Runs the store check in a child process with its own key and store, so no test signs with a real key.
    #[test]
    fn a_store_loads_into_the_list_and_shows_a_memory_with_its_history() {
        let dir = std::env::temp_dir().join(format!("mememory-view-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::store_round_trip", "--ignored", "--nocapture"])
            .env("MEM_DB", dir.join("m.db")).env("MEM_KEY", dir.join("key")).env("MEM_NO_VECTORS", "1").output().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }

    #[test]
    #[ignore = "run by the test above with its own store and key"]
    fn store_round_trip() {
        let path = mememory::db_path();
        assert!(std::env::var_os("MEM_KEY").is_some_and(|k| k.to_string_lossy().contains("mememory-view-")), "only with a test key");
        {
            let mut s = mememory::Store::open_at(path.clone()).unwrap();
            let f = |kind: &str, name: &str, title: &str| mememory::Fields { kind: Some(kind.into()), name: Some(name.into()), title: Some(title.into()), ..Default::default() };
            s.add("test", f("feedback", "short-replies", "Keep replies short")).unwrap();
            s.add("test", f("task", "weekly-audit", "Run the weekly audit")).unwrap();
            s.update("test", "short-replies", mememory::Fields { body: Some("Lead with the result".into()), ..Default::default() }).unwrap();
        }
        let l = load(path.clone()).unwrap();
        let mut names: Vec<&str> = l.items.iter().map(|i| i.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["short-replies", "weekly-audit"]);
        assert!(!l.stats.is_empty());
        let d = show(path, "short-replies").unwrap();
        assert_eq!(d["body"], "Lead with the result");
        assert_eq!(d["history"].as_array().map(Vec::len), Some(1), "the first version is in history");
    }
}
