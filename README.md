<p align="center"><img src="assets/logo.svg" width="112" alt="mememory logo"></p>

<h1 align="center">mememory</h1>

<p align="center">Fast, local memory for coding agents. One signed <a href="https://sqlite.org">SQLite</a> file that <a href="https://docs.anthropic.com/en/docs/claude-code">Claude Code</a>, <a href="https://github.com/openai/codex">Codex</a>, <a href="https://opencode.ai">OpenCode</a> and any <a href="https://modelcontextprotocol.io">MCP</a> client share.</p>

<p align="center">
  <a href="https://github.com/WhiteHades/mememory/releases/latest"><img src="https://img.shields.io/github/v/release/WhiteHades/mememory?style=flat-square&color=ff8338&label=latest%20release" alt="Latest release"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.89%2B-b4befe?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.89 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-75659a?style=flat-square" alt="MIT license"></a>
  <a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-server-ff8338?style=flat-square" alt="MCP server"></a>
</p>

<p align="center">
  <a href="assets/mememory.mp4?raw=true">
    <picture>
      <source media="(prefers-reduced-motion: no-preference)" type="image/avif" srcset="assets/mememory.avif">
      <img src="assets/demo.png" alt="Search for a decision, read its earlier version and verify the signed history" width="900">
    </picture>
  </a>
</p>

<p align="center">
  <a href="assets/mememory.mp4?raw=true">Download demo with sound (34 s, MP4)</a> ·
  <a href="assets/demo.png">View screenshot</a>
</p>

## Install

Requires Rust 1.89 or newer.

```sh
cargo install --locked --git https://github.com/WhiteHades/mememory
mememory doctor --fix
```

`mememory doctor --fix` links the command, creates the store and signing key, adds the hooks and MCP server to Claude Code, Codex and OpenCode, and downloads the meaning model once (90 MB, kept as a 23 MB int8 file that mememory runs itself, with no runtime). After that everything runs offline. Run it again after an update; it also repairs paths that changed.

## Use

| Command | Action |
| --- | --- |
| `mememory brief` | One line per current task, decision, rule and fact, within a token budget. Agents read this first. |
| `mememory search <words>` | Find memories by keywords and meaning, with typo tolerance. |
| `mememory search <words> --as-of 2026-11-15` | What was true on that date. |
| `mememory search --since 2026-11-01 --until 2026-12-01` | List versions that started in November, newest first. |
| `mememory search --kind event --offset 10 -n 10` | Get the next ten visible events. |
| `mememory log --daily-before 2026-12-01 -n 7` | Count operations across the whole store for the seven most recent active UTC days before December. The signed log stays intact. |
| `mememory recall <words>` | Memories close in meaning, with their scores. |
| `mememory show <name>` | Body, source, valid dates, tags, links and earlier versions. |
| `mememory add --kind feedback --name <name> --title <line> --body <text>` | Store a memory. The same memory twice does nothing. |
| `mememory update <name> --body <text>` | Store a new version. The old one stays in history. |
| `mememory retire <name> --reason <text>` | Mark a memory as no longer true. Nothing is deleted. |
| `mememory link <a> relates <b>` | Link two memories. |
| `mememory verify` | Check every signature, the hash chain and the derived tables. |
| `mememory serve` | Run the MCP server: `mem_brief`, `mem_search`, `mem_show`, `mem_add`, `mem_update`, `mem_retire`, `mem_link`, `mem_log`. |
| `mememory doctor` | Check the wiring. `--fix` repairs it. |

Kinds are `user`, `feedback`, `project`, `reference`, `decision`, `audit`, `task` and `event`.
Search and the brief cover the current folder's project and global memories; add `--everywhere` for all projects.

Use UTC dates (midnight) or timestamps such as `2026-11-15T12:00:00Z`. A snapshot with `--as-of` finds versions valid at that instant. A range includes versions starting on or after `--since` and before `--until`, even if they have since expired. Either bound can stand alone. Use `--all` for every version. History searches use keywords and show validity dates. JSON includes `valid_from` and `valid_to`.

Use `--offset` for listings, events and history. Only visible results count. When searching current facts with `-n 1`, an exact name takes priority within the selected project, kind and tag. The same options work in `mem_search` as `as_of`, `since`, `until`, `all`, `offset` and `limit`.

Agents get memory without being asked:

1. At session start, a hook adds the open tasks, decisions and newest audit, and Claude Code reads the project's `MEMORY.md` index.
2. On each prompt, the hook adds what changed since the last turn. With `recall = true` it also adds up to three memories that clearly match the prompt, each once per session.
3. Prompts and notable commands, such as pushes and pull request actions, are logged as `event` memories.
4. Each Claude Code project folder keeps a memory file per memory, synced both ways, so an edit there becomes a new version.

### Viewer

`viewer/` is a desktop window onto the same store, built with [Rune](https://github.com/anomalyco/rune): every current memory other than logged events in a list you can search and filter by kind, the chosen one with its body, links and earlier versions, and the store's stats. It only reads: it never creates, upgrades or writes a store. It is a separate crate, so the command line tool never builds its GPU stack.

```sh
cargo run --release --manifest-path viewer/Cargo.toml
```

## Design

1. **Fixed context size.** The brief, the session start context and the `MEMORY.md` index each fit a token budget. Whatever does not fit is folded into one line per kind that names it, so every memory stays reachable while the context stays the same size at any number of memories. With 3,000 memories the index is 517 tokens instead of 68,800.
2. **One source of truth.** Every write is an event in an append only log. Each event carries an HMAC SHA256 signature over a hash chain of all earlier events, and triggers refuse edits and deletes. Memories, links and search indexes are derived from the log, and `mememory verify` rebuilds and compares them.
3. **Tamper and rollback evident.** The newest chain head is also kept beside the key, so an older copy of the database put in its place is detected.
4. **Time aware.** A new version closes the old one at its start date, so `--as-of` answers what was true then.
5. **Fast and small.** Through the MCP server on an SSD: about 5 ms to search by meaning, 0.3 ms for a brief, and 30 ms to add a memory, most of it the two disk syncs that keep a signed write safe from a power cut. A prompt hook with recall takes about 13 ms and 19 MB. About 460 bytes per memory, and memory use stays flat as the store grows: with a million memories the brief holds 16 MB.
6. **Safe by default.** Text that looks like a credential is refused, memory shown to an agent is marked as data, files are private to your user, and nothing listens on the network.

## Settings

Each setting is an environment variable, or the same key in lower case in `~/.config/mememory/config.toml`, for example `path_tags = "work=/src/work"`. On and off settings take `true` or `false`.

| Setting | Default |
| --- | --- |
| `MEM_DB` | `$XDG_STATE_HOME/mememory/memory.db` |
| `MEM_KEY` | `$XDG_CONFIG_HOME/mememory/key` |
| `MEM_MODELS` | `$XDG_DATA_HOME/mememory/models` |
| `MEM_MODEL_FILES` | none; a folder that already holds the pinned model files, to install without network |
| `MEM_INDEX_TOKENS` | 500, the budget of each `MEMORY.md` index |
| `MEM_START_TOKENS` | 250, the budget of the session start context |
| `MEM_BRIEF_TOKENS` | 400, the budget of `brief`; 0 means no limit |
| `MEM_RECALL` | on; adds up to three memories clearly about a prompt to it; `false` turns it off |
| `MEM_RECALL_GAP` | 0.06, how far the best match must stand out |
| `MEM_PATH_TAGS` | none; `tag=text,...` tags work in any path containing that text |
| `MEM_CLAUDE_ACCOUNTS` | none; a folder whose subfolders are extra Claude Code config folders |
| `MEM_BIN` | this binary; the command `doctor` links and wires |
| `MEM_ACTOR` | `claude`; the name stored with each write |
| `MEM_NO_VECTORS` | unset; set it to search by keywords only |
| `MEM_TOOLS` | all tools; `read` lists only the read tools in the MCP server |

## Help

Run `mememory doctor` to check setup or `mememory doctor --fix` to repair it, and `mememory verify` to check the store.
To back up a store that agents are using, run `sqlite3 memory.db ".backup copy.db"`, or copy the database together with its `-wal` file. While another process has the store open, the database file alone can miss the newest writes. Back up the signing key (`MEM_KEY`) too: without it, a copy cannot be checked.
See [security](SECURITY.md) or [report an issue](https://github.com/WhiteHades/mememory/issues).

mememory thanks [OptMem](https://github.com/VictorTaelin/OptMem) for the fixed reading budget, [Graphiti](https://github.com/getzep/graphiti) for facts with valid and invalid times, [A-MEM](https://github.com/agiresearch/A-mem) for linked notes, [Mem0](https://github.com/mem0ai/mem0) for memories that are only added, [agentmemory](https://github.com/rohitg00/agentmemory) for recall on each prompt, [SQLite](https://sqlite.org) and [rusqlite](https://github.com/rusqlite/rusqlite), [Snowflake Arctic Embed XS](https://huggingface.co/Snowflake/snowflake-arctic-embed-xs), [PyTorch](https://pytorch.org/blog/introduction-to-quantization-on-pytorch/) for dynamic int8 quantization, [unicode-normalization](https://github.com/unicode-rs/unicode-normalization), [neo_frizbee](https://github.com/saghen/frizbee) as used by [fff](https://github.com/dmtrKovalenko/fff), and [zstd](https://github.com/gyscos/zstd-rs). Licensed under [MIT](LICENSE).
