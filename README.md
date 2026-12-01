<p align="center"><img src="assets/logo.svg" width="112" alt="mememory logo"></p>

<h1 align="center">mememory</h1>

<p align="center">Fast, local memory for coding agents. One signed <a href="https://sqlite.org">SQLite</a> file that <a href="https://docs.anthropic.com/en/docs/claude-code">Claude Code</a>, <a href="https://github.com/openai/codex">Codex</a>, <a href="https://opencode.ai">OpenCode</a> and any <a href="https://modelcontextprotocol.io">MCP</a> client share.</p>

<p align="center">
  <a href="https://github.com/WhiteHades/mememory/releases/latest"><img src="https://img.shields.io/github/v/release/WhiteHades/mememory?style=flat-square&color=ff8338&label=latest%20release" alt="Latest release"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-1.89%2B-b4befe?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.89 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-75659a?style=flat-square" alt="MIT license"></a>
  <a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-server-ff8338?style=flat-square" alt="MCP server"></a>
</p>

<p align="center"><a href="assets/demo.png"><img src="assets/demo.png" alt="mem brief, a paraphrased search, a memory with its earlier version, and mem verify" width="900"></a></p>

## Install

Requires Rust 1.89 or newer.

```sh
cargo install --locked --git https://github.com/WhiteHades/mememory
mem doctor --fix
```

`mem doctor --fix` links the command, creates the store and signing key, adds the hooks and MCP server to Claude Code, Codex and OpenCode, and downloads the 87 MB meaning model once. Everything runs offline after that.

## Use

| Command | Action |
| --- | --- |
| `mem brief` | One line per current task, decision, rule and fact. Agents read this first. |
| `mem search <words>` | Find memories by keywords and meaning, with typo tolerance. |
| `mem search <words> --as-of 2026-11-15` | What was true on that date. |
| `mem show <name>` | Body, source, valid dates, tags, links and earlier versions. |
| `mem add --kind feedback --name <name> --title <line> --body <text>` | Store a memory. The same memory twice is a no-op. |
| `mem update <name> --body <text>` | Store a new version. The old one stays in history. |
| `mem retire <name> --reason <text>` | Mark a memory as no longer true. Nothing is deleted. |
| `mem link <a> relates <b>` | Link two memories. |
| `mem verify` | Check every signature, the hash chain and the derived tables. |
| `mem serve` | Run the MCP server: `mem_brief`, `mem_search`, `mem_show`, `mem_add`, `mem_update`, `mem_retire`, `mem_link`, `mem_log`. |
| `mem doctor` | Check the wiring. `--fix` repairs it. |

Kinds are `user`, `feedback`, `project`, `reference`, `decision`, `audit`, `task` and `event`.
Search and the brief cover the current folder's project and global memories; add `--everywhere` for all projects.

Agents get memory without being asked. At session start the hook adds the brief to the context, and each prompt adds what changed since. Prompts and notable commands, such as pushes and pull request actions, are logged as `event` memories. Each Claude Code project folder gets a `MEMORY.md` kept in sync both ways, so an edit there becomes a new version.

## Design

- **One source of truth.** Every write is an event in an append-only log. Each event carries an HMAC-SHA256 signature over a hash chain of all earlier events, and triggers refuse edits and deletes. Memories, links and search indexes are derived from the log and rebuilt from it by `mem verify`.
- **Tamper and rollback evident.** The newest chain head is also kept beside the key, so an older copy of the database swapped in is detected.
- **Time aware.** A new version closes the old one at its start date, so `--as-of` answers what was true then.
- **Fast and small.** About 0.1 ms to add and under 1 ms to search through the MCP server, about 460 bytes per memory, and fact search stays fast with a million logged events.
- **Safe by default.** Text that looks like a credential is refused, files are private to your user, and nothing listens on the network.

## Settings

| Variable | Default |
| --- | --- |
| `MEM_DB` | `$XDG_STATE_HOME/mememory/memory.db` |
| `MEM_KEY` | `$XDG_CONFIG_HOME/mememory/key` |
| `MEM_MODELS` | `$XDG_DATA_HOME/mememory/models` |
| `MEM_ACTOR` | `claude`; the name stored with each write |
| `MEM_PATH_TAGS` | none; `tag=text,...` tags work in any path containing that text |
| `MEM_CLAUDE_ACCOUNTS` | none; a folder whose subfolders are extra Claude Code config folders |
| `MEM_BIN` | this binary; the command `doctor` links and wires |
| `MEM_NO_VECTORS` | unset; set it to skip the meaning model and search by keywords only |
| `MEM_TOOLS` | all tools; `read` lists only the read tools in the MCP server |

## Help

Run `mem doctor` to check setup or `mem doctor --fix` to repair it, and `mem verify` to check the store.
See [credits](CREDITS.md), [security](SECURITY.md), or [report an issue](https://github.com/WhiteHades/mememory/issues).
