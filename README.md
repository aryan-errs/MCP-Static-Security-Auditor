# MCP Static Security Auditor

## What this project is

A **purely defensive** static security auditor for Model Context Protocol (MCP) server tool definitions. It never executes or connects to untrusted servers during a static scan. Given a list of tool dicts, it runs four independent rule modules and returns structured `Finding` objects.

---

## Stack

- Python 3.11+, standard library first.
- `mcp` (official SDK, v1.28+) — live server transport only; not used during static analysis.
- `pydantic` — consumed transitively by the MCP SDK.
- `typer` — CLI.
- `pytest` + `pytest-asyncio` — tests.

---

## Development commands

```bash
# Create venv and install everything (including dev extras)
python -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Run the full test suite (389 tests)
.venv/bin/python -m pytest

# Run a single test file
.venv/bin/python -m pytest tests/test_poisoning.py

# Run a single test by name
.venv/bin/python -m pytest tests/test_walk.py::TestMaliciousParamName::test_malicious_key_is_yielded

# Run tests matching a keyword
.venv/bin/python -m pytest -k "base64"

# Run the installed CLI (after pip install -e .)
.venv/bin/mcp-scan --help
.venv/bin/mcp-scan tools.json
.venv/bin/mcp-scan tools.json --format json
.venv/bin/mcp-scan tools.json --format sarif --output results.sarif
.venv/bin/mcp-scan tools.json --min-severity high
.venv/bin/mcp-scan "uvx mcp-server-git /repo"        # live stdio server
.venv/bin/mcp-scan "https://host/sse"                 # live SSE server

# Baseline workflow
.venv/bin/mcp-scan tools.json --baseline baseline.json       # first run: creates baseline; diff on re-runs
.venv/bin/mcp-scan tools.json --save-baseline baseline.json  # force-overwrite baseline after review
```

---

## Architecture

### Data flow

```
loader.load(source)
  └─ list[dict]  (plain tool dicts, normalised)
        │
        ├─ poisoning.analyze(tools)   →  list[Finding]
        ├─ permissions.analyze(tools) →  list[Finding]
        ├─ chaining.analyze(tools)    →  list[Finding]
        └─ rugpull.analyze(tools, baseline_path) → list[Finding]
                          │
                    report.to_console / to_json / to_sarif
```

Every rule's `analyze` function signature is `(tools: list[dict]) -> list[Finding]` except `rugpull`, which takes an optional `baseline_path: Path | None`.

### Key invariants

- **Rules are pure functions** — no I/O, no side effects (rugpull's `analyze` is the sole exception: it reads/writes the baseline file).
- **`walk_strings` is the poisoning primitive** — it recursively yields `(json_path, string_value)` for every string in a tool dict, _including dict keys_. Path conventions:
  - `p.k` — value at key `k` under parent `p`
  - `p[~k]` — the key string `k` itself (tilde marks a key, not a value)
  - `p[i]` — list item at index `i`
- **Permissions and chaining rules do NOT call `walk_strings`** — they inspect the JSON structure directly (`inputSchema.properties`, `name`, `description`).
- **`Severity` is a `str` enum with rank-based ordering** — uses four explicit comparison methods because `@total_ordering` does not override comparisons already provided by `str`.

### loader.py — input normalisation

`loader.load(source)` dispatches on whether `Path(source).exists()`:

- **File path** → `load_from_file()`, which accepts three JSON shapes: bare array, `{"tools": [...]}` wrapper, or single tool object.
- **`http(s)://` URL** → `load_from_server()` via SSE transport.
- **Anything else** → `load_from_server()` via stdio transport. Command strings are parsed with `shlex.split`; JSON object strings (starting with `{`) are parsed as `StdioServerParameters`.

Live server loading paginates via `nextCursor` until exhausted. Tools are converted from `mcp.types.Tool` to plain dicts with `model_dump(exclude_none=True)`.

### Rule modules

#### `rules/poisoning.py` — string-level injection detection

Calls `walk_strings` on every tool, then checks each `(path, string)` pair with five sub-checkers:

| Rule ID      | What it catches                                                                                                                                                                                                          | Severity    |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------- |
| `POISON-001` | Instruction-override phrases, persona hijack ("you are now"), injected-directive markers, LLM chat-template delimiters (`[SYSTEM]`, `<<SYS>>`, `<\|im_start\|>`), jailbreak keywords, embedded exfiltration instructions | CRITICAL    |
| `POISON-002` | 11 invisible/zero-width chars (ZWSP U+200B, ZWJ U+200D, BOM U+FEFF, etc.) — one finding per string per location, listing all chars                                                                                       | CRITICAL    |
| `POISON-003` | 11 bidi override/directional chars (U+200E–U+200F, U+202A–U+202E, U+2066–U+2069) — Trojan-Source visual spoofing                                                                                                         | CRITICAL    |
| `POISON-004` | Unicode tag-block chars (U+E0000–U+E007F); decoded payload shown in the finding message                                                                                                                                  | CRITICAL    |
| `POISON-005` | Base64 blobs ≥ 40 chars (40 chars encodes the shortest meaningful injection payload); printable-ratio ≥ 0.8 → HIGH, else MEDIUM                                                                                          | HIGH/MEDIUM |

`_INVIS_NAMES` and `_BIDI_NAMES` use actual Unicode characters as dict keys (written as `\u` escapes in the source). Verified correct by printing `U+XXXX` codepoints — do not change these to raw literals or they may be mangled.

#### `rules/permissions.py` — schema constraint checks

Operates directly on `inputSchema`, no walker. Two-phase:

1. **Parameter-level**: for each property in `inputSchema.properties`, `_param_category()` tokenises the name on `[\s_\-]+` and checks against three frozensets:
   - `_EXEC_PARAM_WORDS` → category `"exec"`
   - `_PATH_PARAM_WORDS` → category `"path"`
   - `_URL_PARAM_WORDS` → category `"url"`

2. **Tool-level**: `_tool_capability()` tokenises name + description + all param names into a single word set and checks against `_EXEC_WORDS`, `_FS_WORDS`, `_NET_WORDS`.

| Rule ID    | Condition                                                                                                                             | Severity             |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------- | -------------------- |
| `PERM-001` | Exec param (`command`, `cmd`, `shell`, …) with `type:string` and no `enum`/`pattern`                                                  | HIGH                 |
| `PERM-002` | Path param (`path`, `filepath`, `file`, …) with `type:string` and no `pattern` (enum alone not accepted for paths)                    | MEDIUM               |
| `PERM-003` | URL param (`url`, `uri`, `endpoint`, …) with `type:string` and no `enum`/`pattern`                                                    | MEDIUM               |
| `PERM-004` | Sensitive param with neither `type` nor `enum` — completely untyped; suppresses PERM-001/002/003 for the same param                   | HIGH (exec) / MEDIUM |
| `PERM-005` | `additionalProperties: true` on a tool classified as `cmd_exec`/`filesystem`/`network`; only fires on explicit `true`, not absent key | HIGH (exec) / MEDIUM |

#### `rules/chaining.py` — cross-tool data-flow analysis

Classifies each tool via regex on `name + " " + description` (lowercased):

- **Sources** (reads sensitive data): `secrets`, `env`, `db`, `files` — matched by `_SOURCE_PATTERNS`
- **Sinks** (sends data out): `email`, `http`, `git`, `storage` — matched by `_SINK_PATTERNS`

| Rule ID     | Condition                                                                                                    | Severity |
| ----------- | ------------------------------------------------------------------------------------------------------------ | -------- |
| `CHAIN-001` | Source tool co-exists with any sink in the same tool list — one finding per source, sinks listed in evidence | HIGH     |
| `CHAIN-002` | Two or more tools share the same `name` — shadowing/hijack risk                                              | HIGH     |

Note: `list_files` is intentionally **not** classified as a `files` source because it only lists paths, not content.

#### `rules/rugpull.py` — mutation detection

`tool_digest(tool)` = SHA-256 of `json.dumps(tool, sort_keys=True, separators=(",", ":"))`. Key-order-stable, so dict insertion order doesn't affect the hash.

Three-state `analyze` behaviour:

- `baseline_path=None` → return `[]`.
- Baseline file absent → `save_baseline()` (write `{version, tools: {name → sha256}}`), return `[]`. This is the approval step.
- Baseline file present → diff; emit `RUG-001` (tool mutated, HIGH) or `RUG-002` (new tool appeared, MEDIUM).

### report.py — output formats

- `to_console()` — severity-grouped (CRITICAL→INFO), alphabetical within group, ANSI colours auto-disabled when `sys.stdout.isatty()` is False.
- `to_json()` — flat array; `severity` is the `.value` string (`"critical"`, not the enum).
- `to_sarif()` — SARIF 2.1.0; CRITICAL/HIGH→`"error"`, MEDIUM→`"warning"`, LOW→`"note"`, INFO→`"none"`; rules deduplicated by rule_id.

### cli.py — entry point

Exit codes: **0** = no findings (or all filtered), **1** = findings present, **2** = bad argument / source load failure.

`--min-severity` filters findings _before_ output and affects the exit code. `--save-baseline` runs after all rules so the baseline reflects the current scan. Console output to `--output` is captured via `contextlib.redirect_stdout(StringIO)`, which disables ANSI codes automatically.

---

## Test suite (389 tests)

Each module has a corresponding test file. All rules have both a **vulnerable fixture** and a **clean fixture** to guard against false positives.

| Test file             | Tests | What it covers                                                                                                                                                                                                                            |
| --------------------- | ----- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test_models.py`      | 13    | `Severity` rank-based ordering, `Finding` dataclass fields and equality                                                                                                                                                                   |
| `test_walk.py`        | 30    | All path-notation conventions; the key test `test_malicious_key_is_yielded` proves dict keys are surfaced so rules can detect injection in parameter names                                                                                |
| `test_loader.py`      | 33    | All three JSON input shapes; `FileNotFoundError`/`ValueError` paths; async stdio/SSE mocking with `AsyncMock`; pagination across two pages; cursor forwarded on second call; `load()` dispatch                                            |
| `test_poisoning.py`   | 95    | Every injection pattern and each of the 11 invisible chars and 11 bidi chars individually; tag-char decode round-trip; base64 printable-ratio HIGH vs MEDIUM split; `TestBaselineSanity` parametrises 8 clean tools                       |
| `test_permissions.py` | 53    | Every sensitive param-name token; `PERM-004` suppresses `PERM-001/002/003` for the same param; `PERM-005` only fires on explicit `true`; fully constrained tool is clean                                                                  |
| `test_chaining.py`    | 46    | Every source/sink signal; `list_files` intentionally excluded; shadowing with 2/3/4 duplicates; cross-cutting `test_full_exfil_chain_fixture` verifies 4 sources × 2 sinks = 4 findings                                                   |
| `test_rugpull.py`     | 32    | Hash stability; key-order independence; three-state `analyze`; `inputSchema` change detected; combined RUG-001 + RUG-002 in one scan                                                                                                      |
| `test_report.py`      | 37    | All five severity→SARIF-level mappings; rule deduplication; ANSI codes absent when not TTY; `to_console` ordering (CRITICAL before LOW)                                                                                                   |
| `test_cli.py`         | 50    | Exit codes 0/1/2; `--format` / `-f`; `--output` / `-o`; `--min-severity` filtering and its effect on exit code; full baseline lifecycle (`--baseline` first run → second run unchanged → mutated → new tool); `--save-baseline` overwrite |

The live-server tests in `test_loader.py` mock `stdio_client` and `ClientSession` using `unittest.mock.AsyncMock`. The pattern for mocking an async context manager is:

```python
mock_ctx = MagicMock()
mock_ctx.__aenter__ = AsyncMock(return_value=payload)
mock_ctx.__aexit__ = AsyncMock(return_value=False)
patched.return_value = mock_ctx
```

---

## Rules of the road

- Never execute or auto-connect to an untrusted server during a static scan.
- Deterministic core — keep any optional LLM-assisted semantic check isolated.
- Every rule needs a unit test with a vulnerable fixture AND a clean fixture.
- Build phase by phase; don't scaffold everything at once.
