# CLI reference

```text
flagrep [options] PATTERN [FILE...]
flagrep -init-config [PATH]
flagrep [options] -check-config [FILE]
flagrep -list-decoders
```

Put options before the pattern. If the pattern starts with a dash, use `--`, as in `flagrep -- '-debug' app.log`. Omit `FILE` or use `-` to read stdin. Without `-r`, a directory search checks only the files directly inside it.

Patterns are literal and case-sensitive by default. Unlike `grep`, Flagrep uses `-e` to enable regular expressions and `-v` for verbose diagnostics, not to invert matches.

The tables show built-in defaults. See [Configuration](configuration.md) for overrides or run `flagrep -h` for a quick reference.

## Search

| Flag | Default | Description |
| --- | --- | --- |
| `-r` | Off | Recurse into subdirectories. |
| `-i` | Off | Ignore case. |
| `-e` | Off | Use a Go regular expression. `^` and `$` match line boundaries by default. |
| `-depth N` | `2` | Maximum decoding depth. `0` searches the original input only. |
| `-strict` | Off | Skip Caesar and single-byte XOR key guessing. ROT13, ROT47, and Atbash can end a chain but cannot be followed by another decoder. |
| `-workers N` | `10` | Number of file workers, from 1 to 64. |
| `-max-matches N` | `5` | Maximum new matches to display per version of an input. `0` removes the display limit. |
| `-max-input-mib N` | `32` | Per-input size limit in MiB for buffered searches. Must be positive. |

## Filters

| Flag | Default | Description |
| --- | --- | --- |
| `-include LIST` | No filter | Search only filenames matching these comma-separated globs. |
| `-exclude LIST` | No filter | Skip filenames matching these comma-separated globs. |
| `-exclude-dir LIST` | `.git,node_modules,__pycache__,.venv,venv` | Replace the list of directory names to skip. An empty list clears it. |
| `-entropy-threshold N` | `0` (off) | Skip inputs with entropy below this threshold (0 to 8). |
| `-magic LIST` | No filter | Keep inputs matching one of the comma-separated [magic types](usage.md#magic-bytes). |

## Results and diagnostics

| Flag | Default | Description |
| --- | --- | --- |
| `-A N` | `30` | Bytes of context after the match. |
| `-B N` | `10` | Bytes of context before the match. |
| `-C N` | Unset | Bytes of context on both sides. Does not override an explicit `-A` or `-B`. |
| `-expand` | Off | Show more decoded context, up to 256 bytes on either side by default. |
| `-o` | Off | Print only matching text. |
| `-c` | Off | Count matches per input, ignoring the display limit. |
| `-l` | Off | Print the names of inputs with matches. |
| `-q` | Off | Suppress match output and use the exit status. |
| `-json` | Off | Write matches as JSON Lines. |
| `-tui` | Off | Browse matches interactively. |
| `-v` | Off | Write search diagnostics to stderr. |
| `-progress` | Off | Show progress on interactive stderr. |
| `-stats` | Off | Print a search summary to stderr. |

Choose at most one of `-o`, `-c`, `-l`, `-q`, `-json`, and `-tui`. See [Output modes](usage.md#output-modes) and [Match context](usage.md#match-context) for examples.

## Other options

| Flag | Default | Description |
| --- | --- | --- |
| `-list-decoders` | Off | List decoder names in sorted order and exit. Use on its own. |
| `-config FILE` | Auto-discover | Load this file instead of using the [default lookup order](configuration.md#file-lookup-and-precedence). |
| `-check-config [FILE]` | Off | Validate effective settings without searching. If `FILE` is omitted, use `-config`, the discovered file, or the built-in defaults. |
| `-init-config [PATH]` | Off | Create a config with all built-in settings and exit. If `PATH` is omitted, use `~/.config/flagrep/config.json`. |
| `-cpuprofile FILE` | Off | Write a Go CPU profile. |
| `-memprofile FILE` | Off | Write a Go heap profile. |
| `-version` | Off | Show the version and exit. |
| `-h` | Off | Show help and exit. |

Use separate files for CPU and heap profiles.

## Limits

The match limit applies separately to the original input and each distinct decoded version, including in JSON and the TUI. Repeated hits from earlier versions do not use those slots. Reaching the display limit is not an error.

For example, `flagrep -depth 0 'pattern' large.log` can read in chunks rather than holding the whole file in memory. Streaming is used for stdin and files of at least 64 KiB (or with reported size zero) when the search uses a nonempty, case-sensitive literal, depth `0`, no entropy filter, and a pattern and context ranges of at most 1 MiB each. `-max-input-mib` does not cap streaming searches. For buffered searches, `-max-input-mib 64` raises the per-input limit to 64 MiB.

Flagrep also limits decoding work, duplicate tracking, and the number and size of retained TUI results. Hitting one of those limits is an error; any results already printed may be incomplete.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | At least one match, or a successful command that does not search. |
| `1` | The search completed without a match. |
| `2` | An error occurred. |

With `-q`, a match takes precedence over input errors from the search. Diagnostics may still appear on stderr.
