# Usage

See the [README](../README.md#basic-usage) for a quick start and the [CLI reference](cli-reference.md) for all flags.

## Search examples

```sh
# Search strings extracted from a binary
strings sample.bin | flagrep 'suspicious_string'

# Match the whole flag with a Go regular expression
flagrep -e 'flag\{[^}]+\}' file.txt

# Try deeper chains and search more files at once
flagrep -r -workers 16 -depth 3 'flag{' ./challenge/

# Cut down on accidental matches from key guessing and broad patterns
flagrep -strict -i -e 'flag\{[a-z0-9_]+\}' ./challenge.txt
```

Use `-depth 0` to search the original input only. For the tradeoffs of deeper searches and `-strict`, see [Decoding chains](decoders.md#decoding-chains).

## Output modes

By default, each hit shows the source, byte offset, decoding chain, and a text preview. `[plain]` means the hit was in the original input. Offsets start at zero and refer to the text that matched, not necessarily the original file. On the [line-by-line stdin pass](decoders.md#decoding-chains), an offset is relative to the decoded line.

```sh
# Print just the matching text
flagrep -o -e 'flag\{[^}]+\}' file.txt

# Count occurrences in each log, skipping archived copies
flagrep -r -depth 0 -c -include '*.log' -exclude 'archive*' 'timeout' ./logs/

# List files that contain a match
flagrep -r -l 'flag{' ./challenge/
```

`-c` counts occurrences, not matching lines. It ignores the display limit, still suppresses repeated hits from decoding, and prints `path:0` for searched inputs with no matches. `-l` stops at the first match in each input. Use `-q` in scripts that only need the [exit status](cli-reference.md#exit-codes). It stops the search early once it finds a match.

Choose at most one of `-o`, `-c`, `-l`, `-q`, `-json`, and `-tui`. Diagnostics go to stderr. `-stats` and `-progress` work with any output mode. The summary shows inputs searched and skipped, bytes read, matches accepted, repeats suppressed, errors, and elapsed time. With a display limit or early exit, the reported match total may be lower than the full count from `-c`. Progress is shown only when stderr is a terminal and `TERM` is not `dumb`.

## Match context

The default text preview stays on the matching line. An ellipsis means part of the line was cut off. Context ranges are measured in bytes, not lines. `-A` and `-B` override `-C` on their respective sides.

```sh
flagrep -C 40 'pattern' file.txt
flagrep -C 0 'pattern' file.txt
flagrep -expand -A 512 'flag{' file.txt
```

`-C 0` removes surrounding text from the regular preview, not the match or its location. Explicit ranges can cross line boundaries without splitting the normal output into multiple records.

`-expand` shows nearby lines and marks the line containing the start of the match with `›`. It shows up to 256 bytes per side by default, or more on either side if you request a larger range. A smaller range does not shrink the expanded window. With `-json`, expansion changes only the `context` field. In the TUI, the expanded view uses context saved during the original search, so opening it does not read or decode the file again.

## Filtering inputs

### Filenames and directories

`-include` and `-exclude` take comma-separated globs such as `'*.txt,*.log'`. They match the filename, not the full path. Exclusions win if both match. Quote the list so your shell does not expand the globs. `-exclude-dir` replaces the [default directory skip list](cli-reference.md#filters) and matches directory names, not globs. These name filters do not apply to stdin.

### Entropy

`-entropy-threshold` skips inputs below the given Shannon entropy, on a scale of 0 to 8 bits per byte. Use `-v` to print entropy values to stderr while the filter is active.

```sh
flagrep -r -entropy-threshold 6.5 -v 'key' ./samples/
```

Entropy can narrow a search to packed, compressed, or encrypted data, but it does not distinguish among them. It is calculated over the whole input, so the filter can skip files that contain short encoded strings.

### Magic bytes

`-magic` filters by signatures, not extensions. Names are case-insensitive. `unknown` selects inputs with no recognized signature.

```sh
flagrep -r -magic ELF 'main' /usr/bin/
flagrep -r -magic ELF,MZ,SCRIPT 'exec' /opt/
```

Supported names: `ELF`, `MZ`, `MACH-O`, `MACH-O64`, `ZIP`, `GZIP`, `RAR`, `7Z`, `TAR`, `XZ`, `BZIP2`, `PDF`, `PNG`, `JPEG`, `GIF`, `BMP`, `WEBP`, `MP3`, `MP3_ID3`, `OGG`, `FLAC`, `CLASS`, `DEX`, `SCRIPT`, and `SQLITE`.

This is a filter, not a format parser. It does not extract archives, render PDFs, or read text from images.

## TUI

```sh
flagrep -tui -r 'flag{' ./challenge/
```

The TUI opens after the search and shows one match per row. The preview shows the file, byte offset, decoder chain, and matching text. On wide terminals it sits beside the list; on smaller terminals it can move below the list or be hidden. Interactive mode is supported on Linux, macOS, DragonFly BSD, FreeBSD, NetBSD, and OpenBSD. Set `NO_COLOR=1` to disable color.

| Key | Action |
| --- | --- |
| `j` / `k`, `↑` / `↓` | Move between matches |
| `n` / `p` | Next / previous page |
| `g` / `G` | Jump to the first / last match |
| `/` then `Enter` | Apply a case-insensitive text filter to filenames, decoder names, matches, and previews |
| `Esc` | Cancel filter entry or clear the active filter from the results list |
| `Enter` or `x` | Open expanded context |
| `h` | Open expanded context as hex |
| `d` | Try another decoder on the selected context |
| `y` | Copy the match |
| `o` | Open the file in your editor |
| `e` | Export filtered results |
| `?` | Show help |
| `q` | Quit |

Filtering does not rerun the search. In the expanded view, press `Space` for the next page, `p` for the previous page, or `Esc` to return to the list. Press `h` to switch between text and hex. Both views highlight the matching bytes.

## JSON output

`-json` writes one object per match to stdout. A plain match has an empty `decoders` array. Offsets use the same decoded-byte coordinates as text output.

```text
$ printf 'c3RhdHVzOiByZWFkeQ==\n' | flagrep -json -depth 1 ready
{"file":"(stdin)","decoders":["base64"],"match":"ready","context":"status: ready","offset":8}
```

```sh
flagrep -r -json 'flag{' ./challenge/ | jq -r '.match'
flagrep -r -json 'example.com' ./samples/ > matches.jsonl
```
