# Flagrep

![flagrep demo](./demo.gif)

Flagrep is a grep-like command-line tool for finding encoded and obfuscated strings in files, directories, and standard input. It searches the original data first, then applies different decoders and searches their output for the same pattern.

It is mainly built for CTFs, malware analysis, and digital forensics. If a string has been encoded multiple times, Flagrep can work through those layers and show the decoding chain that led to the match.

Flagrep is written in Go and uses only the standard library.

## Installation

Building Flagrep requires Go 1.25 or later.

```sh
go install github.com/omertheroot/flagrep@latest
```

Make sure Go’s installation directory for executables is on your `PATH`. This is usually `$(go env GOPATH)/bin`, or `$(go env GOBIN)` if you’ve set `GOBIN`.

Alternatively, build from source:

```sh
git clone https://github.com/omertheroot/flagrep.git
cd flagrep
go build -o flagrep .
```

## Usage

```sh
flagrep [options] PATTERN [FILE...]
```

Omit the file argument or use `-` to read from standard input. Without `-r`, a directory search checks only the files directly inside that directory.

```sh
# Search a file
flagrep 'pattern' file.txt

# Search a directory recursively, ignoring case
flagrep -r -i 'flag{' ./challenge/

# Search the output of another command
strings sample.bin | flagrep 'suspicious_string'

# Search using a regular expression
flagrep -e 'flag\{[^}]+\}' file.txt

# Increase the decoding depth and number of workers
flagrep -r -workers 16 -depth 3 'flag{' ./challenge/

# Show up to 40 bytes of context on both sides
flagrep -C 40 'pattern' file.txt
```

If you built from source, use `./flagrep` instead of `flagrep`.

### Example

```sh
$ printf '633352686448567a4f6942795a57466b65513d3d\n' | flagrep ready
(stdin):8  [hex_without_spaces → base64]  status: ready
```

The input is a hexadecimal representation of `c3RhdHVzOiByZWFkeQ==`. Flagrep decodes the hex, then the Base64, and finds `ready` in the resulting text.

Each result shows the source and byte offset, followed by the decoding chain and a preview of the matching text. `[plain]` means the match was in the original input. In this example, `ready` starts at byte 8 of the decoded message.

### Showing more context

The default preview stays on the matching line. An ellipsis means the preview cuts off part of that line. Use `-expand` to see more of the decoded text, including nearby lines:

```sh
flagrep -expand 'flag{' file.txt
```

The `›` marker points to the matching line. Expanded results include up to 256 bytes on each side of the match. If you need more, use a larger range such as `-expand -A 512`. With `-json`, expansion changes only the `context` field.

In the TUI, select a result and press `Enter` or `x` to expand it. Flagrep keeps this extra context from the original search, so it doesn’t need to read or decode the file again. Press Space for the next page, `p` for the previous page, or Esc to return to the list.

### Reducing repeated and unrelated matches

A decoder can change one part of a file and leave another untouched. Flagrep avoids printing the same hit for every decoding chain by comparing the match and nearby text on the same line, ignoring spaces around the match. It keeps the first chain it finds. Separate occurrences in the same version and matches in different files are still reported.

For a more focused search, combine `-strict` with a pattern that describes the whole result:

```sh
flagrep -strict -i -e 'flag\{[a-z0-9_]+\}' ./challenge.txt
```

`-strict` skips single-byte XOR and Caesar key guessing. It still tries ROT13, ROT47, and Atbash, but only as the last step in a chain. This reduces accidental matches at the cost of missing some encodings. Omit it when you want to try all decoders, or set `"strict": true` in your configuration to use it by default.

## How it works

### Decoding

Flagrep uses breadth-first search (BFS) to explore possible decoding chains. It starts with the original input and searches each new, nonempty result that a decoder produces.

For example, with a depth of 2:

```text
Original input
├── Base64
│   ├── Hex
│   └── ROT13
├── Hex
│   ├── Base64
│   └── ROT13
└── ROT13
    ├── Base64
    └── Hex
```

This diagram shows a few possible paths. Flagrep checks shorter chains before longer ones and searches identical results only once within each traversal. A chain can also use the same decoder more than once.

The maximum depth is configurable with `-depth`:

| Depth | Behavior |
| --- | --- |
| `0` | Search the original input only |
| `1` | Try individual decoders |
| `2` | Try chains of up to two decoding steps (default) |
| `3+` | Explore deeper decoding chains |

Each extra step can add many combinations, increasing search time and the chance of unrelated matches. The Caesar and single-byte XOR decoders try multiple keys but return at most one result each per input. Flagrep therefore doesn’t explore every possible key combination. A matching chain shows how Flagrep found the text, not necessarily how it was originally encoded.

### Concurrency

Flagrep can search several files at once. It writes each result as a complete record, but the order of results from different files can vary between runs.

The number of workers can be adjusted with `-workers`. The default is 10, with a supported range of 1–64.

## Supported decoders

| Decoder | Example / description |
| --- | --- |
| Reverse | `olleH` → `Hello` |
| Space removal | `H e l l o` → `Hello` |
| Base64 | `SGVsbG8=` → `Hello` |
| Base64 URL | URL-safe Base64 |
| Base32 | `JBSWY3DP` → `Hello` |
| Hex (with spaces) | `48 65 6c 6c 6f` → `Hello` |
| Hex (without spaces) | `48656c6c6f` → `Hello` |
| Hex (0x prefix) | `0x48 0x65 0x6c 0x6c 0x6f` → `Hello` |
| ROT13 | `Uryyb` → `Hello` |
| ROT47 | Rotates the 94 ASCII characters from `!` through `~`, leaving spaces unchanged |
| Binary | `01001000` → `H` |
| Octal | `110 145 154 154 157` → `Hello` |
| URL encoding | `%48%65%6c%6c%6f` → `Hello` |
| HTML entities | `&lt;` → `<` |
| Single-byte XOR | Searches for a matching key in the range `0x01`–`0xFF` |
| Atbash | `Svool` → `Hello` |
| Morse code | `.... . .-.. .-.. ---` → `HELLO` |
| Unicode escapes | `\u0048\u0065\u006c\u006c\u006f` → `Hello` |
| Ascii85 | Base85 binary-to-text encoding |
| Caesar / ROT-N | Tries alphabetic rotations |

Use `-depth 1` to try each decoder independently. The CLI doesn’t select individual decoders by name.

## Options

| Flag | Description |
| --- | --- |
| `-r` | Search directories recursively |
| `-i` | Ignore case |
| `-e` | Treat the pattern as a Go regular expression |
| `-depth N` | Maximum decoding depth (default: 2) |
| `-strict` | Skip key guessing and restrict letter substitutions to the final decoding step |
| `-workers N` | Number of concurrent file workers (default: 10) |
| `-A N` | Bytes of context after a match (default: 30) |
| `-B N` | Bytes of context before a match (default: 10) |
| `-C N` | Bytes of context on both sides |
| `-expand` | Show a wider decoded context, up to 256 bytes per side by default |
| `-exclude-dir LIST` | Comma-separated directory names to skip |
| `-entropy-threshold N` | Skip inputs with entropy below the given threshold |
| `-magic LIST` | Filter files by their magic bytes |
| `-tui` | Browse matches in an interactive terminal UI |
| `-json` | Output matches as JSON Lines |
| `-v` | Write search diagnostics to standard error |
| `-init-config [PATH]` | Create an editable config with every setting and exit |
| `-version` | Show the version and exit |
| `-cpuprofile FILE` | Write a Go CPU profile |
| `-memprofile FILE` | Write a Go heap profile |
| `-h` | Show help |

Patterns are literal and case-sensitive by default. Put options before the pattern. If the pattern starts with a dash, use `--` before it: `flagrep -- '-debug' app.log`.

Unlike `grep`, Flagrep uses `-e` to enable regular expressions and `-v` for verbose output, not to invert matches.

Context is measured in bytes, not lines. `-A` and `-B` override `-C` on their respective sides. Use `-C 0` to omit surrounding text while keeping the file and decoder details.

## Advanced usage

### Entropy filtering

The `-entropy-threshold` option uses Shannon entropy to skip inputs below a given threshold. Entropy ranges from 0 to 8 bits per byte and can be useful for narrowing a search to compressed, encrypted, or packed data.

```sh
flagrep -r -entropy-threshold 6.5 -v 'key' ./samples/
```

With `-v`, entropy values are printed to stderr. Entropy alone does not distinguish encryption from compression or other high-entropy data. It is calculated over the entire input, so enabling this filter can also skip files containing short encoded strings.

### Magic bytes filtering

The `-magic` option selects files based on their signatures rather than extensions.

```sh
# Search ELF binaries
flagrep -r -magic ELF 'main' /usr/bin/

# Search several file types
flagrep -r -magic ELF,MZ,SCRIPT 'exec' /opt/
```

Supported types include `ELF`, `MZ`, `PDF`, `PNG`, `JPEG`, `GIF`, `ZIP`, `GZIP`, `RAR`, `7Z`, `SCRIPT`, and `SQLITE`.

This is a file filter, not a format parser. It does not extract archives, render PDFs, or read text from image pixels.

### Interactive TUI

```sh
flagrep -tui -r 'flag{' ./challenge/
```

The TUI shows one match per row. Move through the list to see the selected file, byte offset, decoder chain, and matching text. On wide terminals the preview appears beside the list. On smaller screens it moves below the list or gives way to the results. Press Enter for the expanded view.

The TUI runs on Linux, macOS, and supported BSD terminals. Set `NO_COLOR=1` to use it without colors.

| Key | Action |
| --- | --- |
| `j` / `k`, `↑` / `↓` | Move between matches |
| `n` / `p` | Next / previous page |
| `Enter` / `x` | Expand the selected match and show its decoded context and byte offset |
| `g` / `G` | Jump to the first or last result |
| `/` then `Enter` | Filter by filename, decoder name, match, or surrounding text |
| `Esc` | Cancel filter entry or clear the active filter from the results list |
| `h` / `d` | View context as hex / try another decoder |
| `y` / `o` | Copy the match / open the file in your editor |
| `e` | Export filtered results |
| `?` | Show help |
| `q` | Quit |

Filtering works on existing results and doesn’t rerun the search. In the expanded view, `h` switches between text and hex, with the matching bytes highlighted in both.

### JSON output

Use `-json` to process results with other tools or save them for later.

```sh
$ printf 'c3RhdHVzOiByZWFkeQ==\n' | flagrep -json -depth 1 ready
{"file":"(stdin)","decoders":["base64"],"match":"ready","context":"status: ready","offset":8}
```

```sh
flagrep -r -json 'flag{' ./challenge/ | jq -r '.match'
flagrep -r -json 'example.com' ./samples/ > matches.jsonl
```

Each match is written as a separate JSON object. For a plain-text match, `decoders` is an empty array. Diagnostics go to standard error.

Offsets count bytes from zero in the text that matched. In the example, `ready` starts eight bytes into `status: ready`, not eight bytes into the Base64 input. When decoding multiline standard input, Flagrep also tries nonempty lines separately. For those results, the offset is relative to the decoded line.

`-json` and `-tui` cannot be used together.

## Configuration

Run `flagrep -init-config` to create `~/.config/flagrep/config.json`. It includes every supported setting with its built-in default, so you can edit the values without looking up the field names. Flagrep creates missing parent directories and won’t overwrite an existing file.

```sh
# Create the default user configuration
flagrep -init-config

# Create .flagrep.json in the current directory
flagrep -init-config .

# Choose an exact filename
flagrep -init-config ./project/.flagrep.json
```

An existing directory or a path ending in `/` gets a `.flagrep.json` file inside it. Other paths are treated as filenames. Custom filenames are useful as templates, but only the locations listed below are loaded automatically.

For example, you can change these four settings and leave the rest at their defaults:

```json
{
  "recursive": true,
  "ignore_case": true,
  "depth": 1,
  "workers": 4
}
```

Flagrep looks for configuration files in the following order and uses the first one it finds:

1. `~/.config/flagrep/config.json`
2. `./.flagreprc`
3. `./.flagrep.json`
4. `~/.flagreprc`
5. `~/.flagrep.json`

Command-line options override configuration values.

By default, recursive searches skip `.git`, `node_modules`, `__pycache__`, `.venv`, and `venv`. Use `-exclude-dir` to replace this list.

## Adding a decoder

In [`decoders/decoders.go`](decoders/decoders.go), write a function with the signature `func(string) (string, error)` and register it in the map returned by `Default()`. For example, the existing ROT13 entry is:

```go
"rot13": rot13Decoder,
```

The map key is the name shown in the decoding chain. Both the search engine and the TUI use this registry. The search skips errors, empty results, and unchanged input.

Add tests for valid and malformed input in [`decoders/decoders_test.go`](decoders/decoders_test.go), then run `go test ./...`.

## Limits and exit codes

Flagrep reports up to five matches in the original input and up to five per distinct decoded version. This display limit doesn’t cause an error.

Each file or standard input stream is limited to 32 MiB. Flagrep also limits decoding work and the amount of data it keeps in memory. Exceeding one of these limits causes an error, and any results already printed may be incomplete.

| Code | Meaning |
| --- | --- |
| `0` | Search completed with at least one match |
| `1` | Search completed without a match |
| `2` | An error occurred |

Run `flagrep -h` for the full list of options and defaults.

## Contributing

Bug reports, decoder implementations, and performance improvements are welcome. Open an issue or submit a pull request.

## License

MIT
