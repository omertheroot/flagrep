# Decoders

## Supported decoders

Run `flagrep -list-decoders` for the names used in output. The CLI does not select individual decoders by name.

| Name | Transformation or example |
| --- | --- |
| `reverse` | `olleH` → `Hello` |
| `space_removal` | `H e l l o` → `Hello` (removes ASCII spaces) |
| `base64` | `SGVsbG8=` → `Hello` |
| `base64_url` | URL-safe Base64 |
| `base32` | `JBSWY3DP` → `Hello` |
| `hex_with_spaces` | `48 65 6c 6c 6f` → `Hello` |
| `hex_without_spaces` | `48656c6c6f` → `Hello` |
| `hex_with_prefix` | `0x48 0x65 0x6c 0x6c 0x6f` → `Hello` |
| `rot13` | `Uryyb` → `Hello` |
| `rot47` | Rotates the 94 ASCII characters from `!` through `~`, leaving spaces unchanged |
| `binary` | `01001000` → `H` |
| `octal` | `110 145 154 154 157` → `Hello` |
| `url` | `%48%65%6c%6c%6f` → `Hello` |
| `html` | `&lt;` → `<` |
| `xor_bruteforce` | Single-byte XOR; searches for a matching key in `0x01`–`0xFF` |
| `atbash` | `Svool` → `Hello` |
| `morse` | `.... . .-.. .-.. ---` → `HELLO` |
| `unicode_escape` | `\u0048\u0065\u006c\u006c\u006f` → `Hello` |
| `base85` | Ascii85 binary-to-text encoding |
| `caesar` | Tries alphabetic rotations; ROT13 has its own decoder |

## Decoding chains

Flagrep searches the original input first. It then uses breadth-first search (BFS) to try shorter chains before longer ones. At each step it tries decoders in name order. It skips errors, empty results, and unchanged input. Each distinct result is searched once per traversal. The same decoder can appear more than once in a chain.

For example, these are a few paths a depth-2 search can try:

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

| `-depth` | Behavior |
| --- | --- |
| `0` | Search the original input only. |
| `1` | Try each decoder independently. |
| `2` | Try chains of up to two steps (default). |
| `3+` | Explore deeper chains. Each step can add work and accidental matches. |

With `-strict`, Flagrep skips Caesar and single-byte XOR key guessing. ROT13, ROT47, and Atbash can end a chain but cannot feed another decoder. This cuts noise but can miss results.

Caesar and single-byte XOR use the search pattern to choose a result. Each returns at most one result per input, so Flagrep does not explore every key combination. A chain shows how Flagrep found the text, not how it was necessarily encoded.

For multiline stdin with decoding enabled, Flagrep searches the whole input first, then tries decoding each nonempty trimmed line separately. The line pass does not repeat the plain-text search.

## Deduplication

Some decoders change one part of an input and leave another untouched. Flagrep compares the matching text and fingerprints of its surrounding text to suppress repeats across versions of the same input. It uses both same-line context with ASCII spaces removed and a token-based comparison that accounts for line and word position. The first accepted hit keeps its chain. This is best effort: transformations that rearrange text can still produce repeated hits. Separate occurrences in the same version and matches in different files are tracked independently.

## Concurrency and search limits

File workers search inputs concurrently. Flagrep writes complete records, but the order of records from different files can vary between runs. Large buffered files are processed one at a time among file workers to bound memory use. See [`-workers`](cli-reference.md#search) and [Limits](cli-reference.md#limits).

Each traversal tracks decoded states and bounds the size of the pending queue. A file or stdin search also has a shared decoding work budget, including the stdin line pass. If a budget is exhausted, Flagrep reports an error rather than silently treating the partial search as complete.

## Adding a decoder

In [`decoders/decoders.go`](../decoders/decoders.go), add a function with the signature `func(string) (string, error)` and register it in the map returned by `Default()`. For example:

```go
"rot13": rot13Decoder,
```

The map key appears in decoding chains and `-list-decoders`. Both the search engine and the TUI decoder playground use this registry. The search engine substitutes pattern-aware versions of Caesar and single-byte XOR.

Add tests for valid and malformed input in [`decoders/decoders_test.go`](../decoders/decoders_test.go), then run `go test ./...` from the repository root.
