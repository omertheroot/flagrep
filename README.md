# Flagrep

Flagrep is a grep-like command-line tool for finding encoded and obfuscated strings in files, directories, and standard input. It searches the original text, then tries decoding it and searches the results for the same pattern. Each decoded match shows the chain that found it.

Flagrep is built for CTFs, malware analysis, and digital forensics. It is written in Go and uses only the standard library.

![Flagrep demo](demo.gif)

## Installation

Building Flagrep requires Go 1.25 or later.

```sh
go install github.com/omertheroot/flagrep@latest
```

Put `$(go env GOPATH)/bin` on your `PATH`, or `$(go env GOBIN)` if you set `GOBIN`. To build from source:

```sh
git clone https://github.com/omertheroot/flagrep.git
cd flagrep
go build -o flagrep .
```

Use `./flagrep` for a local build.

## Basic usage

```sh
flagrep 'pattern' file.txt
flagrep -r -i 'flag{' ./challenge/
```

Omit the file argument or use `-` to read from standard input. Use `-r` to descend into subdirectories.

```text
$ printf '633352686448567a4f6942795a57466b65513d3d\n' | flagrep ready
(stdin):8  [hex_without_spaces → base64]  status: ready
```

Flagrep decodes the hex, then the Base64. The offset `8` is where `ready` starts in `status: ready`, not in the encoded input.

## Documentation

- [Usage](docs/usage.md): search examples, filters, context, JSON, and the TUI.
- [CLI reference](docs/cli-reference.md): flags, defaults, limits, and exit codes.
- [Decoders](docs/decoders.md): supported decoders, search order, and how to add a decoder.
- [Configuration](docs/configuration.md): settings, file lookup, precedence, and validation.

## Contributing

Bug reports, decoder implementations, and performance improvements are welcome. Open an issue or pull request. Run `go test ./...` before submitting changes; see [Adding a decoder](docs/decoders.md#adding-a-decoder) for decoder tests.

## License

MIT
