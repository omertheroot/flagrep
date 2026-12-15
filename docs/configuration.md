# Configuration

## Create a config

```sh
# Create the default user config
flagrep -init-config

# Create .flagrep.json in the current directory
flagrep -init-config .

# Choose an exact filename
flagrep -init-config ./project/.flagrep.json
```

Without a path, `-init-config` creates `~/.config/flagrep/config.json`. An existing directory or a path ending in `/` gets a `.flagrep.json` file inside it. Other paths are treated as filenames. Flagrep creates missing parent directories and does not overwrite an existing file. The generated file contains all supported settings with their built-in defaults.

## File lookup and precedence

Flagrep checks these paths in order and loads only the first one it finds:

1. `~/.config/flagrep/config.json`
2. `./.flagreprc`
3. `./.flagrep.json`
4. `~/.flagreprc`
5. `~/.flagrep.json`

The `./` paths are relative to the working directory, not the directory being searched. The user config in `~/.config/flagrep/` takes precedence over both working-directory files. Use `-config FILE` to bypass discovery:

```sh
flagrep -config ./project/.flagrep.json 'ready' file.txt
```

Settings in the selected file override built-in defaults. Explicit flags override the file, including `false`, `0`, and empty lists where valid. For example, `-r=false` disables recursion and `-exclude-dir ''` clears the directory skip list for one search.

## Settings

All config files use JSON, including `.flagreprc`. Omitted fields keep their built-in defaults. For example:

```json
{
  "recursive": true,
  "ignore_case": true,
  "depth": 1,
  "workers": 4
}
```

| JSON keys | Type | Corresponding flags (in the same order) |
| --- | --- | --- |
| `recursive`, `ignore_case`, `use_regex`, `strict` | Boolean | `-r`, `-i`, `-e`, `-strict` |
| `depth`, `workers`, `max_matches`, `max_input_mib` | Integer | `-depth`, `-workers`, `-max-matches`, `-max-input-mib` |
| `include`, `exclude`, `exclude_dirs`, `magic_filter` | Array of strings | `-include`, `-exclude`, `-exclude-dir`, `-magic` |
| `entropy_threshold` | Number | `-entropy-threshold` |
| `context`, `before_context`, `after_context` | Integer | `-C`, `-B`, `-A` |
| `expand`, `only_matching`, `count`, `files_with_matches`, `quiet` | Boolean | `-expand`, `-o`, `-c`, `-l`, `-q` |
| `json_output`, `tui_mode`, `verbose`, `progress`, `stats` | Boolean | `-json`, `-tui`, `-v`, `-progress`, `-stats` |

See the [CLI reference](cli-reference.md) for the defaults and allowed ranges. The config-only default `"context": -1` keeps `before_context` and `after_context` separate. Set `context` to `0` for no surrounding text in the regular preview, or set it to a positive number for the same range on both sides. A nonnegative `context` takes precedence over the separate ranges in the file; explicit `-A` and `-B` still take precedence on their respective sides. On the command line, `-C` must be nonnegative.

## Validation

```sh
flagrep -check-config
flagrep -check-config ./project/.flagrep.json
flagrep -config ./project/.flagrep.json -check-config -workers 4
```

With no filename, `-check-config` validates the selected config or the built-in defaults. It checks effective search settings, including explicit flag overrides, without searching any inputs. Use either a positional filename or `-config FILE`, not both.

A config must be a regular file no larger than 1 MiB. Unknown keys, `null` values, wrong types, and trailing content after the JSON object are rejected. If a discovered file cannot be read or decoded, a normal search warns and uses the built-in defaults. An explicit `-config` or `-check-config` fails instead. Invalid effective settings, such as an out-of-range worker count or conflicting output modes, fail validation rather than falling back.
