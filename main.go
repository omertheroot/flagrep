package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/pprof"
	"slices"
	"strings"

	"github.com/omertheroot/flagrep/search"
	"github.com/omertheroot/flagrep/tui"
)

var version = "1.1.0"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) (status int) {
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "flagrep:", search.TerminalText(err.Error())); return 2 }
	c, err := search.LoadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Warning:", search.TerminalText(err.Error()))
	}
	flags := flag.NewFlagSet("flagrep", flag.ContinueOnError)
	flags.BoolVar(&c.Recursive, "r", c.Recursive, "Recursively search directories")
	flags.BoolVar(&c.IgnoreCase, "i", c.IgnoreCase, "Ignore case")
	flags.IntVar(&c.Workers, "workers", c.Workers, "Concurrency limit (1-64)")
	flags.IntVar(&c.Depth, "depth", c.Depth, "Decoder depth (0 for plain search)")
	flags.BoolVar(&c.Strict, "strict", c.Strict, "Skip key guessing and restrict substitution chains")
	flags.BoolVar(&c.Expand, "expand", c.Expand, "Show up to 256 bytes on each side of the match")
	flags.BoolVar(&c.Verbose, "v", c.Verbose, "Verbose diagnostics")
	flags.IntVar(&c.AfterContext, "A", c.AfterContext, "Bytes of trailing context")
	flags.IntVar(&c.BeforeContext, "B", c.BeforeContext, "Bytes of leading context")
	flags.IntVar(&c.Context, "C", c.Context, "Bytes of context on each side")
	flags.BoolVar(&c.UseRegex, "e", c.UseRegex, "Enable Go regular expressions")
	flags.BoolVar(&c.JSONOutput, "json", c.JSONOutput, "Emit one JSON object per match")
	exclude := flags.String("exclude-dir", strings.Join(c.ExcludeDirs, ","), "Directory names to skip, separated by commas")
	flags.Float64Var(&c.EntropyThreshold, "entropy-threshold", c.EntropyThreshold, "Minimum entropy (0-8)")
	magic := flags.String("magic", strings.Join(c.MagicFilter, ","), "Comma-separated magic types (e.g. ELF,MZ,PDF)")
	flags.BoolVar(&c.TUIMode, "tui", c.TUIMode, "Browse results interactively")
	initConfig := flags.Bool("init-config", false, "Create a config file with all default settings")
	showVersion := flags.Bool("version", false, "Show version information")
	cpu := flags.String("cpuprofile", "", "Write CPU profile to file")
	mem := flags.String("memprofile", "", "Write memory profile to file")
	flags.Usage = func() { printUsage(flags) }
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *initConfig {
		if flags.NArg() > 1 || flags.NFlag() != 1 || (flags.NArg() == 1 && flags.Arg(0) == "") {
			return fail(errors.New("usage: flagrep -init-config [PATH]"))
		}
		path, err := search.InitConfig(flags.Arg(0))
		if err != nil {
			return fail(err)
		}
		fmt.Println("Created", search.TerminalText(path))
		return 0
	}
	if *showVersion {
		fmt.Println("flagrep version", version)
		return 0
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}
	set := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if c.Context < 0 {
		return fail(errors.New("context must be nonnegative"))
	}
	if set["C"] || c.Context != 0 {
		if !set["A"] {
			c.AfterContext = c.Context
		}
		if !set["B"] {
			c.BeforeContext = c.Context
		}
	}
	s := search.NewSearcher(flags.Args()[1:], flags.Arg(0), c.Recursive, !c.IgnoreCase, c.UseRegex, c.Workers, c.Depth, c.BeforeContext, c.AfterContext, c.Verbose, c.JSONOutput, splitList(*exclude), c.EntropyThreshold, splitList(strings.ToUpper(*magic)), c.TUIMode)
	s.Strict = c.Strict
	s.Expand = c.Expand
	defaults := search.DefaultConfig()
	s.ExplicitContext = set["A"] || set["B"] || set["C"] || c.BeforeContext != defaults.BeforeContext || c.AfterContext != defaults.AfterContext
	if err := s.Validate(); err != nil {
		return fail(err)
	}
	if *cpu != "" && *cpu == *mem {
		return fail(errors.New("CPU and memory profiles need separate files"))
	}
	for _, path := range []string{*cpu, *mem} {
		if path != "" {
			if err := search.CheckRegularPath(path); err != nil {
				return fail(err)
			}
		}
	}
	if *cpu != "" {
		f, err := search.OpenProfile(*cpu, append(slices.Clip(s.Paths), *mem))
		if err != nil {
			return fail(err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			f.Close()
			return fail(err)
		}
		defer func() {
			pprof.StopCPUProfile()
			if err := f.Close(); err != nil {
				status = fail(err)
			}
		}()
	}
	if *mem != "" {
		defer func() {
			f, err := search.OpenProfile(*mem, append(slices.Clip(s.Paths), *cpu))
			if err == nil {
				err = errors.Join(pprof.WriteHeapProfile(f), f.Close())
			}
			if err != nil {
				status = fail(err)
			}
		}()
	}
	if c.Verbose {
		fmt.Fprintf(os.Stderr, "Searching for %q (depth %d)\n", s.Pattern, s.Depth)
	}
	if err := s.Run(); err != nil {
		return fail(err)
	}
	if c.TUIMode {
		ui := tui.New(s.MatchCollector.Matches)
		ui.Pattern = s.Pattern
		if err := ui.Run(); err != nil {
			return fail(err)
		}
	}
	if !s.Matched() {
		return 1
	}
	return 0
}

func printUsage(flags *flag.FlagSet) {
	w := flags.Output()
	fmt.Fprintln(w, "flagrep  ·  Search plain and encoded text")
	fmt.Fprintln(w, "\nUsage: flagrep [options] PATTERN [FILE...]\n       flagrep -init-config [PATH]\n       Omit FILE or use - to read from stdin.")
	const labelWidth = 26
	group := func(title string, names ...string) {
		fmt.Fprintf(w, "\n%s\n", title)
		for _, name := range names {
			f := flags.Lookup(name)
			arg, usage := flag.UnquoteUsage(f)
			label := "-" + name
			if name == "init-config" {
				label += " [PATH]"
			}
			switch arg {
			case "int", "float":
				label += " N"
			case "string":
				if name == "magic" || name == "exclude-dir" {
					label += " LIST"
				} else {
					label += " FILE"
				}
			}
			if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
				value := "(default: " + search.TerminalText(f.DefValue) + ")"
				if len(usage)+len(value) > 50 {
					usage += "\n" + strings.Repeat(" ", labelWidth+3) + value
				} else {
					usage += " " + value
				}
			}
			fmt.Fprintf(w, "  %-*s %s\n", labelWidth, label, usage)
		}
	}
	group("Search", "r", "i", "e", "depth", "strict", "workers")
	group("Filters", "exclude-dir", "magic", "entropy-threshold")
	group("Results", "expand", "C", "B", "A", "json", "tui", "v")
	group("Other", "init-config", "cpuprofile", "memprofile", "version")
	fmt.Fprintf(w, "  %-*s Show this help\n", labelWidth, "-h")
	fmt.Fprintln(w, "\nExample: flagrep -r -strict -expand 'flag{' ./samples")
}

func splitList(value string) []string {
	var result []string
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			result = append(result, item)
		}
	}
	return result
}
