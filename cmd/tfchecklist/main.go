// Command tfchecklist reads a Terraform repository and reports which lines of
// the Terraform production checklist it meets. It reads files only: it never
// runs Terraform and never calls a cloud API.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/oreondev/terraform-production-checklist/internal/checks"
	"github.com/oreondev/terraform-production-checklist/internal/repo"
	"github.com/oreondev/terraform-production-checklist/internal/report"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("tfchecklist", flag.ContinueOnError)
	format := fs.String("format", "text", "output format: text, markdown or json")
	failOn := fs.String("fail-on", "fail", "exit with status 1 on: fail, warn or never")
	skip := fs.String("skip", "", "comma-separated check numbers to leave out, for example 5.3,7.3")
	maxF := fs.Int("max-findings", 5, "findings to list per check (0 lists all)")
	list := fs.Bool("list", false, "list the checks and exit")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: tfchecklist [flags] [path]\n\nReads the Terraform repository at path (default: the current directory).\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			version = bi.Main.Version
		}
	}
	if *showVersion {
		fmt.Println("tfchecklist", version)
		return 0
	}
	if *list {
		for _, c := range checks.All() {
			kind := "automatic"
			if c.Run == nil {
				kind = "by hand"
			}
			fmt.Printf("%s  %-9s  %s\n", c.ID, kind, c.Title)
		}
		return 0
	}
	path := "."
	if fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	r, err := repo.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tfchecklist:", err)
		return 2
	}
	if len(r.Dirs) == 0 {
		fmt.Fprintln(os.Stderr, "tfchecklist: no .tf or .tofu files found under", path)
		return 2
	}
	skipSet := map[string]bool{}
	for _, id := range strings.Split(*skip, ",") {
		if id = strings.TrimSpace(id); id != "" {
			skipSet[id] = true
		}
	}
	out := checks.RunAll(r, skipSet)
	h := report.Header{Version: version, Path: path, Roots: len(r.Roots()), Modules: len(r.Modules())}
	if !r.GitTracked {
		h.Notes = append(h.Notes, "not a Git repository: every file on disk is treated as committed")
	}
	for _, e := range r.ParseErrors {
		h.Notes = append(h.Notes, "could not parse "+e)
	}
	switch *format {
	case "json":
		if err := report.JSON(os.Stdout, h, out); err != nil {
			fmt.Fprintln(os.Stderr, "tfchecklist:", err)
			return 2
		}
	case "markdown", "md":
		report.Markdown(os.Stdout, h, out, *maxF)
	case "text":
		report.Text(os.Stdout, h, out, *maxF)
	default:
		fmt.Fprintln(os.Stderr, "tfchecklist: unknown format", *format)
		return 2
	}
	s := report.Summarise(out)
	switch *failOn {
	case "fail":
		if s.Fail > 0 {
			return 1
		}
	case "warn":
		if s.Fail+s.Warn > 0 {
			return 1
		}
	case "never":
	default:
		fmt.Fprintln(os.Stderr, "tfchecklist: unknown -fail-on value", *failOn)
		return 2
	}
	return 0
}
