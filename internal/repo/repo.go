// Package repo reads a Terraform or OpenTofu repository from disk: the .tf and .tofu files, the
// pipeline definitions and the list of files tracked by Git. It never runs
// Terraform and never talks to a cloud API.
package repo

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// Kind says how a directory with .tf files is used.
type Kind int

const (
	// Root is a directory Terraform is run in (it has a backend, a cloud
	// block or configured providers).
	Root Kind = iota
	// Module is reusable code called from somewhere else.
	Module
	// Example is example or test code. Most checks skip it.
	Example
)

func (k Kind) String() string {
	switch k {
	case Root:
		return "root"
	case Module:
		return "module"
	}
	return "example"
}

// File is one parsed .tf file.
type File struct {
	Path string // relative to the repository root, forward slashes
	Src  []byte
	Body *hclsyntax.Body
}

// Block is an HCL block together with the file it came from.
type Block struct {
	*hclsyntax.Block
	File *File
}

// Line is the line the block starts on.
func (b Block) Line() int { return b.TypeRange.Start.Line }

// Source is the block's text.
func (b Block) Source() string {
	start, end := b.TypeRange.Start.Byte, b.CloseBraceRange.End.Byte
	if end > len(b.File.Src) || start > end {
		return ""
	}
	return string(b.File.Src[start:end])
}

// Dir is a directory that holds .tf files.
type Dir struct {
	Path  string // relative; "." for the repository root
	Kind  Kind
	Files []*File
}

// Blocks returns the top-level blocks of one type, for example "resource".
func (d *Dir) Blocks(typ string) []Block {
	var out []Block
	for _, f := range d.Files {
		for _, b := range f.Body.Blocks {
			if b.Type == typ {
				out = append(out, Block{b, f})
			}
		}
	}
	return out
}

// Nested returns the blocks of one type directly inside a parent block.
func Nested(parent Block, typ string) []Block {
	var out []Block
	for _, b := range parent.Body.Blocks {
		if b.Type == typ {
			out = append(out, Block{b, parent.File})
		}
	}
	return out
}

// HasFile reports whether the directory itself contains a file with this name
// (case-insensitive).
func (d *Dir) HasFile(r *Repo, name string) bool {
	for _, p := range r.AllFiles {
		if filepath.ToSlash(filepath.Dir(p)) == d.Path && strings.EqualFold(filepath.Base(p), name) {
			return true
		}
	}
	return false
}

// TextFile is a pipeline or configuration file kept as plain text.
type TextFile struct {
	Path string
	Text string
}

// Repo is everything the checks look at.
type Repo struct {
	Path        string
	Dirs        []*Dir
	CI          []TextFile // pipeline definitions
	Hooks       []TextFile // pre-commit configuration
	AllFiles    []string   // every file path, relative, forward slashes
	GitTracked  bool       // true when AllFiles came from "git ls-files"
	ParseErrors []string
}

// Roots returns the directories Terraform is run in.
func (r *Repo) Roots() []*Dir { return r.byKind(Root) }

// Modules returns the reusable modules.
func (r *Repo) Modules() []*Dir { return r.byKind(Module) }

// Code returns roots and modules, without examples.
func (r *Repo) Code() []*Dir {
	return append(r.Roots(), r.Modules()...)
}

func (r *Repo) byKind(k Kind) []*Dir {
	var out []*Dir
	for _, d := range r.Dirs {
		if d.Kind == k {
			out = append(out, d)
		}
	}
	return out
}

var skipDirs = map[string]bool{".git": true, ".terraform": true, "node_modules": true, ".terragrunt-cache": true}

var examplePath = regexp.MustCompile(`(^|/)(examples?|tests?|testdata|fixtures?)(/|$)`)

// Load reads the repository at path.
func Load(path string) (*Repo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(abs); err != nil {
		return nil, err
	}
	r := &Repo{Path: abs}
	r.AllFiles, r.GitTracked = listFiles(abs)

	// OpenTofu reads .tofu files as well as .tf files. When both foo.tf and
	// foo.tofu sit in the same directory, OpenTofu uses foo.tofu and ignores
	// foo.tf, so the .tf file is skipped here too.
	present := map[string]bool{}
	for _, rel := range r.AllFiles {
		present[rel] = true
	}
	byDir := map[string]*Dir{}
	for _, rel := range r.AllFiles {
		base := filepath.Base(rel)
		switch {
		case IsConfigFile(base):
			if strings.HasSuffix(base, ".tf") && present[strings.TrimSuffix(rel, ".tf")+".tofu"] {
				continue
			}
			src, err := os.ReadFile(filepath.Join(abs, rel))
			if err != nil {
				continue
			}
			parsed, diags := hclsyntax.ParseConfig(src, rel, hcl.Pos{Line: 1, Column: 1})
			if diags.HasErrors() || parsed == nil {
				r.ParseErrors = append(r.ParseErrors, rel+": "+diags.Error())
				continue
			}
			body, ok := parsed.Body.(*hclsyntax.Body)
			if !ok {
				continue
			}
			dp := filepath.ToSlash(filepath.Dir(rel))
			d := byDir[dp]
			if d == nil {
				d = &Dir{Path: dp}
				byDir[dp] = d
			}
			d.Files = append(d.Files, &File{Path: rel, Src: src, Body: body})
		case isCI(rel):
			t, ok := readText(abs, rel)
			// A Kubernetes manifest that deploys Atlantis is also called
			// atlantis.yaml; only the repository config has these keys.
			if ok && strings.HasPrefix(base, "atlantis.") && !strings.Contains(t, "projects:") && !strings.Contains(t, "workflows:") {
				ok = false
			}
			if ok {
				r.CI = append(r.CI, TextFile{rel, t})
			}
		case base == ".pre-commit-config.yaml" || base == ".pre-commit-config.yml":
			if t, ok := readText(abs, rel); ok {
				r.Hooks = append(r.Hooks, TextFile{rel, t})
			}
		}
	}
	for _, d := range byDir {
		r.Dirs = append(r.Dirs, d)
	}
	sort.Slice(r.Dirs, func(i, j int) bool { return r.Dirs[i].Path < r.Dirs[j].Path })
	classify(r)
	return r, nil
}

// IsConfigFile reports whether a file name is Terraform or OpenTofu
// configuration in native syntax (.tf or .tofu). JSON variants are not parsed.
func IsConfigFile(name string) bool {
	return strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tofu")
}

func readText(abs, rel string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(abs, rel))
	if err != nil || len(b) > 2<<20 {
		return "", false
	}
	return string(b), true
}

func isCI(rel string) bool {
	base := filepath.Base(rel)
	switch {
	case strings.HasPrefix(rel, ".github/workflows/") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
		return true
	case base == ".gitlab-ci.yml", base == "bitbucket-pipelines.yml", base == "Jenkinsfile",
		base == "atlantis.yaml", base == "atlantis.yml", base == "cloudbuild.yaml", base == "cloudbuild.yml",
		base == "buildspec.yml", base == "buildspec.yaml", base == ".drone.yml":
		return true
	case strings.HasPrefix(base, "azure-pipelines") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
		return true
	case strings.HasPrefix(rel, ".gitlab/ci/") || strings.HasPrefix(rel, ".circleci/") || strings.HasPrefix(rel, ".buildkite/"):
		return strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")
	}
	return false
}

// listFiles prefers Git's view of the repository, so that ignored and
// untracked files (a local .terraform directory, a developer's tfvars) do not
// count as committed. Outside Git it walks the directory.
func listFiles(abs string) ([]string, bool) {
	cmd := exec.Command("git", "-C", abs, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err == nil && out.Len() > 0 {
		var files []string
		for _, p := range strings.Split(out.String(), "\x00") {
			if p == "" {
				continue
			}
			if _, err := os.Stat(filepath.Join(abs, p)); err == nil {
				files = append(files, filepath.ToSlash(p))
			}
		}
		sort.Strings(files)
		return files, true
	}
	var files []string
	_ = filepath.WalkDir(abs, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if skipDirs[e.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if rel, err := filepath.Rel(abs, p); err == nil {
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(files)
	return files, false
}

// classify decides which directories are roots, modules or examples.
func classify(r *Repo) {
	called := map[string]bool{} // directories used as a local module source
	for _, d := range r.Dirs {
		for _, m := range d.Blocks("module") {
			src, ok := StringAttr(m, "source")
			if ok && (strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../")) {
				called[filepath.ToSlash(filepath.Join(d.Path, src))] = true
			}
		}
	}
	for _, d := range r.Dirs {
		switch {
		case examplePath.MatchString(d.Path):
			d.Kind = Example
		case hasBackendOrCloud(d):
			d.Kind = Root
		case called[d.Path] || strings.Contains("/"+d.Path+"/", "/modules/"):
			d.Kind = Module
		case len(d.Blocks("provider")) > 0:
			d.Kind = Root
		case len(d.Blocks("variable")) > 0:
			d.Kind = Module
		default:
			d.Kind = Root
		}
	}
}

func hasBackendOrCloud(d *Dir) bool {
	for _, t := range d.Blocks("terraform") {
		if len(Nested(t, "backend")) > 0 || len(Nested(t, "cloud")) > 0 {
			return true
		}
	}
	return false
}

// StringAttr returns a block attribute when it is a plain string literal.
func StringAttr(b Block, name string) (string, bool) {
	a, ok := b.Body.Attributes[name]
	if !ok {
		return "", false
	}
	v, diags := a.Expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.IsKnown() || v.Type().FriendlyName() != "string" {
		return "", false
	}
	return v.AsString(), true
}

// AttrSource returns the text of an attribute's value, or "" when it is absent.
func AttrSource(b Block, name string) string {
	a, ok := b.Body.Attributes[name]
	if !ok {
		return ""
	}
	rng := a.Expr.Range()
	if rng.End.Byte > len(b.File.Src) || rng.Start.Byte > rng.End.Byte {
		return ""
	}
	return strings.TrimSpace(string(b.File.Src[rng.Start.Byte:rng.End.Byte]))
}

// HasAttr reports whether the block sets the attribute at all.
func HasAttr(b Block, name string) bool {
	_, ok := b.Body.Attributes[name]
	return ok
}

// AttrLine is the line an attribute is on, or the block's line when absent.
func AttrLine(b Block, name string) int {
	if a, ok := b.Body.Attributes[name]; ok {
		return a.SrcRange.Start.Line
	}
	return b.Line()
}

// ReadText reads a file of the repository as text (at most 2 MB).
func ReadText(r *Repo, rel string) (string, bool) {
	return readText(r.Path, rel)
}

// IsExample reports whether a path is under an examples, test or fixtures directory.
func IsExample(rel string) bool { return examplePath.MatchString(rel) }
