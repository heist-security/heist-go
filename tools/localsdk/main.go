// Command localsdk writes the SDK module at a commit into a directory that
// works as a GOPROXY, under a version whose tag doesn't exist yet. The release
// PR uses it to pin the CLI to the SDK version released with it: go get and go
// mod tidy then compute go.sum from this module, built the way the Go module
// proxy builds it from the tag, so the hashes match the published release.
//
// Usage:
//
//	go run ./localsdk -repo .. -rev HEAD -version v1.2.3 -dir /tmp/proxy
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

func main() {
	repo := flag.String("repo", ".", "Git repository containing the SDK module at its root")
	rev := flag.String("rev", "HEAD", "commit to build the module from")
	version := flag.String("version", "", "module version, for example v1.2.3")
	dir := flag.String("dir", "", "GOPROXY directory to write")
	flag.Parse()
	if *version == "" || *dir == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*repo, *rev, *version, *dir); err != nil {
		log.Fatal(err)
	}
}

func run(repo, rev, version, dir string) error {
	gomod, err := exec.Command("git", "-C", repo, "show", rev+":go.mod").Output()
	if err != nil {
		return fmt.Errorf("read go.mod at %s: %w", rev, err)
	}
	m := module.Version{Path: modfile.ModulePath(gomod), Version: version}
	if m.Path == "" {
		return fmt.Errorf("no module path in go.mod at %s", rev)
	}
	escaped, err := module.EscapePath(m.Path)
	if err != nil {
		return err
	}
	base := filepath.Join(dir, escaped, "@v")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}

	f, err := os.Create(filepath.Join(base, version+".zip"))
	if err != nil {
		return err
	}
	// The same function the module proxy's builds use: it takes the files at
	// rev and leaves out directories with their own go.mod, such as cmd/heist.
	if err := zip.CreateFromVCS(f, m, repo, rev, ""); err != nil {
		f.Close()
		return fmt.Errorf("build module zip: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}

	info, err := json.Marshal(struct{ Version string }{version})
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		version + ".mod":  gomod,
		version + ".info": info,
		"list":            []byte(version + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(base, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
