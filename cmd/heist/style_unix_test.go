//go:build unix

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRunPagerExitStatus(t *testing.T) {
	// A pager that shows the output and then exits non-zero still paged it,
	// so the caller mustn't print the output again.
	pager := filepath.Join(t.TempDir(), "pager")
	if err := os.WriteFile(pager, []byte("#!/bin/sh\ncat\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PAGER", pager)
	var stdout bytes.Buffer
	if !runPager([]byte("output\n"), &stdout, &bytes.Buffer{}) {
		t.Error("runPager = false after the pager showed the output")
	}
	if stdout.String() != "output\n" {
		t.Errorf("pager output = %q", stdout.String())
	}

	t.Setenv("PAGER", filepath.Join(t.TempDir(), "missing"))
	if runPager([]byte("output\n"), &bytes.Buffer{}, &bytes.Buffer{}) {
		t.Error("runPager = true with no pager")
	}
}
