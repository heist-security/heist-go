package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/heist-security/heist-go/heist"
)

func TestInboxTableStyled(t *testing.T) {
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })

	var items []heist.InboxItem
	if err := json.Unmarshal([]byte(inboxJSON), &items); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := writeInboxTable(&b, styles{on: true, palette: newPalette(true)}, items[:2]); err != nil {
		t.Fatal(err)
	}
	want := "ID          KIND            AT                SUMMARY\n" +
		"finding:f1  finding         2026-11-03 00:00  HIGH SQL injection\n" +
		"minor       minor-findings  2026-11-02 00:00  2 minor findings\n"
	if got := ansi.Strip(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
}

func TestRetestRequestsStyled(t *testing.T) {
	retests := []heist.RetestRequest{
		{FindingId: "f1", Status: heist.RetestRequestStatusRequested},
		{FindingId: "f2", Status: heist.RetestRequestStatusFailed},
	}
	var b strings.Builder
	if err := writeRetestRequests(&b, styles{on: true, palette: newPalette(true)}, retests); err != nil {
		t.Fatal(err)
	}
	want := "FINDING  RETEST\n" +
		"f1       requested\n" +
		"f2       failed\n"
	if got := ansi.Strip(b.String()); got != want {
		t.Errorf("output =\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(b.String(), "\x1b[") {
		t.Error("styled output has no escape codes")
	}
}
