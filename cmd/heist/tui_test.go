package main

import (
	"context"
	"errors"
	"testing"

	"github.com/heist-security/heist-go/heist"
)

// TestAppKeepsLoadError checks that a list that loads after another failed
// doesn't clear the failure from the status line.
func TestAppKeepsLoadError(t *testing.T) {
	m := newAppModel(context.Background(), nil)
	model, _ := m.Update(findingsLoadedMsg{err: errors.New("heist: forbidden")})
	model, _ = model.Update(reportsLoadedMsg{})
	if status := model.(appModel).status; status == "" {
		t.Error("the reports load cleared the findings error")
	}
}

// TestAppReloadKeepsLists checks that a failed reload keeps the lists from
// the last load that worked.
func TestAppReloadKeepsLists(t *testing.T) {
	m := newAppModel(context.Background(), nil)
	model, _ := m.Update(findingsLoadedMsg{findings: []heist.Finding{{Id: "a"}}})
	model, _ = model.Update(reportsLoadedMsg{reports: []reportRow{{ID: "r"}}})
	model, _ = model.Update(findingsLoadedMsg{err: errors.New("heist: unavailable")})
	model, _ = model.Update(reportsLoadedMsg{err: errors.New("heist: unavailable")})
	if m := model.(appModel); len(m.findings) != 1 || len(m.reports) != 1 {
		t.Errorf("after a failed reload: %d findings, %d reports; want 1 each", len(m.findings), len(m.reports))
	}
}
