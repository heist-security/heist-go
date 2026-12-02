package main

import (
	"context"
	"errors"
	"testing"

	tea "charm.land/bubbletea/v2"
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

// TestAppDropsStaleDetail checks that a finding's detail doesn't open after
// the selection has moved on while it loaded.
func TestAppDropsStaleDetail(t *testing.T) {
	var model tea.Model = newAppModel(context.Background(), nil)
	model, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	model, _ = model.Update(findingsLoadedMsg{findings: []heist.Finding{{Id: "a"}, {Id: "b"}}})
	model, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = model.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	model, _ = model.Update(detailMsg{id: "a", content: "finding a"})
	if model.(appModel).detail != nil {
		t.Error("finding a's detail opened with finding b selected")
	}
	model, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model, _ = model.Update(detailMsg{id: "b", content: "finding b"})
	if model.(appModel).detail == nil {
		t.Error("finding b's detail didn't open")
	}
}
