package main

import (
	"context"
	"errors"
	"testing"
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
