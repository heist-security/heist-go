package main

import (
	"strings"
	"testing"
)

func TestScreenRows(t *testing.T) {
	long := strings.Repeat("x", 250)
	styled := "\x1b[1m" + strings.Repeat("y", 10) + "\x1b[m"
	for _, tt := range []struct {
		name  string
		out   string
		width int
		want  int
	}{
		{"short lines", "a\nb\n", 100, 2},
		{"blank line", "a\n\nb\n", 100, 3},
		{"wrapped line", long + "\n", 100, 3},
		{"exact width", strings.Repeat("x", 100) + "\n", 100, 1},
		{"escape codes take no columns", styled + "\n", 10, 1},
		{"unknown width", long + "\n", 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := screenRows([]byte(tt.out), tt.width); got != tt.want {
				t.Errorf("screenRows = %d, want %d", got, tt.want)
			}
		})
	}
}
