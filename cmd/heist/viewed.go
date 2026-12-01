package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/heist-security/heist-go/heist"
)

// viewedTicket is what the CLI last showed of an agent ticket. The API
// requires the request hash of the ticket the user viewed to confirm a
// prerequisite or report the request as incorrect, so that a changed request
// is reviewed before it's answered again.
type viewedTicket struct {
	RequestHash  string    `json:"requestHash"`
	ResponseMode string    `json:"responseMode"`
	ViewedAt     time.Time `json:"viewedAt"`
}

// viewedTicketMaxAge is how long a viewed ticket is used. Older records are
// ignored and dropped on the next write, so the record doesn't grow without
// bound.
const viewedTicketMaxAge = 30 * 24 * time.Hour

// now returns the current time. Tests replace it.
var now = time.Now

func (t viewedTicket) expired() bool {
	return now().Sub(t.ViewedAt) > viewedTicketMaxAge
}

// cacheDir returns the directory of the CLI's cache. Tests replace it.
var cacheDir = func() (string, error) {
	dir, err := os.UserCacheDir()
	return filepath.Join(dir, "heist"), err
}

func viewedTicketsPath() (string, error) {
	dir, err := cacheDir()
	return filepath.Join(dir, "viewed-tickets.json"), err
}

// loadViewedTickets returns the viewed tickets by ID. A missing file is
// empty.
func loadViewedTickets() (map[string]viewedTicket, error) {
	viewed := map[string]viewedTicket{}
	path, err := viewedTicketsPath()
	if err != nil {
		return viewed, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return viewed, nil
	}
	if err != nil {
		return viewed, err
	}
	return viewed, json.Unmarshal(b, &viewed)
}

// lookupViewedTicket returns what the CLI last showed of the ticket id.
func lookupViewedTicket(id string) (viewedTicket, bool) {
	viewed, err := loadViewedTickets()
	if err != nil {
		return viewedTicket{}, false
	}
	t, ok := viewed[id]
	if !ok || t.expired() {
		return viewedTicket{}, false
	}
	return t, true
}

// recordViewedTickets records the tickets the CLI is showing, keyed by ID. The
// record is a convenience, so a failure is reported on stderr rather than
// failing the command.
func recordViewedTickets(stderr io.Writer, tickets map[string]viewedTicket) {
	if len(tickets) == 0 {
		return
	}
	if err := saveViewedTickets(tickets); err != nil {
		fmt.Fprintf(stderr, "warning: couldn't record the tickets' request hashes: %v\n", err)
	}
}

func saveViewedTickets(tickets map[string]viewedTicket) error {
	viewed, err := loadViewedTickets()
	if err != nil {
		// Replace a damaged record.
		viewed = map[string]viewedTicket{}
	}
	for id, t := range viewed {
		if t.expired() {
			delete(viewed, id)
		}
	}
	for id, t := range tickets {
		t.ViewedAt = now().UTC()
		viewed[id] = t
	}
	b, err := json.Marshal(viewed)
	if err != nil {
		return err
	}
	path, err := viewedTicketsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Write a temporary file and rename it, so a concurrent command never
	// reads a partial record.
	f, err := os.CreateTemp(filepath.Dir(path), ".viewed-tickets-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func viewedAgentTickets(tickets ...heist.AgentTicket) map[string]viewedTicket {
	viewed := map[string]viewedTicket{}
	for _, t := range tickets {
		if t.Id != "" && t.RequestHash != "" {
			viewed[t.Id] = viewedTicket{RequestHash: t.RequestHash, ResponseMode: string(t.ResponseMode)}
		}
	}
	return viewed
}

// viewedInboxTickets returns the agent tickets in inbox items.
func viewedInboxTickets(items []heist.InboxItem) map[string]viewedTicket {
	viewed := map[string]viewedTicket{}
	for _, item := range items {
		h, err := decodeInboxHeader(item)
		if err != nil || h.Kind != string(heist.Tickets) {
			continue
		}
		v, err := item.AsInboxItem4()
		if err != nil {
			continue
		}
		for _, t := range v.Tickets {
			if t.Id != "" && t.RequestHash != "" {
				viewed[t.Id] = viewedTicket{RequestHash: t.RequestHash, ResponseMode: string(t.ResponseMode)}
			}
		}
	}
	return viewed
}
