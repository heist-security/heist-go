// Command update-openapi downloads the published Heist OpenAPI contract and
// records its source URL and SHA-256 checksum.
//
// Usage (from the repository root):
//
//	go run ./internal/cmd/update-openapi
//
// Set APIVersion in heist/client.go to the snapshot's info.version and run
// go generate ./... afterwards to regenerate the SDK.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const (
	contractURL  = "https://openapi.heist.security/latest.json"
	snapshotPath = "api/openapi.json"
	lockPath     = "api/openapi.lock.json"
)

type lock struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: update-openapi")
		os.Exit(2)
	}
	if err := run(contractURL); err != nil {
		fmt.Fprintln(os.Stderr, "update-openapi:", err)
		os.Exit(1)
	}
}

func run(url string) error {
	client := http.Client{Timeout: time.Minute}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("parse %s: %w", url, err)
	}
	if doc.Info.Version == "" {
		return fmt.Errorf("%s has no info.version", url)
	}

	sum := sha256.Sum256(body)
	record, err := json.MarshalIndent(lock{URL: url, SHA256: hex.EncodeToString(sum[:])}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(snapshotPath, body, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(lockPath, append(record, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("Updated %s to info.version %s\n", snapshotPath, doc.Info.Version)
	return nil
}
