package heist

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUploadApplicationDocumentation(t *testing.T) {
	content := []byte("openapi: 3.1.0\n")
	var uploaded bool
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/external/applications/documentation-upload":
			var body CreateApplicationDocumentationUploadUrlJSONBody
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body.Filename != "api.yaml" || body.ContentLength != len(content) {
				t.Errorf("upload URL request = %+v", body)
			}
			writeJSON(w, http.StatusOK, `{"fileId":"file-1","uploadUrl":"`+"http://"+r.Host+`/storage/api.yaml?sig=abc","expiresAt":"2026-01-01T00:00:00Z","requiredHeaders":[{"name":"Content-Type","value":"application/yaml"},{"name":"X-Goog-Content-Length-Range","value":"0,15"}]}`)
		case "/storage/api.yaml":
			uploaded = true
			if r.Method != http.MethodPut || r.URL.Query().Get("sig") != "abc" {
				t.Errorf("upload = %s %s", r.Method, r.URL)
			}
			if got := r.Header.Get("Authorization"); got != "" {
				t.Errorf("upload sent Authorization %q", got)
			}
			if r.Header.Get("Content-Type") != "application/yaml" || r.Header.Get("X-Goog-Content-Length-Range") != "0,15" {
				t.Errorf("upload headers = %v", r.Header)
			}
			if got, _ := io.ReadAll(r.Body); string(got) != string(content) {
				t.Errorf("upload body = %q", got)
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
	})

	fileID, err := client.UploadApplicationDocumentation(context.Background(), "api.yaml", content)
	if err != nil {
		t.Fatal(err)
	}
	if fileID != "file-1" || !uploaded {
		t.Errorf("fileID = %q, uploaded = %v", fileID, uploaded)
	}
}

func TestUploadApplicationDocumentationReportsUploadFailure(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/storage" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, `{"fileId":"file-1","uploadUrl":"`+"http://"+r.Host+`/storage","expiresAt":"2026-01-01T00:00:00Z","requiredHeaders":[]}`)
	})

	_, err := client.UploadApplicationDocumentation(context.Background(), "api.json", []byte("{}"))
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want HTTP 403 upload error", err)
	}
}

// authDoer stands in for a caller's own authenticating HTTP client passed to
// NewClientWithResponses instead of using New.
type authDoer struct{ client *http.Client }

func (d authDoer) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer caller-token")
	return d.client.Do(req)
}

func TestUploadApplicationDocumentationOmitsCallerAuth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/storage" {
			if got := r.Header.Get("Authorization"); got != "" {
				t.Errorf("upload sent Authorization %q", got)
			}
			return
		}
		writeJSON(w, http.StatusOK, `{"fileId":"file-1","uploadUrl":"`+"http://"+r.Host+`/storage","expiresAt":"2026-01-01T00:00:00Z","requiredHeaders":[]}`)
	}))
	t.Cleanup(server.Close)
	client, err := NewClientWithResponses(server.URL+"/external", WithHTTPClient(authDoer{server.Client()}))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.UploadApplicationDocumentation(context.Background(), "api.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
}
