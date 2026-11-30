package heist

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
)

// UploadApplicationDocumentation uploads a JSON or YAML documentation file
// and returns its fileId, to pass to AddApplicationDocumentation or
// CreateApplication with documentation type "file".
//
// It requests an upload target with CreateApplicationDocumentationUploadUrl,
// then PUTs content to the returned signed URL with its required headers. The
// PUT goes to that URL, not the Heist API, so it is sent without the Heist
// access token, using the HTTP client from Config.
func (c *ClientWithResponses) UploadApplicationDocumentation(ctx context.Context, filename string, content []byte) (string, error) {
	res, err := c.CreateApplicationDocumentationUploadUrlWithResponse(ctx, CreateApplicationDocumentationUploadUrlJSONRequestBody{
		Filename:      filename,
		ContentLength: len(content),
	})
	if err != nil {
		return "", err
	}
	target := res.JSON200
	if target == nil {
		return "", unexpectedResponse(res.HTTPResponse)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target.UploadUrl, bytes.NewReader(content))
	if err != nil {
		return "", fmt.Errorf("heist: upload documentation: %w", err)
	}
	for _, header := range target.RequiredHeaders {
		req.Header.Set(header.Name, header.Value)
	}
	resp, err := c.uploadClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("heist: upload documentation: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBody))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("heist: upload documentation: HTTP %s", resp.Status)
	}
	return target.FileId, nil
}

// uploadClient returns the HTTP client that sends API requests, without the
// authentication New adds.
func (c *ClientWithResponses) uploadClient() HttpRequestDoer {
	client, ok := c.ClientInterface.(*Client)
	if !ok {
		return http.DefaultClient
	}
	if d, ok := client.Client.(*doer); ok {
		return d.client
	}
	return client.Client
}
