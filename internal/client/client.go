// Package client calls the API of chark-server.
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/api"
)

// Error is an error answered by the server.
type Error struct{ api.Problem }

func (e *Error) Error() string {
	msg := e.Detail
	if msg == "" {
		msg = strings.ToLower(e.Title)
	}
	if e.Status >= 500 && e.RequestID != "" {
		msg += " (request " + e.RequestID + ")"
	}
	return msg
}

// HasCode reports whether err is an answer of the server with the given code.
func HasCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// Client of a server.
type Client struct {
	base, token string
	http        *http.Client
}

// Server checks the address of a server and returns its canonical form.
func Server(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("invalid server address: expected https://host[:port]")
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return "", errors.New("the server address must be https: credentials are not sent in clear")
	}
	return strings.TrimRight(u.Scheme+"://"+strings.ToLower(u.Host)+u.EscapedPath(), "/"), nil
}

// Local reports whether the server is on this machine: what is sent does not go through a network.
func (c *Client) Local() bool {
	u, err := url.Parse(c.base)
	return err == nil && loopback(u.Hostname())
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// New creates a client; token can be empty for the public routes.
func New(server, token string) (*Client, error) {
	base, err := Server(server)
	if err != nil {
		return nil, err
	}
	return &Client{base: base, token: token, http: &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 2 * time.Minute, // from the end of the request
			ExpectContinueTimeout: 2 * time.Second,
			IdleConnTimeout:       time.Minute,
		},
		// The API never redirects. Following one could send the token somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Path joins the escaped parts of a path under the prefix of the API.
func Path(parts ...string) string {
	p := api.Prefix
	for _, s := range parts {
		p += "/" + url.PathEscape(s)
	}
	return p
}

func (c *Client) send(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "chark/"+version.Version)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if strings.HasPrefix(contentType, "multipart/") {
		req.Header.Set("Expect", "100-continue") // a refusal arrives before the file is sent
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ctx.Err() == nil {
			err = fmt.Errorf("calling %s: %w", c.base, ue.Err)
		}
		return nil, err
	}
	if resp.StatusCode < 300 {
		return resp, nil
	}
	defer resp.Body.Close()
	e := &Error{}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if json.Unmarshal(b, &e.Problem) != nil || e.Code == "" {
		return nil, fmt.Errorf("%s answered %s: is it a chark server?", c.base, resp.Status)
	}
	return nil, e
}

// Do sends a JSON request and decodes the answer; in and out can be nil.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	contentType := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, contentType = bytes.NewReader(b), "application/json"
	}
	resp, err := c.send(ctx, method, path, contentType, body)
	if err != nil {
		return err
	}
	return decode(resp, out)
}

func decode(resp *http.Response, out any) error {
	defer resp.Body.Close()
	if out == nil {
		_, err := io.Copy(io.Discard, resp.Body)
		return err
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("reading the answer of the server: %w", err)
	}
	return nil
}

// Upload requests the scan of what write produces.
func (c *Client) Upload(ctx context.Context, project string, in api.UploadScanRequest, write func(io.Writer) error) (sc api.Scan, err error) {
	pr, pw := io.Pipe()
	// The compression writes a few bytes at a time, and each write waits for the connection.
	buf := bufio.NewWriterSize(pw, 256<<10)
	mw := multipart.NewWriter(buf)
	written := make(chan error, 1)
	go func() {
		err := func() error {
			w, err := mw.CreateFormField("request")
			if err != nil {
				return err
			}
			if err := json.NewEncoder(w).Encode(in); err != nil {
				return err
			}
			if w, err = mw.CreateFormFile("artifact", "artifact"); err != nil {
				return err
			}
			if err := write(w); err != nil {
				return err
			}
			return errors.Join(mw.Close(), buf.Flush())
		}()
		pw.CloseWithError(err)
		written <- err
	}()
	resp, err := c.send(ctx, http.MethodPost, Path("projects", project, "scans"), mw.FormDataContentType(), pr)
	pr.CloseWithError(errStopped) // the server may answer without reading everything
	werr := <-written
	if err != nil {
		var answer *Error
		if werr != nil && !errors.Is(werr, errStopped) && !errors.As(err, &answer) && ctx.Err() == nil {
			err = werr // the cause: the file could not be read
		}
		return sc, err
	}
	err = decode(resp, &sc)
	return sc, err
}

var errStopped = errors.New("the server stopped reading")

// Download copies the body of an answer, such as a report.
func (c *Client) Download(ctx context.Context, path string, w io.Writer) error {
	resp, err := c.send(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(w, resp.Body)
	return err
}
