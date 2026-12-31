// Package webtest drives a real Chrome in the tests, by its debugging pipe.
package webtest

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Browser is a page of a Chrome that ends with the test.
type Browser struct {
	t       testing.TB
	out     io.Writer
	session string
	wait    time.Duration // for an answer

	mu       sync.Mutex
	next     int
	waiting  map[int]chan answer
	problems []string
}

type answer struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// New starts Chrome. Without it the test is skipped, but not in CI.
func New(t testing.TB) *Browser {
	t.Helper()
	var program string
	for _, name := range []string{"google-chrome-stable", "google-chrome", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(name); err == nil {
			program = p
			break
		}
	}
	if program == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("there is no Chrome")
		}
		t.Skip("there is no Chrome")
	}
	profile, err := os.MkdirTemp("", "chark-chrome")
	if err != nil {
		t.Fatal(err)
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--disable-gpu", "--disable-background-networking",
		"--disable-dev-shm-usage", "--window-size=1280,900", "--user-data-dir="+profile, "about:blank")
	cmd.ExtraFiles = []*os.File{inR, outW} // 3 and 4
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	inR.Close()
	outW.Close()
	b := &Browser{t: t, out: inW, wait: 2 * time.Minute, waiting: map[int]chan answer{}}
	t.Cleanup(func() {
		inW.Close() // Chrome ends when the pipe is closed
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		outR.Close()
		for range 20 { // its children may still be writing
			if os.RemoveAll(profile) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	go b.read(outR)
	var target struct {
		TargetID string `json:"targetId"`
	}
	b.call("Target.createTarget", map[string]any{"url": "about:blank"}, &target)
	b.wait = 30 * time.Second // the first answer has to wait for Chrome to start, slow on a busy machine
	var s struct {
		SessionID string `json:"sessionId"`
	}
	b.call("Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &s)
	b.session = s.SessionID
	for _, domain := range []string{"Page", "Runtime", "Log"} {
		b.call(domain+".enable", nil, nil)
	}
	return b
}

func (b *Browser) read(r io.Reader) {
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes(0)
		if err != nil {
			b.mu.Lock()
			for _, c := range b.waiting {
				close(c)
			}
			b.waiting = nil
			b.mu.Unlock()
			return
		}
		var m struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			answer
		}
		if json.Unmarshal(line[:len(line)-1], &m) != nil {
			continue
		}
		b.mu.Lock()
		if c := b.waiting[m.ID]; c != nil {
			delete(b.waiting, m.ID)
			c <- m.answer
		}
		if m.Method == "Runtime.exceptionThrown" || m.Method == "Log.entryAdded" && strings.Contains(string(m.Params), `"level":"error"`) && !strings.Contains(string(m.Params), `"source":"network"`) {
			b.problems = append(b.problems, string(m.Params))
		}
		b.mu.Unlock()
	}
}

func (b *Browser) call(method string, params map[string]any, out any) {
	b.t.Helper()
	c := make(chan answer, 1)
	b.mu.Lock()
	if b.waiting == nil {
		b.mu.Unlock()
		b.t.Fatal("Chrome ended")
	}
	b.next++
	id := b.next
	b.waiting[id] = c
	b.mu.Unlock()
	m := map[string]any{"id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	if b.session != "" {
		m["sessionId"] = b.session
	}
	line, err := json.Marshal(m)
	if err != nil {
		b.t.Fatal(err)
	}
	if _, err := b.out.Write(append(line, 0)); err != nil {
		b.t.Fatal(err)
	}
	select {
	case a, ok := <-c:
		if !ok {
			b.t.Fatal("Chrome ended")
		}
		if a.Error != nil {
			b.t.Fatalf("%s: %s", method, a.Error.Message)
		}
		if out != nil {
			if err := json.Unmarshal(a.Result, out); err != nil {
				b.t.Fatal(err)
			}
		}
	case <-time.After(b.wait):
		b.t.Fatalf("%s: Chrome does not answer", method)
	}
}

// Open goes to an address.
func (b *Browser) Open(url string) {
	b.t.Helper()
	b.call("Page.navigate", map[string]any{"url": url}, nil)
}

// Eval returns the value of an expression, as text.
func (b *Browser) Eval(js string) string {
	b.t.Helper()
	v, err := b.eval(js)
	if err != "" {
		b.t.Fatalf("%s: %s", js, err)
	}
	return v
}

func (b *Browser) eval(js string) (value, problem string) {
	b.t.Helper()
	var r struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception *struct {
			Exception struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	b.call("Runtime.evaluate", map[string]any{"expression": js, "awaitPromise": true, "returnByValue": true}, &r)
	if r.Exception != nil {
		return "", r.Exception.Exception.Description
	}
	return fmt.Sprint(r.Result.Value), ""
}

// Wait waits for an expression to be true.
func (b *Browser) Wait(js string) {
	b.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		v, _ := b.eval("!!(" + js + ")") // it can fail while the page changes
		if v == "true" {
			return
		}
		if time.Now().After(end) {
			text, _ := b.eval("location.href + '\\n' + document.body.innerText")
			b.t.Fatalf("never true: %s\nin the page:\n%s\nproblems: %q", js, text, b.Problems())
		}
	}
}

// See waits for a text in the page, that has finished loading.
func (b *Browser) See(texts ...string) {
	b.t.Helper()
	for _, s := range texts {
		b.Wait("!document.querySelector('main[aria-busy]') && document.body.innerText.includes(" + quote(s) + ")")
	}
}

// Press presses the first button or link with this text.
func (b *Browser) Press(text string) {
	b.t.Helper()
	const find = `[...document.querySelectorAll("button, a, summary")].find((e) => e.textContent.trim() === %s && !e.disabled)`
	e := fmt.Sprintf(find, quote(text))
	b.Wait("!document.querySelector('main[aria-busy]') && " + e)
	b.Eval(e + ".click()")
}

// Fill writes in the visible field with this name.
func (b *Browser) Fill(name, value string) {
	b.t.Helper()
	e := fmt.Sprintf(`[...document.getElementsByName(%s)].find((e) => e.offsetParent)`, quote(name))
	b.Wait(e)
	b.Eval(fmt.Sprintf("(() => { const e = %s; e.value = %s; e.dispatchEvent(new Event('input', {bubbles: true})); })()", e, quote(value)))
}

// Problems returns the errors of the scripts and what the content security policy blocked.
func (b *Browser) Problems() []string { b.mu.Lock(); defer b.mu.Unlock(); return b.problems }

// Dark asks the pages for their dark colors.
func (b *Browser) Dark() {
	b.t.Helper()
	b.call("Emulation.setEmulatedMedia", map[string]any{"features": []any{map[string]string{"name": "prefers-color-scheme", "value": "dark"}}}, nil)
}

// Screenshot writes the whole page in a PNG, as high as its content.
func (b *Browser) Screenshot(file string) {
	b.t.Helper()
	size := func(height int) {
		b.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 1200, "height": height, "deviceScaleFactor": 1, "mobile": false}, nil)
	}
	b.call("Emulation.setScrollbarsHidden", map[string]any{"hidden": true}, nil)
	size(400) // the page is at least as high as the window
	height, err := strconv.Atoi(b.Eval("document.documentElement.scrollHeight"))
	if err != nil {
		b.t.Fatal(err)
	}
	size(height)
	var r struct {
		Data string `json:"data"`
	}
	b.call("Page.captureScreenshot", map[string]any{"captureBeyondViewport": false}, &r)
	png, err := base64.StdEncoding.DecodeString(r.Data)
	if err == nil {
		err = os.WriteFile(file, png, 0o644)
	}
	if err != nil {
		b.t.Fatal(err)
	}
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }
