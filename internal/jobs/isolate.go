package jobs

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
)

// WorkerCommand is the argument of chark-server that runs Worker.
const WorkerCommand = "scan-worker"

// maxMessage limits what the server accepts from the process of a scan: about 100,000 components.
const maxMessage = 128 << 20

// Errors of the process of a scan.
var (
	errMemory  = errors.New("the scan needed more memory than allowed (scan.max_memory)")
	errCrashed = errors.New("the scan stopped unexpectedly: the log of the server says why")
	errResult  = errors.New("the result of the scan is too large")
)

// request goes from the server to the process: first a task, then the answer to a question.
type request struct {
	Task    *task
	Plugins []byte // the configuration of the plugins as YAML, that keeps the types
	Match   bool   // the vulnerabilities are looked for
	Scan    *model.Scan
	Error   string
}

// response goes the other way: a scan to compare with the vulnerabilities, or the findings.
type response struct {
	Match *model.Scan
	Done  *findings
	Error string
}

// passed are the variables of the environment for the process. Not the others: among them there
// is the password of the database.
var passed = []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "TMPDIR"}

func environment() []string {
	out := []string{} // not nil, that would be the whole environment
	for _, k := range passed {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// isolated does the task in another process. When the context ends the process is killed,
// whatever it is doing.
func (t *task) isolated(ctx context.Context, command []string, match matcher, logger *slog.Logger) (findings, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Env, cmd.Dir, cmd.WaitDelay = environment(), t.Work, 5*time.Second
	ownGroup(cmd)
	log := &relay{logger: logger}
	cmd.Stderr = log
	in, err := cmd.StdinPipe()
	if err != nil {
		return findings{}, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return findings{}, err
	}
	if err := cmd.Start(); err != nil {
		return findings{}, fmt.Errorf("starting the process of the scan: %w", err)
	}
	f, err := t.talk(ctx, in, out, match)
	stopped := ctx.Err()
	if err == nil || errors.Is(err, errResult) || f.answered {
		cancel() // it has nothing more to say
	}
	in.Close()
	werr := cmd.Wait()
	switch {
	case stopped != nil:
		return f.findings, stopped
	case err == nil, f.answered, errors.Is(err, errResult):
		return f.findings, err
	case log.memory, killed(werr), log.fault && limitsMemory, (log.fault || log.crash) && peak(cmd.ProcessState) > t.MaxMemory/2:
		// Without memory the runtime of Go may also fail in other ways than saying so. How much
		// was in use does not always tell: a single large request may be the one refused.
		logger.Warn("the process of a scan ran out of memory", "limit", t.MaxMemory, "output", log.tail())
		return f.findings, errMemory
	}
	logger.Error("the process of a scan stopped", "error", werr, "reading", err, "output", log.tail())
	return f.findings, errCrashed
}

// answer is what the process said. answered is also true if it said that the scan failed.
type answer struct {
	findings
	answered bool
}

func (t *task) talk(ctx context.Context, in io.Writer, out io.Reader, match matcher) (a answer, err error) {
	sent := *t
	req := request{Task: &sent, Match: match != nil}
	if req.Plugins, err = yaml.Marshal(t.Engine.Plugins); err != nil {
		return a, err
	}
	sent.Engine.Plugins = nil
	sent.Git.RootCAs, sent.Registries.RootCAs = nil, nil // only in the tests; they are not data
	w := json.NewEncoder(in)
	if err := w.Encode(req); err != nil {
		return a, err
	}
	limited := &perMessage{r: out}
	r := json.NewDecoder(limited)
	for {
		limited.left = t.maxMessage
		var res response
		if err := r.Decode(&res); err != nil {
			return a, err
		}
		switch {
		case res.Match != nil && match != nil:
			var q request
			if err := match(ctx, res.Match); err != nil {
				q.Error = err.Error()
			} else { // the rest does not change
				q = request{Scan: &model.Scan{Metadata: res.Match.Metadata, Vulnerabilities: res.Match.Vulnerabilities}}
			}
			if err := w.Encode(q); err != nil {
				return a, err
			}
		case res.Done == nil:
			return a, errors.New("unexpected message")
		case res.Error != "":
			return answer{*res.Done, true}, errors.New(res.Error)
		case res.Done.Scan == nil:
			return a, errors.New("a result without a scan")
		default:
			return answer{*res.Done, true}, nil
		}
	}
}

// perMessage fails if a message is too long.
type perMessage struct {
	r    io.Reader
	left int
}

func (p *perMessage) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, errResult
	}
	n, err := p.r.Read(b[:min(len(b), p.left)])
	p.left -= n
	return n, err
}

// relay writes in the log of the server the lines of that of a process, and keeps the last ones
// that are something else, as what Go writes before dying.
type relay struct {
	logger *slog.Logger
	line   []byte
	last   []byte
	memory bool // it said that the memory is over
	crash  bool // the runtime of Go failed: not a panic, which is recovered
	fault  bool // it failed on an address: in the code of chark this is a panic
}

const maxLine, maxTail = 64 << 10, 4 << 10

// Write implements io.Writer.
func (l *relay) Write(b []byte) (int, error) {
	for part := range bytes.Lines(b) {
		if len(l.line)+len(part) <= maxLine {
			l.line = append(l.line, part...)
		}
		if part[len(part)-1] == '\n' {
			l.flush()
		}
	}
	return len(b), nil
}

func (l *relay) flush() {
	line := l.line
	l.line = l.line[:0]
	var m map[string]any
	if json.Unmarshal(line, &m) != nil {
		if bytes.HasPrefix(line, []byte("fatal error: ")) && (bytes.Contains(line, []byte("out of memory")) || bytes.Contains(line, []byte("cannot allocate memory"))) ||
			bytes.HasPrefix(line, []byte("runtime: out of memory")) {
			l.memory = true
		}
		l.crash = l.crash || bytes.HasPrefix(line, []byte("fatal error: "))
		l.fault = l.fault || bytes.HasPrefix(line, []byte("SIGSEGV: ")) || bytes.HasPrefix(line, []byte("SIGBUS: "))
		if len(l.last) < maxTail { // the first lines say what happened
			l.last = append(l.last, line[:min(len(line), maxTail-len(l.last))]...)
		}
		return
	}
	var level slog.Level
	text, _ := m[slog.LevelKey].(string)
	msg, _ := m[slog.MessageKey].(string)
	if level.UnmarshalText([]byte(text)) != nil {
		level = slog.LevelWarn
	}
	delete(m, slog.LevelKey)
	delete(m, slog.MessageKey)
	delete(m, slog.TimeKey)
	var attrs []slog.Attr
	for _, k := range slices.Sorted(maps.Keys(m)) {
		attrs = append(attrs, slog.Any(k, m[k]))
	}
	l.logger.LogAttrs(context.Background(), level, msg, attrs...)
}

func (l *relay) tail() string { return strings.ToValidUTF8(string(l.last), "?") }

// Worker does one scan for a server, which it talks to on in and out, and ends. It is the
// process that reads what the users sent, so that only it can be stopped by them.
func Worker(in io.Reader, out, log io.Writer) error {
	dec := json.NewDecoder(bufio.NewReader(in))
	var first request
	if err := dec.Decode(&first); err != nil || first.Task == nil {
		return errors.New("this command is only for chark-server serve")
	}
	t := first.Task
	if err := yaml.Unmarshal(first.Plugins, &t.Engine.Plugins); err != nil {
		return err
	}
	if t.MaxMemory > 0 {
		// The collector works harder before the limit is reached.
		debug.SetMemoryLimit(t.MaxMemory / 10 * 8)
		limitMemory(t.MaxMemory)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	answers := make(chan request)
	go func() {
		defer killGroup() // the server is no longer there
		for {
			var q request
			if err := dec.Decode(&q); err != nil {
				return
			}
			answers <- q
		}
	}()
	enc := json.NewEncoder(out)
	var match matcher
	if first.Match {
		match = func(_ context.Context, s *model.Scan) error {
			if err := enc.Encode(response{Match: s}); err != nil {
				return err
			}
			q := <-answers
			if q.Scan == nil {
				return errors.New(cmp.Or(q.Error, "the server did not answer"))
			}
			s.Metadata, s.Vulnerabilities = q.Scan.Metadata, q.Scan.Vulnerabilities
			return nil
		}
	}
	logger := slog.New(slog.NewJSONHandler(log, nil))
	res := response{}
	f, err := t.safely(ctx, match, logger)
	if res.Done = &f; err != nil {
		res.Error, f.Scan = cmp.Or(message(err), "unknown error"), nil
	}
	return enc.Encode(res)
}

// safely turns a panic into an error.
func (t *task) safely(ctx context.Context, match matcher, logger *slog.Logger) (f findings, err error) {
	defer func() {
		if p := recover(); p != nil {
			logger.Error("panic during a scan", "error", fmt.Sprint(p), "stack", string(debug.Stack()))
			err = errors.New("internal error")
		}
	}()
	return t.do(ctx, match, logger)
}
