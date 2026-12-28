package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	ossignal "os/signal"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/image/imagetest"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

// The program of the tests is also the process of the scans: a good one, and those that fail.
func TestMain(m *testing.M) {
	if len(os.Args) < 2 {
		os.Exit(m.Run())
	}
	switch os.Args[1] {
	case WorkerCommand:
		if err := Worker(os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	case "crash":
		panic("something went wrong")
	case "quit":
	case "die":
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(time.Minute)
	case "flood":
		fmt.Print(`{"Error":"`)
		for b := bytes.Repeat([]byte("x"), 1<<20); ; {
			if _, err := os.Stdout.Write(b); err != nil {
				os.Exit(1)
			}
		}
	case "nonsense":
		fmt.Println(`{"Done":{}}`)
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "strange":
		fmt.Println(`{}`)
		_, _ = io.Copy(io.Discard, os.Stdin)
	case "stuck": // it does not listen to anybody
		ossignal.Ignore(os.Interrupt, syscall.SIGTERM)
		_ = os.WriteFile("../../stuck", []byte(strconv.Itoa(os.Getpid())), 0o600)
		time.Sleep(time.Minute)
	case "greedy":
		limitMemory(256 << 20)
		var all [][]byte
		for range 20 {
			all = append(all, bytes.Repeat([]byte("x"), 32<<20))
		}
		fmt.Fprintln(os.Stderr, "nothing stopped it from taking", len(all)*32, "MB")
	case "fault": // as Go does sometimes
		var b []byte
		if !limitsMemory { // then only the memory in use tells
			b = bytes.Repeat([]byte("x"), 200<<20)
		}
		fmt.Fprintf(os.Stderr, "SIGSEGV: segmentation violation\nPC=0x%x\n", len(b))
		os.Exit(2)
	case "environment":
		fmt.Fprintln(os.Stderr, os.Environ())
		os.Exit(3)
	default:
		os.Exit(m.Run())
	}
	os.Exit(0)
}

func isolate(command string) func(*Config) {
	return func(c *Config) { c.Isolate, c.MaxMemory = []string{os.Args[0], command}, 2<<30 }
}

func TestIsolatedLikeInline(t *testing.T) {
	f := setup(t, nil)
	db := f.st.(*postgres.Store)
	srv := vulntest.New(t)
	if err := srv.Updater(t, db).Update(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	engine := func(c *Config) {
		c.Vulns = db
		e := *config.Default()
		// The types of the values must arrive as they are.
		e.Plugins = map[string]map[string]any{"java": {"groups": map[string]any{"foo": "com.example"}}}
		c.Engine = &e
	}
	inline := f.service(t.TempDir(), engine)
	apart := f.service(t.TempDir(), func(c *Config) { engine(c); isolate(WorkerCommand)(c) })
	up := targz(t, map[string]string{"go.mod": goMod, "web/requirements.txt": "django==3.2.0\n", "sshd_config": "Ciphers aes256-ctr\n"})
	image := imagetest.Docker(t, "acme/shop:1.2", imagetest.Tar(t, files...))
	for kind, content := range map[string][]byte{store.KindDirectory: up, store.KindFile: image} {
		var results [2]*model.Scan
		for i, s := range []*Service{inline, apart} {
			f.svc = s
			stop := f.start(s)
			sc := f.finished(f.upload(kind, "demo", content, `{"exclude":["x"]}`).ID, store.Succeeded)
			results[i] = f.result(sc.ID)
			stop()
			f.empty()
			m := &results[i].Metadata
			m.StartedAt, m.Duration = time.Time{}, 0
		}
		if len(results[0].Components) < 2 || !reflect.DeepEqual(results[0], results[1]) {
			a, _ := json.Marshal(results[0])
			b, _ := json.Marshal(results[1])
			t.Errorf("%s:\n%s\n%s", kind, a, b)
		}
	}
	f.svc = apart
	f.start(apart)
	if v := f.finished(f.upload(store.KindDirectory, "demo", up, "{}").ID, store.Succeeded).Vulnerabilities; !strings.Contains(string(v), `"high"`) {
		t.Errorf("vulnerabilities %s", v)
	}
	if s := f.finished(f.upload(store.KindDirectory, "demo", []byte("x"), "{}").ID, store.Failed); !strings.Contains(s.Error, "extracting the upload") {
		t.Errorf("error of the process: %s", s.Error)
	}
	if s := f.finished(f.add(store.Scan{Kind: store.KindGit, GitURL: "https://localhost/x", Options: []byte("{}")}).ID, store.Failed); !strings.Contains(s.Error, "public address") {
		t.Errorf("git: %s", s.Error)
	}
}

func TestProcessThatFails(t *testing.T) {
	for command, want := range map[string]struct{ text, log string }{
		"crash":       {errCrashed.Error(), "something went wrong"},
		"quit":        {errCrashed.Error(), "EOF"},
		"die":         {errMemory.Error(), "out of memory"},
		"fault":       {errMemory.Error(), "SIGSEGV"},
		"flood":       {errResult.Error(), ""},
		"nonsense":    {errCrashed.Error(), "without a scan"},
		"strange":     {errCrashed.Error(), "unexpected message"},
		"environment": {errCrashed.Error(), "output="},
	} {
		t.Run(command, func(t *testing.T) {
			f := setup(t, isolate(command))
			f.svc.maxMessage = 4 << 20
			if command == "fault" {
				f.svc.MaxMemory = 256 << 20
			}
			f.start(f.svc)
			if s := f.finished(f.upload(store.KindFile, "go.mod", []byte(goMod), "{}").ID, store.Failed); s.Error != want.text {
				t.Errorf("error %q", s.Error)
			}
			if log := f.log.String(); !strings.Contains(log, want.log) || strings.Contains(log, "CHARK_TEST") {
				t.Errorf("log:\n%s", log)
			}
			f.empty()
		})
	}
}

func TestMemoryLimit(t *testing.T) {
	if !limitsMemory {
		t.Skip("the system, or the race detector, does not allow it")
	}
	f := setup(t, isolate("greedy"))
	f.svc.MaxMemory = 256 << 20 // as the process does
	f.start(f.svc)
	if s := f.finished(f.upload(store.KindFile, "go.mod", []byte(goMod), "{}").ID, store.Failed); s.Error != errMemory.Error() {
		t.Errorf("error %q\n%s", s.Error, f.log.String())
	}
}

func TestStuckProcess(t *testing.T) {
	f := setup(t, isolate("stuck"))
	f.start(f.svc)
	sc := f.upload(store.KindFile, "go.mod", []byte(goMod), "{}")
	var pid int
	for deadline := time.Now().Add(20 * time.Second); pid == 0; time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(f.svc.DataDir, "stuck"))
		pid, _ = strconv.Atoi(string(b))
		if time.Now().After(deadline) {
			t.Fatal("the process did not start")
		}
	}
	if _, err := f.st.CancelScan(context.Background(), f.project.ID, sc.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.finished(sc.ID, store.Canceled)
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the process is still there: %v", err)
	}
	if s := f.finished(f.upload(store.KindFile, "go.mod", []byte(goMod), `{"timeoutSeconds":1}`).ID, store.Failed); !strings.Contains(s.Error, "too long") {
		t.Errorf("timeout: %s", s.Error)
	}
	f.svc.Isolate = []string{filepath.Join(t.TempDir(), "missing")}
	if s := f.finished(f.upload(store.KindFile, "go.mod", []byte(goMod), "{}").ID, store.Failed); !strings.Contains(s.Error, "starting the process") {
		t.Errorf("missing program: %s", s.Error)
	}
}

func TestWorkerAlone(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"", "{}", "hello"} {
		if err := Worker(strings.NewReader(in), io.Discard, io.Discard); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestRelay(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	l := &relay{logger: slog.New(slog.NewTextHandler(&out, nil))}
	for _, s := range []string{`{"time":"2026-12-01T00:00:00Z","level":"WARN","msg":"care`, "ful\",\"b\":2,\"a\":\"x\\ny\"}\n", `{"msg":"no level"}` + "\n", `{"level":"DEBUG","msg":"hidden"}` + "\n",
		"fatal error: runtime: out of memory\n", strings.Repeat("x", 3*maxLine) + "\n"} {
		if n, err := l.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatal(n, err)
		}
	}
	got := out.String()
	if !strings.Contains(got, `level=WARN msg=careful a="x\ny" b=2`) || !strings.Contains(got, `level=WARN msg="no level"`) || strings.Contains(got, "hidden") {
		t.Errorf("log:\n%s", got)
	}
	if !l.memory || !l.crash || !strings.HasPrefix(l.tail(), "fatal error") || len(l.tail()) > maxTail {
		t.Errorf("tail of %d bytes: %.100s", len(l.tail()), l.tail())
	}
}

// What a task gets, and what it does not.
func TestTaskHasNoSecrets(t *testing.T) {
	t.Parallel()
	s := &Service{Config: Config{Engine: config.Default(), DataDir: "/data"}}
	b, err := json.Marshal(s.task(store.Scan{Upload: "u", Kind: store.KindFile}, api.ProjectSettings{}, api.ScanOptions{}, "/data/work/x"))
	if err != nil || strings.Contains(string(b), "postgres") || !strings.Contains(string(b), `"Upload":"/data/uploads/u"`) {
		t.Errorf("%s %v", b, err)
	}
}
