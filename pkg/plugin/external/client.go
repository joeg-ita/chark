package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sync/atomic"
	"time"

	goplugin "github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external/pluginpb"
)

// callTimeout is for the calls that have no context and that must be quick.
const callTimeout = 30 * time.Second

// Client is the side of the server.
type Client struct {
	broker *goplugin.GRPCBroker
	conn   *grpc.ClientConn
}

// PluginSet is what the server expects from the program.
func PluginSet() goplugin.PluginSet { return goplugin.PluginSet{pluginName: &Plugin{}} }

// Dispense returns the client of a program that was started.
func Dispense(p goplugin.ClientProtocol) (*Client, error) {
	raw, err := p.Dispense(pluginName)
	if err != nil {
		return nil, err
	}
	return raw.(*Client), nil
}

// remote is a configured plugin: what all the kinds have.
type remote struct {
	info  *pluginpb.ConfigureReply
	conn  *grpc.ClientConn
	ctl   pluginpb.ControlClient
	files *files
	trees *grpc.ClientConn // of a source
	stop  func()

	// failed is set when Match does not get an answer. See matcher.
	failed atomic.Bool
}

func (r *remote) Name() string  { return r.info.Name }
func (r *remote) Offline() bool { return r.info.Offline }

func (r *remote) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	_, err := r.ctl.Close(ctx, &pluginpb.Empty{})
	if r.trees != nil {
		_ = r.trees.Close()
	}
	r.stop()
	return fromStatus(err)
}

// The graph can be larger than the default limit of a message.
var large = []grpc.CallOption{grpc.MaxCallRecvMsgSize(math.MaxInt32), grpc.MaxCallSendMsgSize(math.MaxInt32)}

// Configure creates the plugin, which has the same interfaces that it would have if compiled.
// When it is closed it calls stop, which ends the program.
func (c *Client) Configure(ctx context.Context, cfg map[string]any, stop func()) (plugin.Plugin, error) {
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	r := &remote{conn: c.conn, ctl: pluginpb.NewControlClient(c.conn), files: newFiles(), stop: stop}
	r.info, err = r.ctl.Configure(ctx, &pluginpb.ConfigureRequest{Schema: model.SchemaVersion, Config: b, Files: serveFiles(c.broker, r.files)})
	if err != nil {
		return nil, fromStatus(err)
	}
	if has(r.info.Kinds, plugin.KindSource) {
		if r.trees, err = dialFiles(c.broker, r.info.Files); err != nil {
			return nil, err
		}
	}
	return r.plugin()
}

// plugin returns a value with the methods of the kinds of the plugin, and no others: they are
// recognized by their interfaces.
func (r *remote) plugin() (plugin.Plugin, error) {
	var (
		m = matcher{r}
		s = source{r}
		c = cataloger{r}
		d = detector{r}
		a = analyzer{r}
		w = reporter{r}
	)
	bits := 0
	for i, k := range []string{plugin.KindReporter, plugin.KindAnalyzer, plugin.KindCataloger, plugin.KindCryptoDetector, plugin.KindSource} {
		if has(r.info.Kinds, k) {
			bits |= 1 << i
		}
	}
	type base = *remote
	switch bits {
	case 0b00001:
		return struct {
			base
			reporter
		}{r, w}, nil
	case 0b00010:
		return struct {
			base
			analyzer
		}{r, a}, nil
	case 0b00011:
		return struct {
			base
			analyzer
			reporter
		}{r, a, w}, nil
	case 0b00100:
		return struct {
			base
			matcher
			cataloger
		}{r, m, c}, nil
	case 0b00110:
		return struct {
			base
			matcher
			cataloger
			analyzer
		}{r, m, c, a}, nil
	case 0b01000:
		return struct {
			base
			matcher
			detector
		}{r, m, d}, nil
	case 0b01010:
		return struct {
			base
			matcher
			detector
			analyzer
		}{r, m, d, a}, nil
	case 0b01100:
		return struct {
			base
			matcher
			cataloger
			detector
		}{r, m, c, d}, nil
	case 0b01110:
		return struct {
			base
			matcher
			cataloger
			detector
			analyzer
		}{r, m, c, d, a}, nil
	case 0b10000:
		return struct {
			base
			source
		}{r, s}, nil
	}
	return nil, fmt.Errorf("a plugin in a process of its own cannot have the kinds %v together", r.info.Kinds)
}

type matcher struct{ r *remote }

// Match has no way to return an error. If the plugin does not answer, the first file matches:
// its analysis fails too and that is reported. The others do not, not to repeat it for each.
func (m matcher) Match(f plugin.FileInfo) bool {
	if m.r.failed.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	reply, err := m.r.ctl.Match(ctx, toFile(f))
	if err != nil {
		return m.r.failed.CompareAndSwap(false, true)
	}
	return reply.Match
}

func toFile(f plugin.FileInfo) *pluginpb.File {
	return &pluginpb.File{Path: f.Path, Location: f.Location, Size: f.Size, Mode: uint32(f.Mode), Header: f.Header, Depth: int32(min(f.Depth, math.MaxInt32))}
}

func (r *remote) examine(ctx context.Context, in plugin.Input, call func(context.Context, *pluginpb.FileRequest, ...grpc.CallOption) (*pluginpb.Partial, error)) (*model.Partial, error) {
	if r.failed.Load() {
		return nil, errors.New("the plugin does not answer: it analyzes no more files")
	}
	id := r.files.add(&opened{tree: in.Tree(), in: in})
	defer r.files.remove(id)
	reply, err := call(ctx, &pluginpb.FileRequest{File: toFile(in.File()), Input: id}, large...)
	if err != nil {
		return nil, fromStatus(err)
	}
	if len(reply.Json) == 0 {
		return nil, nil
	}
	p := &model.Partial{}
	if err := json.Unmarshal(reply.Json, p); err != nil {
		return nil, fmt.Errorf("the plugin sent something else than a part of a scan: %w", err)
	}
	return p, nil
}

type cataloger struct{ r *remote }

func (c cataloger) Catalog(ctx context.Context, in plugin.Input) (*model.Partial, error) {
	return c.r.examine(ctx, in, pluginpb.NewCatalogerClient(c.r.conn).Catalog)
}

type detector struct{ r *remote }

func (d detector) Detect(ctx context.Context, in plugin.Input) (*model.Partial, error) {
	return d.r.examine(ctx, in, pluginpb.NewCryptoDetectorClient(d.r.conn).Detect)
}

type analyzer struct{ r *remote }

func (a analyzer) Requires() []string { return a.r.info.Requires }
func (a analyzer) Provides() []string { return a.r.info.Provides }

func (a analyzer) Analyze(ctx context.Context, s *model.Scan) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	reply, err := pluginpb.NewAnalyzerClient(a.r.conn).Analyze(ctx, &pluginpb.Scan{Json: b}, large...)
	if err != nil {
		return fromStatus(err)
	}
	out := &model.Scan{}
	if err := json.Unmarshal(reply.Json, out); err != nil {
		return fmt.Errorf("the plugin sent something else than a scan: %w", err)
	}
	if out.Schema != s.Schema {
		return errors.New("the plugin sent something else than a scan")
	}
	s.Replace(out)
	return nil
}

type reporter struct{ r *remote }

func (w reporter) Formats() []string { return w.r.info.Formats }

func (w reporter) Write(ctx context.Context, s *model.Scan, format string, out io.Writer) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st := &stream{cancel: cancel, start: func() (grpc.ServerStreamingClient[pluginpb.Chunk], error) {
		return pluginpb.NewReporterClient(w.r.conn).Write(ctx, &pluginpb.WriteRequest{Scan: b, Format: format}, large...)
	}}
	_, err = io.Copy(out, st)
	return err
}

type source struct{ r *remote }

func (s source) Detect(target string) (int, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	reply, err := pluginpb.NewSourceClient(s.r.conn).Detect(ctx, &pluginpb.Target{Target: target})
	if err != nil {
		return 0, false
	}
	return int(reply.Confidence), reply.Ok
}

func (s source) Open(ctx context.Context, target string) (plugin.Tree, string, error) {
	c := pluginpb.NewSourceClient(s.r.conn)
	reply, err := c.Open(ctx, &pluginpb.Target{Target: target})
	if err != nil {
		return nil, "", fromStatus(err)
	}
	return &remoteTree{remoteFS{ctx, pluginpb.NewFilesClient(s.r.trees), reply.Tree, pluginpb.Scope_SCOPE_TREE}, c}, reply.Name, nil
}

type remoteTree struct {
	remoteFS
	source pluginpb.SourceClient
}

func (t *remoteTree) Close() error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.ctx), callTimeout)
	defer cancel()
	_, err := t.source.CloseTree(ctx, &pluginpb.TreeID{Tree: t.input})
	return fromStatus(err)
}
