// Package external runs a plugin in a process of its own. A program becomes a plugin with
//
//	func main() { external.Serve(myplugin.Factory) }
//
// where the factory is the same of a compiled plugin.
package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"runtime/debug"
	"slices"
	"time"

	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external/pluginpb"
)

// ProtocolVersion is incremented at every incompatible change of the protocol.
const ProtocolVersion = 1

// Handshake tells who runs the program by hand that it is a plugin. It is not a secret.
var Handshake = goplugin.HandshakeConfig{ProtocolVersion: ProtocolVersion, MagicCookieKey: "CHARK_PLUGIN", MagicCookieValue: "chark"}

const pluginName = "chark"

// Serve makes a plugin of the program, and returns when the server is done with it.
func Serve(f plugin.Factory) {
	go exitWithParent()
	// What is written on stderr, one JSON object for each line, goes in the log of the server.
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	goplugin.Serve(&goplugin.ServeConfig{
		HandshakeConfig: Handshake,
		Plugins:         goplugin.PluginSet{pluginName: &Plugin{Factory: f, Logger: logger}},
		Logger:          hclog.NewNullLogger(),
		GRPCServer: func(opts []grpc.ServerOption) *grpc.Server {
			return grpc.NewServer(append(opts, grpc.MaxRecvMsgSize(math.MaxInt32))...) // a scan can be large
		},
	})
}

// exitWithParent does not leave the plugin behind if the server is killed.
func exitWithParent() {
	parent := os.Getppid()
	for range time.Tick(2 * time.Second) {
		if os.Getppid() != parent {
			os.Exit(1)
		}
	}
}

// Plugin connects the two sides of a plugin for go-plugin.
type Plugin struct {
	goplugin.NetRPCUnsupportedPlugin
	Factory plugin.Factory
	Logger  *slog.Logger
}

// GRPCServer implements goplugin.GRPCPlugin.
func (p *Plugin) GRPCServer(b *goplugin.GRPCBroker, s *grpc.Server) error {
	v := &server{factory: p.Factory, logger: p.Logger, broker: b}
	pluginpb.RegisterControlServer(s, v)
	pluginpb.RegisterSourceServer(s, sourceServer{server: v})
	pluginpb.RegisterCatalogerServer(s, catalogerServer{server: v})
	pluginpb.RegisterCryptoDetectorServer(s, detectorServer{server: v})
	pluginpb.RegisterAnalyzerServer(s, analyzerServer{server: v})
	pluginpb.RegisterReporterServer(s, reporterServer{server: v})
	return nil
}

// GRPCClient implements goplugin.GRPCPlugin.
func (*Plugin) GRPCClient(_ context.Context, b *goplugin.GRPCBroker, c *grpc.ClientConn) (any, error) {
	return &Client{broker: b, conn: c}, nil
}

type server struct {
	pluginpb.UnimplementedControlServer
	factory plugin.Factory
	logger  *slog.Logger
	broker  *goplugin.GRPCBroker

	p     plugin.Plugin
	files pluginpb.FilesClient
	conn  *grpc.ClientConn
	trees *files
}

// caught turns a panic into an error: the plugin may still work for the other files.
func (s *server) caught(err *error) {
	if p := recover(); p != nil {
		s.logger.Error("panic", "error", fmt.Sprint(p), "stack", string(debug.Stack()))
		*err = toStatus(fmt.Errorf("panic: %v", p))
	}
}

func (s *server) Configure(_ context.Context, q *pluginpb.ConfigureRequest) (r *pluginpb.ConfigureReply, err error) {
	defer s.caught(&err)
	if s.p != nil {
		return nil, errors.New("already configured")
	}
	if q.Schema != model.SchemaVersion {
		return nil, fmt.Errorf("the plugin was made for the version %s of the scans, the server has the version %s", model.SchemaVersion, q.Schema)
	}
	cfg := map[string]any{}
	if err := yaml.Unmarshal(q.Config, &cfg); err != nil {
		return nil, err
	}
	p, err := s.factory(cfg, s.logger)
	if err != nil {
		return nil, toStatus(err)
	}
	if s.conn, err = dialFiles(s.broker, q.Files); err != nil {
		return nil, err
	}
	s.files, s.trees = pluginpb.NewFilesClient(s.conn), newFiles()
	r = &pluginpb.ConfigureReply{Name: p.Name(), Kinds: plugin.Kinds(p), Offline: plugin.IsOffline(p)}
	if a, ok := p.(plugin.Analyzer); ok {
		r.Requires, r.Provides = a.Requires(), a.Provides()
	}
	if w, ok := p.(plugin.Reporter); ok {
		r.Formats = w.Formats()
	}
	if _, ok := p.(plugin.Source); ok {
		r.Files = serveFiles(s.broker, s.trees)
	}
	s.p = p
	return r, nil
}

func (s *server) Close(context.Context, *pluginpb.Empty) (_ *pluginpb.Empty, err error) {
	defer s.caught(&err)
	if s.conn != nil {
		defer s.conn.Close()
	}
	if c, ok := s.p.(io.Closer); ok {
		err = c.Close()
	}
	return &pluginpb.Empty{}, toStatus(err)
}

func fileInfo(f *pluginpb.File) plugin.FileInfo {
	return plugin.FileInfo{Path: f.GetPath(), Location: f.GetLocation(), Size: f.GetSize(), Mode: os.FileMode(f.GetMode()), Header: f.GetHeader(), Depth: int(f.GetDepth())}
}

func (s *server) Match(_ context.Context, f *pluginpb.File) (r *pluginpb.MatchReply, err error) {
	defer s.caught(&err)
	m, ok := s.p.(interface{ Match(plugin.FileInfo) bool })
	return &pluginpb.MatchReply{Match: ok && m.Match(fileInfo(f))}, nil
}

// as returns the plugin as one of the kinds.
func as[T plugin.Plugin](s *server) (T, error) {
	p, ok := s.p.(T)
	if !ok {
		return p, errors.New("the plugin is not of this kind")
	}
	return p, nil
}

// examine is what Catalog and Detect have in common.
func (s *server) examine(ctx context.Context, q *pluginpb.FileRequest, fn func(context.Context, plugin.Input) (*model.Partial, error)) (_ *pluginpb.Partial, err error) {
	defer s.caught(&err)
	p, err := fn(ctx, &remoteInput{ctx, s.files, q.Input, fileInfo(q.File)})
	if err != nil || p == nil {
		return &pluginpb.Partial{}, toStatus(err)
	}
	b, err := json.Marshal(p)
	return &pluginpb.Partial{Json: b}, toStatus(err)
}

type catalogerServer struct {
	pluginpb.UnimplementedCatalogerServer
	*server
}

func (s catalogerServer) Catalog(ctx context.Context, q *pluginpb.FileRequest) (*pluginpb.Partial, error) {
	p, err := as[plugin.Cataloger](s.server)
	if err != nil {
		return nil, err
	}
	return s.examine(ctx, q, p.Catalog)
}

type detectorServer struct {
	pluginpb.UnimplementedCryptoDetectorServer
	*server
}

func (s detectorServer) Detect(ctx context.Context, q *pluginpb.FileRequest) (*pluginpb.Partial, error) {
	p, err := as[plugin.CryptoDetector](s.server)
	if err != nil {
		return nil, err
	}
	return s.examine(ctx, q, p.Detect)
}

type analyzerServer struct {
	pluginpb.UnimplementedAnalyzerServer
	*server
}

func (s analyzerServer) Analyze(ctx context.Context, q *pluginpb.Scan) (_ *pluginpb.Scan, err error) {
	defer s.caught(&err)
	p, err := as[plugin.Analyzer](s.server)
	if err != nil {
		return nil, err
	}
	var scan model.Scan
	if err := json.Unmarshal(q.Json, &scan); err != nil {
		return nil, err
	}
	if err := p.Analyze(ctx, &scan); err != nil {
		return nil, toStatus(err)
	}
	b, err := json.Marshal(&scan)
	return &pluginpb.Scan{Json: b}, err
}

type reporterServer struct {
	pluginpb.UnimplementedReporterServer
	*server
}

func (s reporterServer) Write(q *pluginpb.WriteRequest, out grpc.ServerStreamingServer[pluginpb.Chunk]) (err error) {
	defer s.caught(&err)
	p, err := as[plugin.Reporter](s.server)
	if err != nil {
		return err
	}
	var scan model.Scan
	if err := json.Unmarshal(q.Scan, &scan); err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := p.Write(out.Context(), &scan, q.Format, &buf); err != nil {
		return toStatus(err)
	}
	return send(out, &buf)
}

type sourceServer struct {
	pluginpb.UnimplementedSourceServer
	*server
}

func (s sourceServer) Detect(_ context.Context, q *pluginpb.Target) (_ *pluginpb.DetectReply, err error) {
	defer s.caught(&err)
	p, err := as[plugin.Source](s.server)
	if err != nil {
		return nil, err
	}
	n, ok := p.Detect(q.Target)
	return &pluginpb.DetectReply{Confidence: int64(n), Ok: ok}, nil
}

func (s sourceServer) Open(ctx context.Context, q *pluginpb.Target) (_ *pluginpb.OpenReply, err error) {
	defer s.caught(&err)
	p, err := as[plugin.Source](s.server)
	if err != nil {
		return nil, err
	}
	// The tree is used after this call, whose context ends with it.
	tree, name, err := p.Open(context.WithoutCancel(ctx), q.Target)
	if err != nil {
		return nil, toStatus(err)
	}
	return &pluginpb.OpenReply{Tree: s.trees.add(&opened{tree: tree}), Name: name}, nil
}

func (s sourceServer) CloseTree(_ context.Context, q *pluginpb.TreeID) (_ *pluginpb.Empty, err error) {
	defer s.caught(&err)
	if o := s.trees.remove(q.Tree); o != nil {
		if c, ok := o.tree.(io.Closer); ok {
			err = c.Close()
		}
	}
	return &pluginpb.Empty{}, toStatus(err)
}

func has(kinds []string, k string) bool { return slices.Contains(kinds, k) }
