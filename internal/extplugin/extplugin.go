// Package extplugin starts the plugins that are programs of their own.
package extplugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external"
)

// Key of the configuration of a plugin that says which program it is.
const Key = "external"

const startTimeout = 30 * time.Second

// Config is plugins.<name>.external.
type Config struct {
	// Command is the absolute path of the program. It has no arguments and gets no
	// environment: its configuration is that of the plugin.
	Command string `yaml:"command"`
	// SHA256 of the program, in hexadecimal: another one is not started.
	SHA256 string `yaml:"sha256"`
}

// Parse reads and checks the key external of a plugin.
func Parse(v any) (Config, []byte, error) {
	var c Config
	m, ok := v.(map[string]any)
	if !ok {
		return c, nil, errors.New("external must have command and sha256")
	}
	if err := plugin.DecodeConfig(m, &c); err != nil {
		return c, nil, err
	}
	sum, err := hex.DecodeString(c.SHA256)
	switch {
	case !filepath.IsAbs(c.Command):
		return c, nil, errors.New("external.command must be an absolute path")
	case err != nil || len(sum) != sha256.Size:
		return c, nil, errors.New("external.sha256 must be the SHA-256 of the program: see sha256sum")
	}
	return c, sum, nil
}

// Factory returns the factory of the plugin in a program. dir is where to put the sockets
// ("" = that of the system for temporary files).
func Factory(external any, dir string) plugin.Factory {
	return func(cfg map[string]any, logger *slog.Logger) (plugin.Plugin, error) {
		c, sum, err := Parse(external)
		if err != nil {
			return nil, err
		}
		return start(c, sum, dir, cfg, logger)
	}
}

func start(c Config, sum []byte, dir string, cfg map[string]any, logger *slog.Logger) (plugin.Plugin, error) {
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	client := goplugin.NewClient(&goplugin.ClientConfig{
		HandshakeConfig:  external.Handshake,
		Plugins:          external.PluginSet(),
		Cmd:              exec.Command(c.Command),
		SecureConfig:     &goplugin.SecureConfig{Checksum: sum, Hash: sha256.New()},
		AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
		AutoMTLS:         true, // only the two processes can use the sockets
		SkipHostEnv:      true, // it has the password of the database
		StartTimeout:     startTimeout,
		Stderr:           &logs{logger: logger},
		SyncStdout:       &logs{logger: logger}, // what it prints once started
		SyncStderr:       &logs{logger: logger},
		Logger:           hclog.NewNullLogger(),
		UnixSocketConfig: &goplugin.UnixSocketConfig{TempDir: dir},
	})
	p, err := connect(client, cfg)
	if err != nil {
		client.Kill()
		if errors.Is(err, goplugin.ErrChecksumsDoNotMatch) {
			return nil, fmt.Errorf("%s was not started: its SHA-256 is not the one of the configuration", c.Command)
		}
		return nil, fmt.Errorf("%s: %w", c.Command, err)
	}
	return p, nil
}

func connect(client *goplugin.Client, cfg map[string]any) (plugin.Plugin, error) {
	proto, err := client.Client()
	if err != nil {
		return nil, err
	}
	c, err := external.Dispense(proto)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	return c.Configure(ctx, cfg, client.Kill)
}

// logs copies in the log of the server what a plugin writes on stderr.
type logs struct {
	logger *slog.Logger
	mu     sync.Mutex
	rest   []byte
}

const maxLogLine = 8 << 10

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range bytes.SplitAfter(p, []byte("\n")) {
		if room := maxLogLine - len(l.rest); room > 0 {
			l.rest = append(l.rest, line[:min(room, len(line))]...)
		}
		if bytes.HasSuffix(line, []byte("\n")) {
			l.line(bytes.TrimSpace(l.rest))
			l.rest = l.rest[:0]
		}
	}
	return len(p), nil
}

// line writes one that slog made in the plugin with its level and attributes, any other as is.
func (l *logs) line(b []byte) {
	if len(b) == 0 {
		return
	}
	var m map[string]any
	var level slog.Level
	msg, ok := "", false
	if json.Unmarshal(b, &m) == nil {
		msg, ok = m[slog.MessageKey].(string)
		s, _ := m[slog.LevelKey].(string)
		ok = ok && level.UnmarshalText([]byte(s)) == nil
	}
	if !ok {
		l.logger.Info("output of the plugin", "text", string(b))
		return
	}
	var attrs []slog.Attr
	for k, v := range m {
		if k != slog.MessageKey && k != slog.LevelKey && k != slog.TimeKey {
			attrs = append(attrs, slog.Any(k, v))
		}
	}
	l.logger.LogAttrs(context.Background(), level, msg, attrs...)
}
