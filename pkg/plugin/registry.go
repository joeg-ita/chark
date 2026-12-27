package plugin

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
)

// Registry collects the factories of the available plugins and the instances activated by
// the configuration.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]registered
	active    map[string]Plugin
}

type registered struct {
	factory Factory
	info    Info
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{factories: map[string]registered{}, active: map[string]Plugin{}}
}

// Register makes a factory available under the given name.
func (r *Registry) Register(name string, f Factory, info Info) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.factories[name]; ok {
		return fmt.Errorf("plugin %q already registered", name)
	}
	r.factories[name] = registered{factory: f, info: info}
	return nil
}

// Info returns the description of a registered factory.
func (r *Registry) Info(name string) (Info, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	f, ok := r.factories[name]
	return f.info, ok
}

// Registered returns the names of the registered factories in alphabetical order.
func (r *Registry) Registered() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.factories))
	for n := range r.factories {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// Activate instantiates the plugin with its configuration and makes it usable.
func (r *Registry) Activate(name string, cfg map[string]any, logger *slog.Logger) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.factories[name]
	if !ok {
		return fmt.Errorf("plugin %q not registered", name)
	}
	p, err := f.factory(cfg, logger.With("plugin", name))
	if err != nil {
		return fmt.Errorf("activating plugin %q: %w", name, err)
	}
	if p.Name() != name {
		err := fmt.Errorf("plugin %q: the factory returned a plugin named %q", name, p.Name())
		if c, ok := p.(io.Closer); ok { // it may be a process
			err = errors.Join(err, c.Close())
		}
		return err
	}
	r.active[name] = p
	return nil
}

// Get returns an active plugin by name.
func (r *Registry) Get(name string) (Plugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.active[name]
	return p, ok
}

// Active returns the names of the active plugins in alphabetical order (deterministic order).
func (r *Registry) Active() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.active))
	for n := range r.active {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// Of returns the active plugins implementing T, in alphabetical order of name.
func Of[T Plugin](r *Registry) []T {
	var out []T
	for _, n := range r.Active() {
		p, _ := r.Get(n)
		if t, ok := p.(T); ok {
			out = append(out, t)
		}
	}
	return out
}

// Close releases the resources of the active plugins implementing io.Closer.
func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	for name, p := range r.active {
		if c, ok := p.(io.Closer); ok {
			if err := c.Close(); err != nil {
				errs = append(errs, fmt.Errorf("plugin %q: %w", name, err))
			}
		}
	}
	return errors.Join(errs...)
}
