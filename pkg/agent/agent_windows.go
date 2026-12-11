//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/rabbitstack/fibratus/internal/evasion"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/handle"
	"github.com/rabbitstack/fibratus/pkg/probe"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/symbolize"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	log "github.com/sirupsen/logrus"
)

// Handlers are the host-agent callbacks. They must not block the capture
// pipeline; a slow handler belongs on its own queue.
type Handlers struct {
	// OnEvent receives every event after process-state enrichment.
	OnEvent func(*event.Event)
	// OnAlert receives a rule match (the rule config and the matched events).
	OnAlert func(*config.FilterConfig, ...*event.Event)
	// OnError receives non-fatal capture/enrichment errors.
	OnError func(error)
}

// Agent is a running embedded Fibratus sensor.
type Agent struct {
	cfg    Config
	h      Handlers
	engine *rules.Engine
	probe  *probe.Probe
	psnap  ps.Snapshotter
	hsnap  handle.Snapshotter
	fcfg   *config.Config
	once   sync.Once

	ctx    context.Context
	cancel context.CancelFunc

	ready     chan error
	readyOnce sync.Once
}

// facadeHandlerID names the host-agent forward handler. It is not part of the
// fibratus handler registry (those IDs drive the built-in pipeline), so a value
// outside the registry namespace keeps the two apart.
const facadeHandlerID probehandlers.ID = 200

// eventForwarder hands every enriched event to the host callback, in front of
// the rule engine (the embedded agent's historical order: OnEvent, then rules).
type eventForwarder struct{ a *Agent }

func (eventForwarder) ID() probehandlers.ID { return facadeHandlerID }

func (f eventForwarder) HandleEvent(ev *event.Event) error {
	if f.a.h.OnEvent != nil {
		f.a.h.OnEvent(ev)
	}
	return nil
}

// New validates the configuration and builds the engine/probe. It does not
// start capture; call Run for that.
func New(cfg Config, h Handlers) (*Agent, error) {
	if cfg.BufferSize == 0 {
		cfg.BufferSize = 512
	}
	if cfg.MinBuffers == 0 || cfg.MaxBuffers == 0 || cfg.FlushTimer == 0 {
		d := DefaultConfig()
		if cfg.MinBuffers == 0 {
			cfg.MinBuffers = d.MinBuffers
		}
		if cfg.MaxBuffers == 0 {
			cfg.MaxBuffers = d.MaxBuffers
		}
		if cfg.FlushTimer == 0 {
			cfg.FlushTimer = d.FlushTimer
		}
	}
	fcfg := cfg.toFibratusConfig()

	signature.InitStore()
	fs.InitMetadataStore()

	psnap, hsnap := newSnapshotter(fcfg)

	ensureNoopAlertSender()
	var engine *rules.Engine
	var compileResult *config.RulesCompileResult
	if fcfg.Filters != nil && fcfg.Filters.Rules.Enabled {
		engine = rules.NewEngine(psnap, fcfg)
		var err error
		compileResult, err = engine.Compile()
		if err != nil {
			return nil, fmt.Errorf("agent: compile rules: %w", err)
		}
		// The host agent owns response actions (kill/isolate via its command
		// channel). Strip rule-declared Fibratus actions now that the rules are
		// loaded, so the embedded engine can never execute them locally.
		if fcfg.Filters != nil {
			for _, f := range fcfg.GetFilters() {
				f.Action = nil
			}
		}
	}
	if engine != nil && h.OnAlert != nil {
		engine.RegisterMatchFunc(h.OnAlert)
	}

	ctx, cancel := context.WithCancel(context.Background())
	p, err := probe.New(ctx, psnap, fcfg)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("agent: probe: %w", err)
	}
	if err := p.Init(compileResult); err != nil {
		cancel()
		_ = p.Close()
		return nil, fmt.Errorf("agent: probe init: %w", err)
	}
	a := &Agent{
		cfg: cfg, h: h, engine: engine, probe: p, psnap: psnap, hsnap: hsnap,
		fcfg: fcfg, ctx: ctx, cancel: cancel, ready: make(chan error, 1),
	}
	// Keep the host-visible health signal: runtime capture errors reach the
	// same OnError the old event source fed, in addition to the probe log.
	p.SetErrorHandler(func(err error) {
		if a.h.OnError != nil {
			a.h.OnError(err)
		}
	})
	return a, nil
}

// Run starts the capture and blocks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	// Mirror the bootstrap wiring: the probe only dispatches, the handlers are
	// registered by the embedder. Order matches the bootstrap, with the host
	// callback ahead of the rule engine (OnEvent, then rules).
	fltr, err := filter.NewFromCLI(nil, a.fcfg)
	if err != nil {
		a.signalReady(err)
		_ = a.close()
		return fmt.Errorf("agent: filter: %w", err)
	}
	if a.fcfg.EventSource.StackEnrichment {
		a.probe.AddEventHandler(symbolize.NewSymbolizer(symbolize.NewDebugHelpResolver(a.fcfg), a.psnap, a.fcfg))
	}
	if a.fcfg.Evasion.Enabled {
		a.probe.AddEventHandler(evasion.NewScanner(a.fcfg.Evasion))
	}
	if fltr != nil {
		a.probe.AddEventHandler(filter.NewEvalEventHandler(fltr))
	}
	if a.h.OnEvent != nil {
		a.probe.AddEventHandler(eventForwarder{a})
	}
	if a.engine != nil {
		a.probe.AddEventHandler(a.engine)
	}

	if err := a.probe.Start(); err != nil {
		a.signalReady(err)
		_ = a.close()
		return fmt.Errorf("agent: start probe: %w", err)
	}
	a.signalReady(nil)
	defer a.close()

	<-ctx.Done()
	return ctx.Err()
}

// Close stops the sensor. Safe to call more than once.
func (a *Agent) Close() error { return a.close() }

// WaitReady blocks until the capture source has opened (nil) or failed.
func (a *Agent) WaitReady(ctx context.Context) error {
	select {
	case err := <-a.ready:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Agent) signalReady(err error) {
	a.readyOnce.Do(func() { a.ready <- err })
}

func (a *Agent) close() error {
	var err error
	a.once.Do(func() {
		a.cancel()
		if a.probe != nil {
			err = a.probe.Close()
		}
		if a.engine != nil {
			a.engine.Close()
		}
		if a.psnap != nil {
			_ = a.psnap.Close()
		}
		if a.hsnap != nil {
			_ = a.hsnap.Close()
		}
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// noopSender satisfies Fibratus' Alert action without sending anything. The
// host agent gets alerts via RegisterMatchFunc, so Fibratus' own alert sender
// must exist but must stay silent.
type noopSender struct{}

func (noopSender) Send(alertsender.Alert) error { return nil }
func (noopSender) Type() alertsender.Type       { return alertsender.Noop }
func (noopSender) Shutdown() error              { return nil }
func (noopSender) SupportsMarkdown() bool       { return false }

func ensureNoopAlertSender() {
	if alertsender.Find(alertsender.Noop) != nil {
		return
	}
	alertsender.Register(alertsender.Noop, func(alertsender.Config) (alertsender.Sender, error) {
		return noopSender{}, nil
	})
	_ = alertsender.LoadAll([]alertsender.Config{{Type: alertsender.Noop}})
}
