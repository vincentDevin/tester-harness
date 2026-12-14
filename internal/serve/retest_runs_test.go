package serve

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"tester-harness/internal/events"
)

type stubInterrupt struct {
	n   int64
	err error
}

func (s stubInterrupt) Interrupt(context.Context) (int64, error) { return s.n, s.err }

func TestInterruptRetests(t *testing.T) {
	for name, tc := range map[string]struct {
		runs  stubInterrupt
		level zapcore.Level
		logs  int
	}{
		"runs cut short are reported":     {stubInterrupt{n: 2}, zap.InfoLevel, 1},
		"none cut short is quiet":         {stubInterrupt{}, zap.InfoLevel, 0},
		"a store that fails is a warning": {stubInterrupt{err: errors.New("down")}, zap.WarnLevel, 1},
	} {
		core, logs := observer.New(zap.InfoLevel)
		interruptRetests(context.Background(), tc.runs, zap.New(core))
		if logs.Len() != tc.logs {
			t.Fatalf("%s: %d log lines, want %d", name, logs.Len(), tc.logs)
		}
		if tc.logs == 1 && logs.All()[0].Level != tc.level {
			t.Errorf("%s: logged at %v, want %v", name, logs.All()[0].Level, tc.level)
		}
	}
}

type stubStarts struct {
	started bool
	err     error
	seen    chan int64
}

func (s stubStarts) StartSigned(_ context.Context, engagementID int64) (bool, error) {
	select {
	case s.seen <- engagementID:
	default:
	}
	return s.started, s.err
}

func TestRetestStartsHandle(t *testing.T) {
	for name, tc := range map[string]struct {
		starts stubStarts
		level  zapcore.Level
		logs   int
	}{
		"a retest that started is reported":   {stubStarts{started: true}, zap.InfoLevel, 1},
		"an engagement that is no retest":     {stubStarts{}, zap.InfoLevel, 0},
		"a retest that could not start warns": {stubStarts{err: errors.New("sign it first")}, zap.WarnLevel, 1},
	} {
		core, logs := observer.New(zap.InfoLevel)
		retestStarts{retests: tc.starts, log: zap.New(core)}.handle(context.Background(), events.ActivityEvent{EngagementID: 7})
		if logs.Len() != tc.logs {
			t.Fatalf("%s: %d log lines, want %d", name, logs.Len(), tc.logs)
		}
		if tc.logs == 1 && logs.All()[0].Level != tc.level {
			t.Errorf("%s: logged at %v, want %v", name, logs.All()[0].Level, tc.level)
		}
	}
}

func TestRetestStartsOnAppliedRoE(t *testing.T) {
	starts := stubStarts{seen: make(chan int64, 1)}
	bus := events.NewMemBusWithDrain(nil, 16, events.DrainConfig{}, zap.NewNop())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		retestStarts{retests: starts, bus: bus, log: zap.NewNop()}.run(ctx)
		close(done)
	}()
	// run subscribes in its own goroutine: publish until it hears one.
	var got int64
	for got == 0 {
		bus.Publish(events.ActivityEvent{Type: events.TypeRoESigned, EngagementID: 6})
		bus.Publish(events.ActivityEvent{Type: events.TypeRoEApplied, EngagementID: 7})
		select {
		case got = <-starts.seen:
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done
	if got != 7 {
		t.Errorf("started engagement %d, want the one whose RoE was applied", got)
	}
}
