package browserrecon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

// fakeSettlingPage stands in for *rod.Page in Render's post-load step, recording
// the order of the network-idle wait and the DOM extraction plus the context the
// wait ran under. rod's real wait is bound to the page context, so a fake that
// returns when its context is done models it faithfully.
type fakeSettlingPage struct {
	order   *[]string
	ctx     context.Context
	idleFor time.Duration
	evalRes *proto.RuntimeRemoteObject
	evalErr error
	onIdle  func(ctx context.Context)
}

func (f *fakeSettlingPage) withContext(ctx context.Context) settlingPage {
	f.ctx = ctx
	*f.order = append(*f.order, "wait-idle-setup")
	return f
}

func (f *fakeSettlingPage) waitRequestIdle(d time.Duration) {
	f.idleFor = d
	*f.order = append(*f.order, "wait-idle")
	if f.onIdle != nil {
		f.onIdle(f.ctx)
	}
}

func (f *fakeSettlingPage) evalSnapshot() (*proto.RuntimeRemoteObject, error) {
	*f.order = append(*f.order, "extract")
	return f.evalRes, f.evalErr
}

// Render must wait for the network to go idle BEFORE extracting the DOM: SPA
// bootstrap XHRs and async route rendering fire after the load event, so
// pre-fix (Navigate -> WaitLoad -> immediate Eval) exactly the runtime API
// endpoints Harvest exists to capture were missed. The wait is bounded by
// renderIdleCap so one chatty page cannot stall the crawl.
func TestSettleThenSnapshot_WaitsForNetworkIdleBeforeExtracting(t *testing.T) {
	var order []string
	f := &fakeSettlingPage{order: &order}
	start := time.Now()

	_, err := settleThenSnapshot(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, []string{"wait-idle-setup", "wait-idle", "extract"}, order,
		"the DOM extraction must run after the network-idle wait")
	require.Equal(t, renderIdleWindow, f.idleFor)

	deadline, ok := f.ctx.Deadline()
	require.True(t, ok, "the idle wait must run under a deadline-bounded context")
	require.WithinDuration(t, start.Add(renderIdleCap), deadline, time.Second,
		"the idle wait is capped so a continuously chatty page cannot stall the render")
	require.Greater(t, renderIdleCap, renderIdleWindow, "the cap must exceed the idle window")
}

// The idle wait is bound to the caller's context: a cancelled ctx (timeout,
// operator abort, phase deadline) ends the wait immediately instead of running
// to the cap.
func TestSettleThenSnapshot_HonorsContextCancellation(t *testing.T) {
	var order []string
	ctx, cancel := context.WithCancel(context.Background())
	var waitErr error
	f := &fakeSettlingPage{order: &order}
	f.onIdle = func(idleCtx context.Context) {
		cancel()         // the caller's context dies mid-wait
		<-idleCtx.Done() // rod's wait returns when the page context is done
		waitErr = idleCtx.Err()
	}

	_, err := settleThenSnapshot(ctx, f)
	require.NoError(t, err)
	require.ErrorIs(t, waitErr, context.Canceled,
		"the idle wait must end when the caller's context is cancelled")
	require.Equal(t, []string{"wait-idle-setup", "wait-idle", "extract"}, order)
}

// A failed extraction must surface as an error, never as an empty page (an empty
// snapshot would silently report a link-less, script-less surface).
func TestSettleThenSnapshot_PropagatesExtractionError(t *testing.T) {
	var order []string
	boom := errors.New("eval failed")
	f := &fakeSettlingPage{order: &order, evalErr: boom}

	_, err := settleThenSnapshot(context.Background(), f)
	require.ErrorIs(t, err, boom)
	require.Equal(t, []string{"wait-idle-setup", "wait-idle", "extract"}, order)
}
