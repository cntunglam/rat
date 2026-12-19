package browserrecon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

// fakeSettlingPage stands in for *rod.Page in Render's navigate-and-settle step.
// It records the order of the idle-wait arming, the navigation, the load wait and
// the DOM extraction, plus the context the wait was armed under. rod's real wait
// is bound to the page context, so a fake whose settle func returns when that
// context is done models it faithfully.
type fakeSettlingPage struct {
	order   *[]string
	ctx     context.Context
	idleFor time.Duration
	settle  func() // extra behaviour for the returned settle func
	evalRes *proto.RuntimeRemoteObject
	evalErr error
}

func (f *fakeSettlingPage) armIdleWait(ctx context.Context, d time.Duration) func() {
	f.ctx = ctx
	f.idleFor = d
	*f.order = append(*f.order, "arm-idle-wait")
	return func() {
		*f.order = append(*f.order, "settle")
		if f.settle != nil {
			f.settle()
		}
	}
}

func (f *fakeSettlingPage) evalSnapshot() (*proto.RuntimeRemoteObject, error) {
	*f.order = append(*f.order, "extract")
	return f.evalRes, f.evalErr
}

// stepOrder is the sequence Render's post-load step must follow.
var stepOrder = []string{"arm-idle-wait", "navigate", "load", "settle", "extract"}

func navigateStep(order *[]string) func() error {
	return func() error {
		*order = append(*order, "navigate")
		return nil
	}
}

func loadStep(order *[]string) func() error {
	return func() error {
		*order = append(*order, "load")
		return nil
	}
}

// The idle listener must be armed BEFORE the navigation: rod counts only the
// requests announced after the listener is registered, so arming it after
// WaitLoad never sees the document request or a bootstrap XHR issued while the
// page is still parsing — exactly the traffic the wait exists to cover.
func TestRenderSettled_ArmsIdleWaitBeforeNavigating(t *testing.T) {
	var order []string
	f := &fakeSettlingPage{order: &order}
	start := time.Now()

	_, err := renderSettled(context.Background(), f, navigateStep(&order), loadStep(&order))
	require.NoError(t, err)
	require.Equal(t, stepOrder, order)
	require.Equal(t, renderIdleWindow, f.idleFor)

	deadline, ok := f.ctx.Deadline()
	require.True(t, ok, "the idle wait must be armed under a deadline-bounded context")
	require.WithinDuration(t, start.Add(renderIdleCap), deadline, time.Second,
		"the wait is capped so a continuously chatty page cannot stall the render")
	require.Greater(t, renderIdleCap, renderIdleWindow, "the cap must exceed the idle window")
}

// The armed wait is bound to the caller's context: a cancelled ctx (operator
// abort, phase deadline) ends it at once rather than letting it run to the cap.
func TestRenderSettled_HonorsContextCancellation(t *testing.T) {
	var order []string
	ctx, cancel := context.WithCancel(context.Background())
	var waitErr error
	f := &fakeSettlingPage{order: &order}
	f.settle = func() {
		cancel()       // the caller's context dies while the page is loading
		<-f.ctx.Done() // rod's wait returns when the page context is done
		waitErr = f.ctx.Err()
	}

	_, err := renderSettled(ctx, f, navigateStep(&order), loadStep(&order))
	require.NoError(t, err)
	require.ErrorIs(t, waitErr, context.Canceled,
		"the idle wait must end when the caller's context is cancelled")
	require.Equal(t, stepOrder, order)
}

// A navigation or load failure aborts before any snapshot is taken: an empty DOM
// read from a page that never loaded would silently report a link-less surface.
func TestRenderSettled_NavigationFailureAbortsBeforeExtraction(t *testing.T) {
	var order []string
	f := &fakeSettlingPage{order: &order}
	boom := errors.New("navigate failed")

	_, err := renderSettled(context.Background(), f,
		func() error { order = append(order, "navigate"); return boom }, loadStep(&order))
	require.ErrorIs(t, err, boom)
	require.Equal(t, []string{"arm-idle-wait", "navigate"}, order)
}

func TestRenderSettled_LoadFailureAbortsBeforeExtraction(t *testing.T) {
	var order []string
	f := &fakeSettlingPage{order: &order}
	boom := errors.New("load failed")

	_, err := renderSettled(context.Background(), f, navigateStep(&order),
		func() error { order = append(order, "load"); return boom })
	require.ErrorIs(t, err, boom)
	require.Equal(t, []string{"arm-idle-wait", "navigate", "load"}, order)
}

// A failed extraction surfaces as an error, never as an empty page.
func TestRenderSettled_PropagatesExtractionError(t *testing.T) {
	var order []string
	boom := errors.New("eval failed")
	f := &fakeSettlingPage{order: &order, evalErr: boom}

	_, err := renderSettled(context.Background(), f, navigateStep(&order), loadStep(&order))
	require.ErrorIs(t, err, boom)
	require.Equal(t, stepOrder, order)
}
