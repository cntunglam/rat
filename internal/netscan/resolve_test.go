package netscan

import (
	"context"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/require"
)

func TestResolveInScopeIPs_DropsOutOfScope(t *testing.T) {
	fr := &FakeResolver{Hosts: map[string][]string{
		"hostA": {"10.0.0.5"},
		"hostB": {"10.0.1.5"},
	}}
	pol := policy.New(config.Scope{InScope: []string{"10.0.0.0/24"}}, config.PolicyConfig{})

	got := ResolveInScopeIPs(context.Background(), fr, pol, []string{"hostA", "hostB"})
	require.Equal(t, []string{"10.0.0.5"}, got)
}

func TestResolveInScopeIPs_DedupsAndSorts(t *testing.T) {
	fr := &FakeResolver{Hosts: map[string][]string{
		"hostA": {"10.0.0.10", "10.0.0.5"},
		"hostB": {"10.0.0.5", "10.0.0.2"}, // 10.0.0.5 is a duplicate across hosts.
	}}
	pol := policy.New(config.Scope{InScope: []string{"10.0.0.0/24"}}, config.PolicyConfig{})

	got := ResolveInScopeIPs(context.Background(), fr, pol, []string{"hostA", "hostB"})
	// Lexical sort: "10.0.0.10" < "10.0.0.2" < "10.0.0.5".
	require.Equal(t, []string{"10.0.0.10", "10.0.0.2", "10.0.0.5"}, got)
}

func TestResolveInScopeIPs_SkipsErroringHost(t *testing.T) {
	fr := &FakeResolver{
		Hosts:   map[string][]string{"good": {"10.0.0.5"}},
		HostErr: map[string]error{"bad": context.DeadlineExceeded},
	}
	pol := policy.New(config.Scope{InScope: []string{"10.0.0.0/24"}}, config.PolicyConfig{})

	got := ResolveInScopeIPs(context.Background(), fr, pol, []string{"bad", "good"})
	require.Equal(t, []string{"10.0.0.5"}, got)
}

func TestResolveInScopeIPs_CancelledCtxReturnsCollected(t *testing.T) {
	fr := &FakeResolver{Hosts: map[string][]string{"hostA": {"10.0.0.5"}}}
	pol := policy.New(config.Scope{InScope: []string{"10.0.0.0/24"}}, config.PolicyConfig{})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := ResolveInScopeIPs(ctx, fr, pol, []string{"hostA"})
	require.Empty(t, got)
}
