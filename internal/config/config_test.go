package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoad_Valid(t *testing.T) {
	e, err := Load("testdata/valid.yaml")
	require.NoError(t, err)
	require.Len(t, e.Accounts, 2)
	require.Equal(t, []string{"staging.example.com"}, e.Scope.InScope)
}

func TestLoad_RejectsFewerThanTwoAccounts(t *testing.T) {
	_, err := Load("testdata/one_account.yaml")
	require.ErrorContains(t, err, "at least 2 accounts")
}

func TestLoad_RejectsMissingScope(t *testing.T) {
	_, err := Load("testdata/no_scope.yaml")
	require.ErrorContains(t, err, "in_scope")
}

func TestLoad_RejectsMissingAuthorizationAck(t *testing.T) {
	_, err := Load("testdata/no_ack.yaml")
	require.ErrorContains(t, err, "authorization_ack")
}

func TestLoad_RejectsNonPositiveMaxRequests(t *testing.T) {
	_, err := Load("testdata/zero_budget.yaml")
	require.ErrorContains(t, err, "max_requests")
}

func TestLoad_RejectsUnknownKey(t *testing.T) {
	_, err := Load("testdata/unknown_key.yaml")
	require.Error(t, err)
}
