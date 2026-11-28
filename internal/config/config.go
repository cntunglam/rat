// Package config loads and validates the engagement configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Engagement is the full configuration for a single pentest engagement.
type Engagement struct {
	Name               string         `yaml:"name"`
	Targets            []string       `yaml:"targets"`
	Scope              Scope          `yaml:"scope"`
	Accounts           []Account      `yaml:"accounts"`
	Policy             PolicyConfig   `yaml:"policy"`
	Budgets            Budgets        `yaml:"budgets"`
	Provider           ProviderConfig `yaml:"provider"`
	APISpecPath        string         `yaml:"api_spec_path"`
	SourceRepoPath     string         `yaml:"source_repo_path"`
	AuthorizationAck   bool           `yaml:"authorization_ack"`
	IsProduction       bool           `yaml:"is_production"`
	RefuseOnProduction bool           `yaml:"refuse_on_production"`
	OutputDir          string         `yaml:"output_dir"`

	// Network reconnaissance options (Task 6). EnableCT additionally queries
	// certificate transparency for subdomains; FullPortScan sweeps all TCP
	// ports instead of the top-1000 set; UDPScan adds a (privileged) UDP scan.
	EnableCT     bool `yaml:"enable_ct"`
	FullPortScan bool `yaml:"full_port_scan"`
	UDPScan      bool `yaml:"udp_scan"`
}

// Scope lists host or host/path* glob patterns.
type Scope struct {
	InScope    []string `yaml:"in_scope"`
	OutOfScope []string `yaml:"out_of_scope"`
}

// Account is a test identity used during the engagement.
type Account struct {
	ID          string            `yaml:"id"`
	Role        string            `yaml:"role"`
	BearerToken string            `yaml:"bearer_token"`
	Cookies     map[string]string `yaml:"cookies"`
}

// Budgets caps resource usage.
type Budgets struct {
	MaxRequests int           `yaml:"max_requests"`
	MaxDuration time.Duration `yaml:"max_duration"`
	MaxTokens   int           `yaml:"max_tokens"`
}

// PolicyConfig controls what actions are permitted.
type PolicyConfig struct {
	ReadOnly       bool     `yaml:"read_only"`
	AllowMutations bool     `yaml:"allow_mutations"`
	BlockedPaths   []string `yaml:"blocked_paths"`
}

// Provider names accepted in provider.name.
const (
	ProviderAnthropic        = "anthropic"
	ProviderOpenAI           = "openai"
	ProviderOpenAICompatible = "openai-compatible"
)

// ProviderConfig selects the LLM provider and model.
type ProviderConfig struct {
	Name      string `yaml:"name"`
	Model     string `yaml:"model"`
	BaseURL   string `yaml:"base_url"`
	APIKeyEnv string `yaml:"api_key_env"`
	MaxTokens int    `yaml:"max_tokens"`
}

// Load reads, parses and validates an engagement config file.
func Load(path string) (*Engagement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var e Engagement
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := e.validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return &e, nil
}

func (e *Engagement) validate() error {
	if e.Provider.Name == ProviderOpenAICompatible && strings.TrimSpace(e.Provider.BaseURL) == "" {
		return errors.New("provider.base_url is required: openai-compatible provider requires base_url")
	}
	if len(e.Accounts) < 2 {
		return fmt.Errorf("engagement requires at least 2 accounts for cross-account authorization testing, got %d", len(e.Accounts))
	}
	if len(e.Scope.InScope) == 0 {
		return errors.New("scope.in_scope must list at least one in-scope host or pattern")
	}
	if !e.AuthorizationAck {
		return errors.New("authorization_ack must be true: you must confirm you are authorized to test the targets")
	}
	if e.Budgets.MaxRequests <= 0 {
		return fmt.Errorf("budgets.max_requests must be positive (an autonomous run needs a request bound to avoid a silent false-clean with no requests sent), got %d", e.Budgets.MaxRequests)
	}
	return nil
}
