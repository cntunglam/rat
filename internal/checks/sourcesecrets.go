package checks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/toolexec"
)

type rawSecret struct {
	tool, rule, file, secret string
	line                     int
}

// ScanSourceSecrets runs gitleaks and trufflehog (whichever are installed)
// against a local source repo and merges their results. trufflehog runs with
// --no-verification so candidate secrets are never sent to third parties.
// skipped is true when repoPath is empty or neither tool is installed.
func ScanSourceSecrets(ctx context.Context, r toolexec.Runner, repoPath string) (findings []finding.Finding, skipped bool, err error) {
	if repoPath == "" {
		return nil, true, nil
	}
	hasGL, hasTH := r.Available("gitleaks"), r.Available("trufflehog")
	if !hasGL && !hasTH {
		return nil, true, nil
	}

	var all []rawSecret
	var firstErr error
	note := func(tool string, runErr error, parsed []rawSecret) {
		all = append(all, parsed...)
		if runErr != nil && len(parsed) == 0 && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", tool, runErr)
		}
	}
	if hasGL {
		out, _, runErr := r.Run(ctx, "gitleaks", "dir", repoPath, "--report-format", "json", "--report-path", "-", "--no-banner")
		note("gitleaks", runErr, parseGitleaks(out))
	}
	if hasTH {
		out, _, runErr := r.Run(ctx, "trufflehog", "filesystem", repoPath, "--json", "--no-verification")
		note("trufflehog", runErr, parseTrufflehog(out))
	}

	seen := map[string]bool{}
	for _, s := range all {
		if s.secret == "" {
			continue
		}
		if rel, err := filepath.Rel(repoPath, s.file); err == nil && !strings.HasPrefix(rel, "..") {
			s.file = rel
		}
		key := s.file + "\x00" + s.secret
		if seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, buildSecretFinding(s, len(findings)+1))
	}
	if len(findings) == 0 && firstErr != nil {
		return nil, false, firstErr
	}
	return findings, false, nil
}

func buildSecretFinding(s rawSecret, n int) finding.Finding {
	var ep string
	if s.line > 0 {
		ep = fmt.Sprintf("%s#L%d", s.file, s.line)
	} else {
		sum := sha256.Sum256([]byte(s.secret))
		ep = s.file + "#" + hex.EncodeToString(sum[:])[:8]
	}
	return finding.Finding{
		ID:          fmt.Sprintf("source-secret-%d", n),
		Title:       fmt.Sprintf("Secret in source: %s (%s)", s.rule, s.file),
		Class:       "exposed-secret-source",
		Severity:    "high",
		Endpoint:    ep,
		Consequence: "A credential or secret is committed to source control; anyone with repository access can use it, and it persists in history.",
		Remediation: "Revoke and rotate the secret, remove it from the repository and its history, and load secrets from a secret manager or environment at runtime.",
		Evidence: []finding.Evidence{{
			Response: finding.CapturedResponse{Body: s.secret},
			Note:     fmt.Sprintf("detected by %s rule/detector %s", s.tool, s.rule),
		}},
	}
}

func parseGitleaks(out []byte) []rawSecret {
	var items []struct {
		RuleID      string
		Description string
		File        string
		StartLine   int
		Secret      string
	}
	if json.Unmarshal(bytes.TrimSpace(out), &items) != nil {
		return nil
	}
	var res []rawSecret
	for _, it := range items {
		rule := it.RuleID
		if rule == "" {
			rule = it.Description
		}
		res = append(res, rawSecret{"gitleaks", rule, it.File, it.Secret, it.StartLine})
	}
	return res
}

func parseTrufflehog(out []byte) []rawSecret {
	var res []rawSecret
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var it struct {
			DetectorName   string
			Raw            string
			SourceMetadata struct {
				Data struct {
					Filesystem struct {
						File string `json:"file"`
						Line int    `json:"line"`
					}
				}
			}
		}
		if json.Unmarshal([]byte(line), &it) != nil {
			continue
		}
		fs := it.SourceMetadata.Data.Filesystem
		res = append(res, rawSecret{"trufflehog", it.DetectorName, fs.File, it.Raw, fs.Line})
	}
	return res
}
