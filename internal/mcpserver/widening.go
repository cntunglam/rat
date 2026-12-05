package mcpserver

// isWidening reports whether a proposed scope change widens the engagement's
// reach and therefore needs human elicitation.
//
// Arguments:
//   - priorIn:  in-scope entries already approved this session.
//   - priorOut: out_of_scope entries already present this session.
//   - newIn:    the requested in-scope entries.
//   - newOut:   the requested out_of_scope entries.
//
// Returns true if either:
//   - any newIn entry is not in priorIn (exact string match; no wildcard,
//     CIDR or subdomain reasoning, so "a.x.com" is NOT covered by "*.x.com"), or
//   - any priorOut entry is missing from newOut (removing an exclusion widens reach).
//
// Narrowing, re-approving an entry already approved, and adding new
// out_of_scope entries are not widening. Pure function: no I/O, no state.
func isWidening(priorIn, priorOut, newIn, newOut []string) bool {
	approved := toSet(priorIn)
	for _, e := range newIn {
		if !approved[e] {
			return true
		}
	}

	requestedOut := toSet(newOut)
	for _, e := range priorOut {
		if !requestedOut[e] {
			return true
		}
	}
	return false
}

// toSet builds a membership set from a slice of exact-match strings.
func toSet(entries []string) map[string]bool {
	set := make(map[string]bool, len(entries))
	for _, e := range entries {
		set[e] = true
	}
	return set
}
