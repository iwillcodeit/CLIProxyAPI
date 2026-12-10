package auth

import (
	"container/list"
	"maps"
	"slices"
	"time"
)

type sessionBindingState struct {
	AuthID    string    `json:"auth_id"`
	Aliases   []string  `json:"aliases"`
	ExpiresAt time.Time `json:"expires_at"`
	// Selection lineage lets guardian requests inherit the newest parent binding.
	SessionID string `json:"session_id,omitempty"`
	Provider  string `json:"provider,omitempty"`
	Sequence  uint64 `json:"sequence,omitempty"`
	// Caller scope, alias ownership and cross-account history keep restored
	// lookups and failover signals equivalent to the live binding.
	CallerScope          string            `json:"caller_scope,omitempty"`
	AliasSessionIDs      []string          `json:"alias_session_ids,omitempty"`
	AffinityOnlyAliases  []string          `json:"affinity_only_aliases,omitempty"`
	AliasKeySessionIDs   map[string]string `json:"alias_key_session_ids,omitempty"`
	PrimaryKeySessionIDs map[string]string `json:"primary_key_session_ids,omitempty"`
	CrossAccount         bool              `json:"cross_account,omitempty"`
}

func (c *SessionCache) snapshot() []sessionBindingState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var result []sessionBindingState
	now := time.Now()
	for element := c.evictionOrder.Front(); element != nil; element = element.Next() {
		g := c.groups[element.Value.(string)]
		if now.Before(g.expiresAt) {
			result = append(result, sessionBindingState{
				AuthID: g.authID, Aliases: append([]string(nil), g.aliases...), ExpiresAt: g.expiresAt,
				SessionID: g.binding.sessionID, Provider: g.binding.provider, Sequence: g.binding.sequence,
				CallerScope:          g.binding.callerScope,
				AliasSessionIDs:      append([]string(nil), g.binding.aliasSessionIDs...),
				AffinityOnlyAliases:  slices.Sorted(maps.Keys(g.binding.affinityOnlyAliases)),
				AliasKeySessionIDs:   maps.Clone(g.binding.aliasKeySessionIDs),
				PrimaryKeySessionIDs: maps.Clone(g.binding.primaryKeySessionIDs),
				CrossAccount:         g.crossAccount,
			})
		}
	}
	return result
}

func (c *SessionCache) restore(groups []sessionBindingState, acceptAuth func(string) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]sessionEntry)
	c.groups = make(map[string]sessionEntry)
	c.evictionOrder = list.New()
	c.evictionElements = make(map[string]*list.Element)
	c.sessionGroups = make(map[string]map[string]struct{})
	c.affinityAliasGroups = make(map[string]map[string]struct{})
	c.bindingSequence = 0
	now := time.Now()
	for _, g := range groups {
		if !now.Before(g.ExpiresAt) || !acceptAuth(g.AuthID) || len(g.Aliases) == 0 || len(g.Aliases) > maxStableSessionAliases+1 {
			continue
		}
		if !validSessionStateIDs(g.Aliases, false) || len(g.CallerScope) > 8192 ||
			len(g.AliasSessionIDs) > maxStableSessionAliases || len(g.AffinityOnlyAliases) > maxStableSessionAliases ||
			len(g.AliasKeySessionIDs) > maxStableSessionAliases+1 || len(g.PrimaryKeySessionIDs) > maxStableSessionAliases+1 ||
			!validSessionStateIDs(g.AliasSessionIDs, false) || !validSessionStateIDs(g.AffinityOnlyAliases, false) ||
			!validSessionStateIDs(slices.Collect(maps.Keys(g.AliasKeySessionIDs)), false) ||
			!validSessionStateIDs(slices.Collect(maps.Values(g.AliasKeySessionIDs)), true) ||
			!validSessionStateIDs(slices.Collect(maps.Keys(g.PrimaryKeySessionIDs)), false) ||
			!validSessionStateIDs(slices.Collect(maps.Values(g.PrimaryKeySessionIDs)), true) {
			continue
		}
		aliases := compactSessionAliases(mergeSessionAliases(nil, g.Aliases...))
		var previous []sessionEntry
		for _, alias := range aliases {
			if entry, ok := c.entries[alias]; ok {
				previous = append(previous, entry)
			}
		}
		var binding sessionBinding
		if g.SessionID != "" && len(g.SessionID) <= 8192 && g.Provider != "" && len(g.Provider) <= 256 && g.Sequence != 0 {
			binding = sessionBinding{
				callerScope: g.CallerScope, sessionID: g.SessionID, provider: g.Provider, sequence: g.Sequence,
				aliasSessionIDs:      append([]string(nil), g.AliasSessionIDs...),
				aliasKeySessionIDs:   maps.Clone(g.AliasKeySessionIDs),
				primaryKeySessionIDs: maps.Clone(g.PrimaryKeySessionIDs),
			}
			if len(g.AffinityOnlyAliases) > 0 {
				binding.affinityOnlyAliases = make(map[string]struct{}, len(g.AffinityOnlyAliases))
				for _, alias := range g.AffinityOnlyAliases {
					binding.affinityOnlyAliases[alias] = struct{}{}
				}
			}
			c.bindingSequence = max(c.bindingSequence, g.Sequence)
		}
		c.replaceAliasGroupsLocked(g.AuthID, g.ExpiresAt, aliases, binding, g.CrossAccount, previous...)
	}
}

func validSessionStateIDs(values []string, allowEmpty bool) bool {
	for _, value := range values {
		if (value == "" && !allowEmpty) || len(value) > 8192 {
			return false
		}
	}
	return true
}
