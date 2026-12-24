// Package model holds shared wire types.
//
// This file defines the generic fact-graph envelope shared by lattice-node-agent
// and lattice-server (Design 34). Domain-specific asset kinds never add Go
// structs here; they register schemas against these primitives.
package model

import (
	"encoding/json"
	"time"
)

// GraphSchemaV1 identifies the v1 fact-graph batch wire contract.
const GraphSchemaV1 = "lattice.facts.v1"

// GraphEntity is any observed or declared asset in the fleet (node, service,
// tls cert, domain, cloud token reference, proxy line, user, share, etc.).
// Core never switches on Kind.
type GraphEntity struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"`
	Name     string            `json:"name,omitempty"`
	Scope    string            `json:"scope,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	Declared json.RawMessage   `json:"declared,omitempty"`
}

// GraphEdge is a directed typed relation between two entities.
// Relations come from the closed vocabulary enforced by the graph store.
type GraphEdge struct {
	From  string            `json:"from"`
	To    string            `json:"to"`
	Rel   string            `json:"rel"`
	Seq   int               `json:"seq,omitempty"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// GraphFact is a single key-value observation or declaration on an entity.
// TTLSec controls staleness: once observed_at + ttl_sec passes, readers treat
// the fact as unknown rather than silently showing last-known-good state.
type GraphFact struct {
	Entity string          `json:"entity"`
	Key    string          `json:"key"`
	Value  json.RawMessage `json:"value"`
	TTLSec int             `json:"ttl_sec,omitempty"`
}

// FactBatch is the unit of low-intrusion observation sent from an agent
// collector to POST /api/agent/facts. When Hash matches the server's last
// accepted hash for (node, collector), the agent may send a hash-only batch
// (HashOnly=true, empty slices) to refresh TTLs without re-uploading payloads.
type FactBatch struct {
	NodeID        string        `json:"node_id"`
	Collector     string        `json:"collector"`
	Schema        string        `json:"schema"`
	Hash          string        `json:"hash"`
	HashOnly      bool          `json:"hash_only,omitempty"`
	CorrelationID string        `json:"correlation_id,omitempty"`
	ObservedAt    time.Time     `json:"observed_at,omitzero"`
	SentAt        time.Time     `json:"sent_at,omitzero"` // ObservedAt plus the monotonic time spent queued.
	TTLSec        int           `json:"ttl_sec,omitempty"`
	Entities      []GraphEntity `json:"entities,omitempty"`
	Edges         []GraphEdge   `json:"edges,omitempty"`
	Facts         []GraphFact   `json:"facts,omitempty"`
}

// FactBatchAck is returned by POST /api/agent/facts. StoredHash echoes the
// server's active hash for (node, collector) so a restarted agent can detect
// whether the server needs a full resend.
type FactBatchAck struct {
	OK          bool   `json:"ok"`
	Skipped     bool   `json:"skipped,omitempty"`
	NeedsFull   bool   `json:"needs_full,omitempty"`
	StoredHash  string `json:"stored_hash,omitempty"`
	EntityCount int    `json:"entity_count,omitempty"`
	EdgeCount   int    `json:"edge_count,omitempty"`
	FactCount   int    `json:"fact_count,omitempty"`
}
