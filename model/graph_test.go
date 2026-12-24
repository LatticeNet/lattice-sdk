package model

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFactBatchJSONRoundTrip(t *testing.T) {
	at := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	in := FactBatch{
		NodeID:     "node-hk",
		Collector:  "sockmem",
		Schema:     GraphSchemaV1,
		Hash:       "deadbeef",
		ObservedAt: at,
		TTLSec:     180,
		Entities: []GraphEntity{
			{
				ID:     "listener:node-hk/udp/37443",
				Kind:   "listener",
				Name:   "sing-box :37443",
				Scope:  "team-b",
				Labels: map[string]string{"proto": "udp", "proc": "sing-box"},
			},
		},
		Edges: []GraphEdge{
			{
				From: "listener:node-hk/udp/37443",
				To:   "node:node-hk",
				Rel:  "runs_on",
			},
		},
		Facts: []GraphFact{
			{
				Entity: "listener:node-hk/udp/37443",
				Key:    "socket.skmem",
				Value:  json.RawMessage(`{"rb":16777216,"tb":16777216,"drops":0}`),
				TTLSec: 180,
			},
		},
	}

	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out FactBatch
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.NodeID != in.NodeID || out.Collector != in.Collector || out.Hash != in.Hash || !out.ObservedAt.Equal(at) {
		t.Fatalf("header mismatch: %+v", out)
	}
	if len(out.Entities) != 1 || len(out.Edges) != 1 || len(out.Facts) != 1 {
		t.Fatalf("counts mismatch: %+v", out)
	}
	if out.Entities[0].ID != in.Entities[0].ID || out.Edges[0].Rel != "runs_on" || out.Facts[0].Key != "socket.skmem" {
		t.Fatalf("payload mismatch: %+v", out)
	}
}
