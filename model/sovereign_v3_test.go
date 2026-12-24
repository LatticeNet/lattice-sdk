package model

import (
	"encoding/json"
	"testing"
	"time"
)

func TestNodeEffectiveDisplayNameAndLifecycle(t *testing.T) {
	n := Node{ID: "node_2222222222222222", Name: "legacy-name"}
	if got := n.EffectiveDisplayName(); got != "legacy-name" {
		t.Fatalf("expected legacy-name, got %q", got)
	}
	n.DisplayName = "[team-a] 洛杉矶主力入口"
	if got := n.EffectiveDisplayName(); got != "[team-a] 洛杉矶主力入口" {
		t.Fatalf("expected display_name to win, got %q", got)
	}
	if got := n.EffectiveLifecycle(); got != NodeLifecycleActive {
		t.Fatalf("expected active lifecycle, got %q", got)
	}
	n.Disabled = true
	if got := n.EffectiveLifecycle(); got != NodeLifecycleCordoned {
		t.Fatalf("expected disabled node to read as cordoned, got %q", got)
	}
	n.Lifecycle = NodeLifecycleDraining
	if got := n.EffectiveLifecycle(); got != NodeLifecycleDraining {
		t.Fatalf("expected explicit lifecycle to win, got %q", got)
	}
}

func TestNormalizeCurrencyRepairsCHY(t *testing.T) {
	if got := NormalizeCurrency(" chy "); got != "CNY" {
		t.Fatalf("expected CNY, got %q", got)
	}
	if got := NormalizeCurrency("usd"); got != "USD" {
		t.Fatalf("expected USD, got %q", got)
	}
}

func TestV3ZeroValueOmitZeroBackwardsCompatibility(t *testing.T) {
	tok := Token{
		ID:        "tok_1",
		Name:      "ops",
		TokenHash: "hash",
		ActorID:   "usr_1",
		CreatedAt: time.Unix(1700000000, 0).UTC(),
	}
	raw, err := json.Marshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{"tier", "expires_at", "last_used_at", "revoked_at"} {
		if _, ok := m[absent]; ok {
			t.Fatalf("expected zero %s to be omitted from JSON, got %v", absent, m[absent])
		}
	}
}
