package id

import "testing"

func TestNewAndIsCanonical(t *testing.T) {
	got := New(PrefixNode)
	if !IsCanonical(got, PrefixNode) {
		t.Fatalf("expected canonical node id, got %q", got)
	}
	if IsCanonical(got, PrefixGroup) {
		t.Fatalf("expected prefix mismatch to fail for %q", got)
	}
	if got2 := New(PrefixNode); got == got2 {
		t.Fatalf("expected unique random ids, got duplicate %q", got)
	}
}

func TestValidNodeIDRejectsBracketsAndSlashes(t *testing.T) {
	valid := []string{
		New(PrefixNode),
		"door-1",
		"gate-hkg",
		"aws-ec2-lattice-cp-",
		"node_sampleb2sampleb2",
	}
	for _, v := range valid {
		if !ValidNodeID(v) {
			t.Errorf("expected ValidNodeID(%q) = true", v)
		}
	}
	invalid := []string{
		"",
		"_reserved",
		"[workshop-courier]-wk-can-nat",
		"node/with/slash",
		"node with space",
		"node\nnewline",
	}
	for _, v := range invalid {
		if ValidNodeID(v) {
			t.Errorf("expected ValidNodeID(%q) = false", v)
		}
	}
}

func TestNormalizeSlugAndValidSlug(t *testing.T) {
	cases := map[string]string{
		"[workshop-courier]-wk-can-nat": "workshop-courier-wk-can-nat",
		"  [team-a]-DOOR-lb-two  ":      "team-a-door-lb-two",
		"aws-ec2-lattice-cp-":           "aws-ec2-lattice-cp",
	}
	for in, want := range cases {
		got := NormalizeSlug(in)
		if got != want {
			t.Fatalf("NormalizeSlug(%q) = %q, want %q", in, got, want)
		}
		if !ValidSlug(got) {
			t.Fatalf("expected normalized slug %q to be valid", got)
		}
	}
}

func TestValidateLabelsAndDisplayName(t *testing.T) {
	if err := ValidateDisplayName("[Courier] 多伦多 Bell 家宽"); err != nil {
		t.Fatalf("unexpected display name error: %v", err)
	}
	if err := ValidateDisplayName("bad\x00name"); err == nil {
		t.Fatal("expected control character error")
	}
	if err := ValidateLabels(map[string]string{
		"owner":    "team-a",
		"tier":     "pillar-ingress",
		"isp/type": "residential",
	}); err != nil {
		t.Fatalf("unexpected label error: %v", err)
	}
	if err := ValidateLabels(map[string]string{"[bad]": "v"}); err == nil {
		t.Fatal("expected invalid label key error")
	}
}
