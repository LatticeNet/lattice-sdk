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
		"dmit-1",
		"gomami-hkg",
		"aws-ec2-lattice-cp-",
		"node_pk6zjl4rf6cpmzgz",
	}
	for _, v := range valid {
		if !ValidNodeID(v) {
			t.Errorf("expected ValidNodeID(%q) = true", v)
		}
	}
	invalid := []string{
		"",
		"_reserved",
		"[openjobs-curvtrail]-xz-can-nat",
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
		"[openjobs-curvtrail]-xz-can-nat": "openjobs-curvtrail-xz-can-nat",
		"  [cd]-DMIT-eb-wee  ":            "cd-dmit-eb-wee",
		"aws-ec2-lattice-cp-":             "aws-ec2-lattice-cp",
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
	if err := ValidateDisplayName("[CurvTrail] 多伦多 Bell 家宽"); err != nil {
		t.Fatalf("unexpected display name error: %v", err)
	}
	if err := ValidateDisplayName("bad\x00name"); err == nil {
		t.Fatal("expected control character error")
	}
	if err := ValidateLabels(map[string]string{
		"owner":    "cd",
		"tier":     "pillar-ingress",
		"isp/type": "residential",
	}); err != nil {
		t.Fatalf("unexpected label error: %v", err)
	}
	if err := ValidateLabels(map[string]string{"[bad]": "v"}); err == nil {
		t.Fatal("expected invalid label key error")
	}
}
