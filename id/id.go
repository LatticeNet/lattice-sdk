// Package id provides the single canonical identifier, slug, label, and graph
// entity grammar shared by lattice-server, lattice-node-agent, and plugins.
//
// In Lattice v3 every server-minted primary key follows the immutable prefixed
// base32 shape (<prefix>_<16 lowercase base32 chars>), while human-facing names
// live in DisplayName and DNS/URL-safe short handles live in Slug. Legacy
// grandfathered node IDs are validated by ValidNodeID so graph projection,
// SSH Guard, NetGuard, and enrollment never disagree on what constitutes a
// legal identifier.
package id

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Standard resource prefixes across the sovereign control plane.
const (
	PrefixNode            = "node"
	PrefixGroup           = "grp"
	PrefixSecurityGroup   = "sg"
	PrefixNetwork         = "net"
	PrefixPortForward     = "pf"
	PrefixRoute           = "rt"
	PrefixWorkload        = "wl"
	PrefixDatabase        = "db"
	PrefixCloudAsset      = "ast"
	PrefixChangeSet       = "chg"
	PrefixSecret          = "sec"
	PrefixCorrelation     = "corr"
	PrefixEnrollmentToken = "enr"
	PrefixRenewalReceipt  = "rcpt"
	PrefixExpiryItem      = "exp"
	PrefixMaintenance     = "mnt"
)

const (
	MaxDisplayNameRunes = 128
	MaxSlugBytes        = 63
	MaxLabelKeyBytes    = 63
	MaxLabelValBytes    = 256
	MaxLabelsPerObject  = 32
	MaxEntityIDBytes    = 192
)

var (
	prefixRe      = regexp.MustCompile(`^[a-z][a-z0-9]{1,7}$`)
	canonicalIDRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,7}_[a-z2-7]{16}$`)
	// legacySafeNodeIDRe admits canonical node_<base32> IDs and clean DNS/slug
	// grandfathered IDs (e.g. "dmit-1", "gomami-hkg"), while rejecting brackets,
	// slashes, spaces, leading underscores, or control characters that broke
	// graph.db, sshguard, or composite store keys.
	legacySafeNodeIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	slugRe             = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	labelKeyRe         = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,62}$`)
	graphIdentRe       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,191}$`)
)

// New mints a cryptographically random prefixed identifier (<prefix>_<16 lower base32>).
func New(prefix string) string {
	prefix = strings.TrimSpace(strings.ToLower(prefix))
	if !prefixRe.MatchString(prefix) {
		prefix = "id"
	}
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		return prefix + "_" + strings.ReplaceAll(time.Now().UTC().Format("20060102150405.000000000"), ".", "")
	}
	token := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
	return prefix + "_" + token
}

// IsCanonical reports whether value is a server-minted prefixed base32 ID.
// If wantPrefix is non-empty, the prefix must also match wantPrefix.
func IsCanonical(value, wantPrefix string) bool {
	if !canonicalIDRe.MatchString(value) {
		return false
	}
	if wantPrefix == "" {
		return true
	}
	p, _, ok := strings.Cut(value, "_")
	return ok && p == wantPrefix
}

// ValidNodeID reports whether value is safe across every Lattice subsystem
// (state store, composite bbolt keys, graph.db, sshguard, netguard).
func ValidNodeID(value string) bool {
	if value == "" || strings.HasPrefix(value, "_") || strings.Contains(value, "/") {
		return false
	}
	return legacySafeNodeIDRe.MatchString(value)
}

// ValidSlug reports whether slug is a valid lowercase DNS-safe short handle.
func ValidSlug(slug string) bool {
	return len(slug) > 0 && len(slug) <= MaxSlugBytes && slugRe.MatchString(slug)
}

// NormalizeSlug converts an arbitrary name or legacy ID (such as
// "[openjobs-curvtrail]-xz-can-nat") into a clean DNS-safe slug
// ("openjobs-curvtrail-xz-can-nat").
func NormalizeSlug(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	b.Grow(len(raw))
	lastDash := false
	for _, r := range raw {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		default:
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > MaxSlugBytes {
		out = strings.TrimRight(out[:MaxSlugBytes], "-")
	}
	return out
}

// ValidateDisplayName validates a mutable human-facing display title.
func ValidateDisplayName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return fmt.Errorf("display_name must not be empty")
	}
	if utf8.RuneCountInString(trimmed) > MaxDisplayNameRunes {
		return fmt.Errorf("display_name exceeds %d characters", MaxDisplayNameRunes)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("display_name contains control characters")
		}
	}
	return nil
}

// ValidateLabels enforces key/value syntax and count bounds on structured labels.
func ValidateLabels(labels map[string]string) error {
	if len(labels) > MaxLabelsPerObject {
		return fmt.Errorf("labels exceed maximum of %d entries", MaxLabelsPerObject)
	}
	for k, v := range labels {
		if !labelKeyRe.MatchString(k) {
			return fmt.Errorf("invalid label key %q", k)
		}
		if len(v) > MaxLabelValBytes || !utf8.ValidString(v) {
			return fmt.Errorf("invalid label value for %q", k)
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("label %q contains control characters", k)
			}
		}
	}
	return nil
}

// ValidGraphEntityID reports whether value satisfies the universal fact-graph
// entity ID grammar.
func ValidGraphEntityID(value string) bool {
	return len(value) > 0 && len(value) <= MaxEntityIDBytes && graphIdentRe.MatchString(value)
}
