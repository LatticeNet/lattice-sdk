package model

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestAgentWithheldAtOnlyGrowsWithTheLevel(t *testing.T) {
	observe, private := AgentWithheldAt(AgentLevelObserve), AgentWithheldAt(AgentLevelPrivate)
	if len(AgentWithheldAt(AgentLevelOpen)) != 0 || len(AgentWithheldAt("")) != 0 {
		t.Fatal("an open node withholds something")
	}
	for _, list := range [][]string{observe, private} {
		if !slices.IsSorted(list) || len(slices.Compact(slices.Clone(list))) != len(list) {
			t.Fatalf("list is not sorted and unique: %v", list)
		}
	}
	for _, item := range observe {
		if !slices.Contains(private, item) {
			t.Fatalf("private does not withhold %q, observe does", item)
		}
	}
	for _, reported := range []string{AgentWithheldMetrics, AgentWithheldServices, AgentWithheldAddresses, AgentWithheldLogins, AgentWithheldConfig, AgentWithheldMonitors} {
		if slices.Contains(observe, reported) {
			t.Fatalf("observe withholds %q", reported)
		}
		if !slices.Contains(private, reported) {
			t.Fatalf("private does not withhold %q", reported)
		}
	}
}

func TestValidAgentLevel(t *testing.T) {
	for level, want := range map[string]bool{"open": true, "observe": true, "private": true, "": false, "Private": false, "signed": false} {
		if got := ValidAgentLevel(level); got != want {
			t.Errorf("ValidAgentLevel(%q) = %v", level, got)
		}
	}
}

// An agent older than levels sends no level keys, and a server older than
// levels has no fields for them: both directions must decode.
func TestAgentLevelReportIsAdditive(t *testing.T) {
	type oldHello struct {
		Version string `json:"version"`
	}
	type newHello struct {
		oldHello
		AgentLevelReport
	}
	var fromOld newHello
	if err := json.Unmarshal([]byte(`{"version":"0.3.10"}`), &fromOld); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromOld.AgentLevelReport, AgentLevelReport{}) {
		t.Fatalf("a hello without level keys decoded to %+v", fromOld.AgentLevelReport)
	}
	raw, err := json.Marshal(newHello{oldHello{Version: "0.4.0"}, AgentLevelReport{Level: AgentLevelObserve, Withheld: []string{AgentWithheldTasks}, Frozen: true}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"version":"0.4.0","level":"observe","withheld":["tasks"],"frozen":true}`; string(raw) != want {
		t.Fatalf("hello = %s, want %s", raw, want)
	}
	var onOld oldHello
	if err := json.Unmarshal(raw, &onOld); err != nil || onOld.Version != "0.4.0" {
		t.Fatalf("a server without the fields read %+v, %v", onOld, err)
	}
}

func TestNodeAgentLevelFieldsAreOmittedUntilReported(t *testing.T) {
	raw, err := json.Marshal(Node{ID: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"agent_level", "agent_withheld", "agent_frozen"} {
		if strings.Contains(string(raw), field) {
			t.Fatalf("unset %s reached the wire: %s", field, raw)
		}
	}
	in := Node{ID: "n1", AgentLevel: AgentLevelPrivate, AgentWithheld: AgentWithheldAt(AgentLevelPrivate), AgentFrozen: true}
	if raw, err = json.Marshal(in); err != nil {
		t.Fatal(err)
	}
	var back Node
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.AgentLevel != in.AgentLevel || !slices.Equal(back.AgentWithheld, in.AgentWithheld) || !back.AgentFrozen {
		t.Fatalf("level fields did not round trip: %+v", back)
	}
}

func TestProtoCarriesAgentLevel(t *testing.T) {
	root := filepath.Join("..", "proto", "lattice", "v1")
	for _, tc := range []struct {
		file, message string
		fields        []string
	}{
		{"agent.proto", "AgentHelloRequest", []string{"string level = 4;", "repeated string withheld = 5;", "bool frozen = 6;"}},
		{"agent.proto", "ReportMetricsRequest", []string{"string level = 6;", "repeated string withheld = 7;", "bool frozen = 8;"}},
		{"common.proto", "NodeView", []string{"string agent_level = 29;", "repeated string agent_withheld = 30;", "bool agent_frozen = 31;"}},
	} {
		data, err := os.ReadFile(filepath.Join(root, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		body := messageBody(t, string(data), tc.message)
		for _, field := range tc.fields {
			if !strings.Contains(body, field) {
				t.Errorf("%s missing field %s", tc.message, field)
			}
		}
	}
}
