package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
)

// makeSID builds a binary objectSid for the well-known domain SID used in the
// repository's sample output (S-1-5-21-1267327980-1800640824-2189074639-<rid>),
// so we can round-trip it back to a string through parseSID.
func makeSID(rid uint32) []byte {
	subs := []uint32{21, 1267327980, 1800640824, 2189074639, rid}
	b := make([]byte, 8+len(subs)*4)
	b[0] = 1                 // revision
	b[1] = byte(len(subs))   // sub-authority count
	b[7] = 5                 // identifier authority = 5 (NT Authority), big-endian
	for i, s := range subs { // sub-authorities, little-endian
		binary.LittleEndian.PutUint32(b[8+i*4:], s)
	}
	return b
}

func TestParseSID(t *testing.T) {
	got, err := parseSID(makeSID(1110))
	if err != nil {
		t.Fatalf("parseSID: %v", err)
	}
	want := "S-1-5-21-1267327980-1800640824-2189074639-1110"
	if got != want {
		t.Fatalf("parseSID = %q, want %q", got, want)
	}
}

func TestParseSIDErrors(t *testing.T) {
	if _, err := parseSID([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short SID")
	}
	// Claims 5 sub-authorities but only carries data for one.
	if _, err := parseSID([]byte{1, 5, 0, 0, 0, 0, 0, 5, 1, 2, 3, 4}); err == nil {
		t.Fatal("expected error for truncated SID")
	}
}

// TestBuildEdges exercises the cache-first/lookup-fallback logic that mirrors
// the PowerShell collector: managers present in the result set are resolved from
// cache, others trigger a lookup whose result is cached.
func TestBuildEdges(t *testing.T) {
	sid := func(rid uint32) string {
		s, _ := parseSID(makeSID(rid))
		return s
	}

	records := []userRecord{
		{DN: "CN=robb,DC=x", SID: sid(1110), ManagerDN: "CN=eddard,DC=x"},  // manager in set
		{DN: "CN=sansa,DC=x", SID: sid(1113), ManagerDN: "CN=eddard,DC=x"}, // manager in set
		{DN: "CN=eddard,DC=x", SID: sid(1111), ManagerDN: "CN=ext,DC=x"},   // manager via lookup
	}

	lookups := 0
	lookup := func(dn string) (string, error) {
		lookups++
		if dn == "CN=ext,DC=x" {
			return sid(9999), nil
		}
		return "", fmt.Errorf("unexpected lookup for %s", dn)
	}

	edges := buildEdges(records, lookup, func(string, ...any) {})

	if len(edges) != 3 {
		t.Fatalf("got %d edges, want 3", len(edges))
	}
	if lookups != 1 {
		t.Fatalf("got %d lookups, want 1 (cache should cover in-set managers)", lookups)
	}
	// First edge: eddard (1111) ManagerOf robb (1110).
	e := edges[0]
	if e.Kind != "ManagerOf" || e.Start.Value != sid(1111) || e.End.Value != sid(1110) {
		t.Fatalf("edge[0] = %+v", e)
	}
	if e.Start.MatchBy != "id" || e.End.MatchBy != "id" {
		t.Fatalf("edge[0] match_by not id: %+v", e)
	}
}

// TestBuildEdgesLookupFailureSkips ensures an unresolvable manager drops the
// edge rather than aborting the run.
func TestBuildEdgesLookupFailureSkips(t *testing.T) {
	records := []userRecord{
		{DN: "CN=a,DC=x", SID: "S-1-1", ManagerDN: "CN=missing,DC=x"},
	}
	edges := buildEdges(records, func(string) (string, error) {
		return "", fmt.Errorf("not found")
	}, func(string, ...any) {})
	if len(edges) != 0 {
		t.Fatalf("got %d edges, want 0 when lookup fails", len(edges))
	}
}

func TestSplitDomainUser(t *testing.T) {
	cases := []struct {
		username, domain  string
		wantDom, wantUser string
	}{
		{`CORP\alice`, "", "CORP", "alice"},
		{`CORP\alice`, "OTHER", "OTHER", "alice"}, // explicit domain wins
		{"alice@corp.net", "", "corp.net", "alice"},
		{"alice@corp.net", "CORP", "CORP", "alice"},
		{"alice", "CORP", "CORP", "alice"},
		{"alice", "", "", "alice"},
	}
	for _, c := range cases {
		dom, user := splitDomainUser(c.username, c.domain)
		if dom != c.wantDom || user != c.wantUser {
			t.Errorf("splitDomainUser(%q,%q) = (%q,%q), want (%q,%q)",
				c.username, c.domain, dom, user, c.wantDom, c.wantUser)
		}
	}
}

// TestGraphJSONShape verifies the marshaled document matches the OpenGraph shape
// produced by the PowerShell collector: a metadata.source_kind, a graph with an
// empty (non-null) nodes array, and edges with start/end/kind.
func TestGraphJSONShape(t *testing.T) {
	graph := buildGraph([]Edge{
		newManagerEdge("S-1-5-21-1", "S-1-5-21-2"),
	})
	data, err := json.Marshal(graph)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	meta := generic["metadata"].(map[string]any)
	if meta["source_kind"] != "ManagerOf" {
		t.Fatalf("source_kind = %v", meta["source_kind"])
	}

	g := generic["graph"].(map[string]any)
	nodes, ok := g["nodes"].([]any)
	if !ok {
		t.Fatalf("nodes is not an array (must not be null): %T", g["nodes"])
	}
	if len(nodes) != 0 {
		t.Fatalf("nodes should be empty, got %d", len(nodes))
	}

	edges := g["edges"].([]any)
	if len(edges) != 1 {
		t.Fatalf("got %d edges, want 1", len(edges))
	}
	edge := edges[0].(map[string]any)
	start := edge["start"].(map[string]any)
	end := edge["end"].(map[string]any)
	if edge["kind"] != "ManagerOf" ||
		start["value"] != "S-1-5-21-1" || start["match_by"] != "id" ||
		end["value"] != "S-1-5-21-2" || end["match_by"] != "id" {
		t.Fatalf("edge shape mismatch: %s", data)
	}
}
