package main

import "encoding/json"

// sourceKind is the OpenGraph source_kind and edge kind emitted by this
// collector. It matches the PowerShell implementation so the output can be
// ingested by BloodHound interchangeably.
const sourceKind = "ManagerOf"

// MatchValue identifies a node in an OpenGraph edge. The collector matches
// nodes by their Active Directory SID, so MatchBy is always "id".
type MatchValue struct {
	Value   string `json:"value"`
	MatchBy string `json:"match_by"`
}

// Edge is a single directed OpenGraph relationship. For ManagerOf, Start is the
// manager and End is the subordinate.
type Edge struct {
	Start MatchValue `json:"start"`
	End   MatchValue `json:"end"`
	Kind  string     `json:"kind"`
}

// Graph holds the nodes and edges of an OpenGraph document. Nodes is always
// emitted (as an empty array when unused) to mirror the PowerShell output.
type Graph struct {
	Nodes []json.RawMessage `json:"nodes"`
	Edges []Edge            `json:"edges"`
}

// Metadata carries the OpenGraph source_kind context.
type Metadata struct {
	SourceKind string `json:"source_kind"`
}

// OpenGraph is the top-level document written to disk.
type OpenGraph struct {
	Metadata Metadata `json:"metadata"`
	Graph    Graph    `json:"graph"`
}

// newManagerEdge builds a ManagerOf edge from a manager SID to a subordinate
// SID, both matched by id.
func newManagerEdge(managerSID, userSID string) Edge {
	return Edge{
		Kind:  sourceKind,
		Start: MatchValue{Value: managerSID, MatchBy: "id"},
		End:   MatchValue{Value: userSID, MatchBy: "id"},
	}
}

// buildGraph wraps a set of edges in a complete OpenGraph document with an
// empty (non-null) nodes array.
func buildGraph(edges []Edge) OpenGraph {
	return OpenGraph{
		Metadata: Metadata{SourceKind: sourceKind},
		Graph: Graph{
			Nodes: []json.RawMessage{},
			Edges: edges,
		},
	}
}
