package api

import (
	"cmp"
	"slices"
)

const (
	maxAncestors       = 16
	maxDescendantDepth = 8
	maxDescendants     = 200

	roleEvidence   = "evidence"
	roleAncestor   = "ancestor"
	roleDescendant = "descendant"
)

type TimelineEvent struct {
	Event
	Role string `json:"role"`
}

type ProcessNode struct {
	Process  Process        `json:"process"`
	Role     string         `json:"role"`
	Observed bool           `json:"observed"`
	EventID  string         `json:"event_id,omitempty"`
	Children []*ProcessNode `json:"children"`
}

type InvestigationScope struct {
	MaxAncestors       int  `json:"max_ancestors"`
	MaxDescendantDepth int  `json:"max_descendant_depth"`
	MaxDescendants     int  `json:"max_descendants"`
	Truncated          bool `json:"truncated"`
}

type lineage struct {
	events    map[string]Event
	processes map[string]Process
	parents   map[string]string
	children  map[string][]string
}

func compareEvents(a, b Event) int {
	return cmp.Or(a.Timestamp.Compare(b.Timestamp), cmp.Compare(a.ID, b.ID))
}

func compareProcesses(a, b Process) int {
	return cmp.Or(cmp.Compare(a.StartTimeUnixMS, b.StartTimeUnixMS), cmp.Compare(a.EntityID, b.EntityID))
}

func newLineage(events []Event, evidence map[string]bool) lineage {
	ordered := slices.Clone(events)
	slices.SortFunc(ordered, func(a, b Event) int {
		if evidence[a.ID] != evidence[b.ID] {
			if evidence[a.ID] {
				return -1
			}
			return 1
		}
		return compareEvents(a, b)
	})
	result := lineage{events: map[string]Event{}, processes: map[string]Process{}, parents: map[string]string{}, children: map[string][]string{}}
	for _, event := range ordered {
		id := event.Process.EntityID
		if id == "" {
			continue
		}
		if _, seen := result.events[id]; !seen {
			result.events[id] = event
			result.processes[id] = event.Process
		}
	}
	for _, event := range ordered {
		id := event.Process.EntityID
		if id == "" || event.Parent == nil || event.Parent.EntityID == "" || event.Parent.EntityID == id {
			continue
		}
		parentID := event.Parent.EntityID
		if _, known := result.processes[parentID]; !known {
			result.processes[parentID] = *event.Parent
		}
		if _, linked := result.parents[id]; !linked {
			result.parents[id] = parentID
			result.children[parentID] = append(result.children[parentID], id)
		}
	}
	for _, children := range result.children {
		slices.SortFunc(children, func(a, b string) int {
			return compareProcesses(result.processes[a], result.processes[b])
		})
	}
	return result
}

type contextTree struct {
	lineage   lineage
	roles     map[string]string
	parents   map[string]string
	truncated bool
}

func (tree *contextTree) link(child, parent string) bool {
	if existing, linked := tree.parents[child]; linked {
		return existing == parent
	}
	for current, exists := parent, true; exists; current, exists = tree.parents[current] {
		if current == child {
			return false
		}
	}
	tree.parents[child] = parent
	return true
}

func (tree *contextTree) addAncestors(entity string) {
	for range maxAncestors {
		parent, known := tree.lineage.parents[entity]
		if !known || !tree.link(entity, parent) {
			return
		}
		if tree.roles[parent] == "" {
			tree.roles[parent] = roleAncestor
		}
		entity = parent
	}
	if _, more := tree.lineage.parents[entity]; more {
		tree.truncated = true
	}
}

func (tree *contextTree) addDescendants(evidence []string) {
	level, added := evidence, 0
	for depth := 0; len(level) > 0; depth++ {
		var next []string
		for _, parent := range level {
			for _, child := range tree.lineage.children[parent] {
				if tree.roles[child] != "" {
					continue
				}
				if depth == maxDescendantDepth || added == maxDescendants {
					tree.truncated = true
					return
				}
				if tree.link(child, parent) {
					tree.roles[child] = roleDescendant
					next = append(next, child)
					added++
				}
			}
		}
		level = next
	}
}

func (tree *contextTree) depth(entity string) int {
	depth := 0
	for parent, linked := tree.parents[entity]; linked; parent, linked = tree.parents[parent] {
		depth++
	}
	return depth
}

func (tree *contextTree) nodes() []*ProcessNode {
	entities := make([]string, 0, len(tree.roles))
	nodes := make(map[string]*ProcessNode, len(tree.roles))
	for entity, role := range tree.roles {
		event, observed := tree.lineage.events[entity]
		entities = append(entities, entity)
		nodes[entity] = &ProcessNode{Process: tree.lineage.processes[entity], Role: role, Observed: observed, EventID: event.ID, Children: []*ProcessNode{}}
	}
	slices.SortFunc(entities, func(a, b string) int {
		return compareProcesses(tree.lineage.processes[a], tree.lineage.processes[b])
	})
	roots := []*ProcessNode{}
	for _, entity := range entities {
		if parent, linked := tree.parents[entity]; linked {
			nodes[parent].Children = append(nodes[parent].Children, nodes[entity])
		} else {
			roots = append(roots, nodes[entity])
		}
	}
	return roots
}

func buildInvestigationContext(events []Event, evidenceEventIDs []string) ([]TimelineEvent, []*ProcessNode, InvestigationScope) {
	isEvidence := make(map[string]bool, len(evidenceEventIDs))
	for _, id := range evidenceEventIDs {
		isEvidence[id] = true
	}
	tree := contextTree{lineage: newLineage(events, isEvidence), roles: map[string]string{}, parents: map[string]string{}}
	timeline := []TimelineEvent{}
	for _, event := range events {
		if isEvidence[event.ID] {
			timeline = append(timeline, TimelineEvent{Event: event, Role: roleEvidence})
		}
	}
	slices.SortFunc(timeline, func(a, b TimelineEvent) int { return compareEvents(a.Event, b.Event) })
	var evidence []string
	for _, event := range timeline {
		entity := event.Process.EntityID
		if entity != "" && tree.roles[entity] == "" {
			tree.roles[entity] = roleEvidence
			evidence = append(evidence, entity)
		}
	}
	for _, entity := range evidence {
		tree.addAncestors(entity)
	}
	tree.addDescendants(evidence)

	for entity, role := range tree.roles {
		if event, observed := tree.lineage.events[entity]; observed && role != roleEvidence {
			timeline = append(timeline, TimelineEvent{Event: event, Role: role})
		}
	}
	slices.SortFunc(timeline, func(a, b TimelineEvent) int {
		return cmp.Or(
			a.Timestamp.Compare(b.Timestamp),
			cmp.Compare(tree.depth(a.Process.EntityID), tree.depth(b.Process.EntityID)),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return timeline, tree.nodes(), InvestigationScope{
		MaxAncestors: maxAncestors, MaxDescendantDepth: maxDescendantDepth, MaxDescendants: maxDescendants, Truncated: tree.truncated,
	}
}
