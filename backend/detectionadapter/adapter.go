package detectionadapter

import (
	"github.com/sentinel-edr/backend/api"
	detection "github.com/sentinel-edr/contracts/detection"
)

type Detector struct {
	engine detection.Engine
}

func New(ruleDirectory string) (*Detector, error) {
	rules, err := detection.LoadRules(ruleDirectory)
	if err != nil {
		return nil, err
	}
	return &Detector{engine: detection.NewEngine(rules)}, nil
}

func (detector *Detector) Evaluate(event api.Event) []api.DetectionMatch {
	normalized := detection.Event{
		SchemaVersion: event.SchemaVersion,
		EventID:       event.ID,
		EventType:     event.EventType,
		Timestamp:     event.Timestamp.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
		TenantID:      event.TenantID,
		HostID:        event.HostID,
		Source:        event.Source,
		Raw:           event.Raw,
		Process: detection.Process{
			EntityID:    event.Process.EntityID,
			PID:         event.Process.PID,
			Name:        event.Process.Name,
			Path:        event.Process.Path,
			CommandLine: event.Process.CommandLine,
		},
	}
	if event.Parent != nil {
		normalized.Parent = detection.Process{
			EntityID:    event.Parent.EntityID,
			PID:         event.Parent.PID,
			Name:        event.Parent.Name,
			Path:        event.Parent.Path,
			CommandLine: event.Parent.CommandLine,
		}
	}
	if event.User != nil {
		normalized.User = detection.User{Name: event.User.Name}
	}

	detections := detector.engine.Evaluate([]detection.Event{normalized})
	matches := make([]api.DetectionMatch, 0, len(detections))
	for _, result := range detections {
		matches = append(matches, api.DetectionMatch{
			RuleID:            result.RuleID,
			RuleName:          result.RuleName,
			Severity:          result.Severity,
			MatchedConditions: append([]string(nil), result.MatchedConditions...),
		})
	}
	return matches
}
