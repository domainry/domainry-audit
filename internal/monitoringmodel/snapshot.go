package monitoringmodel

import "time"

const ObservationWindow = 5 * time.Minute

type PersistenceSnapshot struct {
	ObservedAt   time.Time
	EventCount   int64
	EventBytes   int64
	OldestAt     time.Time
	RecentEvents int64
}

type AppendSnapshot struct {
	Window       time.Duration
	Total        int64
	Failures     int64
	LatencyTotal time.Duration
}

type RuntimeSnapshot struct {
	Append AppendSnapshot
}
