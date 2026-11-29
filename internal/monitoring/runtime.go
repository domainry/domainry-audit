package monitoring

import (
	"sync"
	"time"

	"github.com/domainry/domainry-audit/internal/monitoringmodel"
)

type appendBucket struct {
	minute       int64
	total        int64
	failures     int64
	latencyNanos int64
}

// RuntimeState records the actual synchronous Audit append boundary. It uses
// bounded minute buckets and never records workspace, actor, event, or payload
// dimensions.
type RuntimeState struct {
	mu      sync.Mutex
	buckets [6]appendBucket
}

func NewRuntimeState() *RuntimeState { return &RuntimeState{} }

func (state *RuntimeState) RecordAppend(duration time.Duration, err error) {
	if state == nil {
		return
	}
	now := time.Now().UTC()
	minute := now.Unix() / 60
	index := int(minute % int64(len(state.buckets)))
	state.mu.Lock()
	bucket := &state.buckets[index]
	if bucket.minute != minute {
		*bucket = appendBucket{minute: minute}
	}
	bucket.total++
	bucket.latencyNanos += duration.Nanoseconds()
	if err != nil {
		bucket.failures++
	}
	state.mu.Unlock()
}

func (state *RuntimeState) Snapshot(now time.Time) monitoringmodel.RuntimeSnapshot {
	if state == nil {
		return monitoringmodel.RuntimeSnapshot{}
	}
	cutoffMinute := now.UTC().Add(-monitoringmodel.ObservationWindow).Unix() / 60
	state.mu.Lock()
	defer state.mu.Unlock()
	out := monitoringmodel.RuntimeSnapshot{Append: monitoringmodel.AppendSnapshot{Window: monitoringmodel.ObservationWindow}}
	for _, bucket := range state.buckets {
		if bucket.minute < cutoffMinute {
			continue
		}
		out.Append.Total += bucket.total
		out.Append.Failures += bucket.failures
		out.Append.LatencyTotal += time.Duration(bucket.latencyNanos)
	}
	return out
}
