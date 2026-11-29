package monitoring

import (
	"errors"
	"testing"
	"time"
)

func TestRuntimeStateKeepsBoundedAppendOutcomes(t *testing.T) {
	state := NewRuntimeState()
	state.RecordAppend(20*time.Millisecond, nil)
	state.RecordAppend(30*time.Millisecond, errors.New("write failed"))
	snapshot := state.Snapshot(time.Now().UTC())
	if snapshot.Append.Total != 2 || snapshot.Append.Failures != 1 || snapshot.Append.LatencyTotal != 50*time.Millisecond || snapshot.Append.Window != 5*time.Minute {
		t.Fatalf("snapshot=%+v", snapshot)
	}
}
