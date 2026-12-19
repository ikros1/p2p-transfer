package main

import (
	"fmt"
	"time"
)

// speedMeter computes the average rate for the current job from its first
// observed progress. The agent reports completed 10 MiB chunks, so sampling
// over a short window produces large spikes; a job-wide average is stable.
type speedMeter struct {
	jobID     string
	baseBytes int64
	since     time.Time
	bps       float64
}

func (m *speedMeter) reset() {
	*m = speedMeter{}
}

func (m *speedMeter) update(jobID string, bytes int64, now time.Time) {
	if jobID == "" {
		return
	}
	if jobID != m.jobID {
		m.jobID = jobID
		m.baseBytes = bytes
		m.since = now
		m.bps = 0
		return
	}
	elapsed := now.Sub(m.since).Seconds()
	if elapsed <= 0 || bytes < m.baseBytes {
		return
	}
	m.bps = float64(bytes-m.baseBytes) / elapsed
}

// formatSpeed uses decimal units, matching network-speed conventions.
func formatSpeed(bytesPerSec float64) string {
	if bytesPerSec < 1000 {
		return fmt.Sprintf("%.0f B/s", bytesPerSec)
	}
	units := []string{"KB/s", "MB/s", "GB/s", "TB/s"}
	value := bytesPerSec
	unit := -1
	for value >= 1000 && unit < len(units)-1 {
		value /= 1000
		unit++
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func formatMbps(bytesPerSec float64) string {
	mbps := bytesPerSec * 8 / 1_000_000
	if mbps >= 100 {
		return fmt.Sprintf("%.0f Mbps", mbps)
	}
	return fmt.Sprintf("%.1f Mbps", mbps)
}
