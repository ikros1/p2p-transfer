package main

import (
	"math"
	"testing"
	"time"
)

func TestSpeedMeterUsesJobAverage(t *testing.T) {
	base := time.Unix(1000, 0)
	var m speedMeter
	m.update("job-1", 0, base)

	m.update("job-1", 0, base.Add(200*time.Millisecond))
	if m.bps != 0 {
		t.Fatalf("speed before first chunk = %v, want 0", m.bps)
	}

	chunk := int64(10 << 20)
	m.update("job-1", chunk, base.Add(800*time.Millisecond))
	want := float64(chunk) / 0.8
	if math.Abs(m.bps-want) > 1 {
		t.Fatalf("speed after first chunk = %v, want %v", m.bps, want)
	}

	// A second poll with no new bytes must lower the average instead of
	// keeping the spike from the chunk-completion poll.
	m.update("job-1", chunk, base.Add(time.Second))
	want = float64(chunk)
	if math.Abs(m.bps-want) > 1 {
		t.Fatalf("speed after idle poll = %v, want %v", m.bps, want)
	}

	m.update("job-1", 2*chunk, base.Add(1800*time.Millisecond))
	want = float64(2*chunk) / 1.8
	if math.Abs(m.bps-want) > 1 {
		t.Fatalf("speed after second chunk = %v, want %v", m.bps, want)
	}
}

func TestSpeedMeterResetsForNewJob(t *testing.T) {
	base := time.Unix(2000, 0)
	var m speedMeter
	m.update("job-1", 1000, base)
	m.update("job-1", 2000, base.Add(time.Second))
	if m.bps <= 0 {
		t.Fatal("expected a positive speed")
	}

	m.update("job-2", 5000, base.Add(2*time.Second))
	if m.bps != 0 {
		t.Fatalf("new job speed = %v, want 0", m.bps)
	}
	m.update("job-2", 6000, base.Add(3*time.Second))
	if math.Abs(m.bps-1000) > 1 {
		t.Fatalf("new job speed = %v, want 1000", m.bps)
	}
}

func TestFormatSpeedAndMbps(t *testing.T) {
	if got := formatSpeed(6_100_000); got != "6.1 MB/s" {
		t.Fatalf("formatSpeed = %q", got)
	}
	if got := formatMbps(6_100_000); got != "48.8 Mbps" {
		t.Fatalf("formatMbps = %q", got)
	}
	if got := formatSpeed(500); got != "500 B/s" {
		t.Fatalf("formatSpeed small = %q", got)
	}
	if got := formatMbps(100_000_000); got != "800 Mbps" {
		t.Fatalf("formatMbps high = %q", got)
	}
}
