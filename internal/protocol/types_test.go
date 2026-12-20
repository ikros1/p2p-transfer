package protocol

import (
	"encoding/json"
	"testing"
)

func TestResolveChunkDelayMS(t *testing.T) {
	if got, err := ResolveChunkDelayMS(nil); err != nil || got != 0 {
		t.Fatalf("missing delay = %d, err=%v; want 0, nil", got, err)
	}
	zero := 0
	if got, err := ResolveChunkDelayMS(&zero); err != nil || got != 0 {
		t.Fatalf("explicit zero delay = %d, err=%v; want 0, nil", got, err)
	}
	want := 250
	if got, err := ResolveChunkDelayMS(&want); err != nil || got != want {
		t.Fatalf("delay = %d, err=%v; want %d", got, err, want)
	}
	for _, invalid := range []int{-1, MaxChunkDelayMS + 1} {
		if _, err := ResolveChunkDelayMS(&invalid); err == nil {
			t.Fatalf("delay %d unexpectedly accepted", invalid)
		}
	}
}

func TestJobRequestChunkDelayJSON(t *testing.T) {
	zero := 0
	b, err := json.Marshal(JobRequestData{Direction: DirectionWinToUbuntu, ChunkDelayMS: &zero})
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["chunk_delay_ms"]) != "0" {
		t.Fatalf("explicit zero delay was not serialized: %s", b)
	}
	var decoded JobRequestData
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.ChunkDelayMS == nil || *decoded.ChunkDelayMS != 0 {
		t.Fatalf("zero delay did not round trip: %+v", decoded)
	}

	// Requests from older clients omit the field entirely.
	var legacy JobRequestData
	if err := json.Unmarshal([]byte(`{"direction":"windows-to-ubuntu"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.ChunkDelayMS != nil {
		t.Fatalf("missing field should stay absent, got %d", *legacy.ChunkDelayMS)
	}
}
