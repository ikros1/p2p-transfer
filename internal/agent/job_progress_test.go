package agent

import "testing"

func TestJobProgressExcludesResumeBytesFromRunCounter(t *testing.T) {
	j := &job{snap: JobSnapshot{
		ID:    "job",
		Files: []FileProgress{{Size: 30}},
	}}

	j.fileResumeProgress(0, 10)
	if j.snap.BytesDone != 10 || j.snap.RunBytesDone != 0 {
		t.Fatalf("after resume: total=%d run=%d, want 10/0", j.snap.BytesDone, j.snap.RunBytesDone)
	}

	j.fileProgress(0, 20)
	if j.snap.BytesDone != 20 || j.snap.RunBytesDone != 10 {
		t.Fatalf("after new chunk: total=%d run=%d, want 20/10", j.snap.BytesDone, j.snap.RunBytesDone)
	}

	j.fileDone(0)
	if j.snap.BytesDone != 30 || j.snap.RunBytesDone != 10 {
		t.Fatalf("after completion: total=%d run=%d, want 30/10", j.snap.BytesDone, j.snap.RunBytesDone)
	}
}
