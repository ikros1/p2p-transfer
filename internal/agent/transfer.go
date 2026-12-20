package agent

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"p2p-transfer/internal/protocol"
)

const (
	frameJSON  byte = 1
	frameChunk byte = 2

	maxJSONFrame = 1 << 20
	chunkHeader  = 8 + sha256.Size
)

// wireMsg is a control message inside the encrypted application stream.
type wireMsg struct {
	Type      string `json:"type"`
	JobID     string `json:"job_id,omitempty"`
	Direction string `json:"direction,omitempty"`
	FileID    string `json:"file_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Size      int64  `json:"size,omitempty"`
	Offset    int64  `json:"offset,omitempty"`
	Index     int64  `json:"index,omitempty"`
	DestName  string `json:"dest_name,omitempty"`
	Error     string `json:"error,omitempty"`
	// RetryClass lets the sender of an error tell the peer whether an
	// automatic retry can help (for example a broken P2P link) or the failure
	// is permanent (for example a local disk error).
	RetryClass string `json:"retry_class,omitempty"`
}

func peerWireError(m wireMsg) error {
	if m.Error == "" {
		return errors.New("对端传输错误")
	}
	return failClass(m.RetryClass, errors.New(m.Error))
}

func writeFrame(w io.Writer, kind byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	return writeAll(w, payload)
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func writeWire(w io.Writer, m wireMsg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFrame(w, frameJSON, b)
}

func wireError(w io.Writer, err error) {
	if err == nil {
		return
	}
	class := retryClassForError(err, modeP2P)
	_ = writeWire(w, wireMsg{Type: "error", Error: err.Error(), RetryClass: class})
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	limit := uint32(protocol.ChunkSize) + chunkHeader + 16
	if hdr[0] == frameJSON {
		limit = maxJSONFrame
	} else if hdr[0] != frameChunk {
		return 0, nil, errors.New("unknown application frame type")
	}
	if n > limit {
		return 0, nil, errors.New("application frame too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

func readWire(r io.Reader) (wireMsg, error) {
	kind, payload, err := readFrame(r)
	if err != nil {
		return wireMsg{}, err
	}
	if kind != frameJSON {
		return wireMsg{}, errors.New("expected control frame")
	}
	var m wireMsg
	if err := json.Unmarshal(payload, &m); err != nil {
		return wireMsg{}, err
	}
	return m, nil
}

// runTransfer executes the file phase. It is called after the transport is
// established and the job descriptor and encryption keys are known.
func (j *job) runTransfer(stream io.ReadWriter) error {
	if j.Source {
		return j.sendFiles(stream)
	}
	return j.receiveFiles(stream)
}

func (j *job) sendFiles(w io.ReadWriter) error {
	if err := writeWire(w, wireMsg{Type: "session_start", JobID: j.ID, Direction: j.Direction}); err != nil {
		return err
	}
	ready, err := readWire(w)
	if err != nil {
		return err
	}
	if ready.Type == "error" {
		return peerWireError(ready)
	}
	if ready.Type != "session_ready" || ready.JobID != j.ID {
		return permanent(errors.New("invalid session handshake"))
	}
	for i, f := range j.files {
		if err := j.ctx.Err(); err != nil {
			return err
		}
		if err := j.verifySource(f); err != nil {
			wireError(w, err)
			return err
		}
		j.beginFile(i)
		if err := writeWire(w, wireMsg{Type: "file_begin", FileID: f.FileID, Name: f.Name, Size: f.Size}); err != nil {
			return err
		}
		m, err := readWire(w)
		if err != nil {
			return err
		}
		if m.Type == "error" {
			return peerWireError(m)
		}
		if m.Type == "file_done" {
			if m.FileID != f.FileID {
				return permanent(errors.New("file completion id mismatch"))
			}
			j.fileDone(i)
			continue
		}
		if m.Type != "resume" {
			return permanent(fmt.Errorf("unexpected reply %q", m.Type))
		}
		offset := m.Offset
		if offset < 0 || offset > f.Size || (offset%protocol.ChunkSize != 0 && offset != f.Size) {
			err := permanent(errors.New("invalid resume offset"))
			wireError(w, err)
			return err
		}
		j.fileResumeProgress(i, offset)
		if err := j.sendChunks(w, f, offset, i); err != nil {
			wireError(w, err)
			return err
		}
		j.a.log.Debug("transfer: source sent all chunks", "job", j.ID, "file", f.Name)
		if err := writeWire(w, wireMsg{Type: "file_complete", FileID: f.FileID}); err != nil {
			return err
		}
		j.a.log.Debug("transfer: source sent file_complete", "job", j.ID, "file", f.Name)
		done, err := readWire(w)
		if err != nil {
			return err
		}
		j.a.log.Debug("transfer: source got completion reply", "job", j.ID, "type", done.Type)
		if done.Type == "error" {
			return peerWireError(done)
		}
		if done.Type != "file_done" || done.FileID != f.FileID {
			return permanent(errors.New("file was not confirmed"))
		}
		j.fileDone(i)
		if err := j.verifySource(f); err != nil {
			wireError(w, err)
			return err
		}
	}
	return nil
}

func (j *job) sendChunks(w io.ReadWriter, f *JobFile, offset int64, fileIndex int) error {
	fh, err := os.Open(f.LocalPath)
	if err != nil {
		return permanent(fmt.Errorf("打开源文件失败: %w", err))
	}
	defer fh.Close()
	chunk := protocol.ChunkSize
	if chunk <= 0 {
		chunk = 10 << 20
	}
	index := offset / chunk
	pos := offset
	buf := make([]byte, chunk)
	for pos < f.Size {
		want := f.Size - pos
		if want > chunk {
			want = chunk
		}
		n, err := fh.ReadAt(buf[:want], pos)
		if err != nil && !(errors.Is(err, io.EOF) && int64(n) == want) {
			return permanent(fmt.Errorf("read source: %w", err))
		}
		if int64(n) != want {
			return permanent(io.ErrUnexpectedEOF)
		}
		data := buf[:want]
		sum := sha256.Sum256(data)
		payload := make([]byte, chunkHeader+int(want))
		binary.BigEndian.PutUint64(payload[:8], uint64(index))
		copy(payload[8:8+sha256.Size], sum[:])
		copy(payload[8+sha256.Size:], data)
		if err := writeFrame(w, frameChunk, payload); err != nil {
			return err
		}
		ack, err := readWire(w)
		if err != nil {
			return err
		}
		if ack.Type == "error" {
			return peerWireError(ack)
		}
		if ack.Type != "chunk_ack" || ack.Index != index {
			return permanent(errors.New("invalid chunk acknowledgement"))
		}
		pos += want
		index++
		j.fileProgress(fileIndex, pos)
		if err := j.waitChunkDelay(); err != nil {
			return err
		}
	}
	return nil
}

// waitChunkDelay gives control traffic a gap after each acknowledged chunk.
// It is interruptible so cancellation does not wait out a long configured
// pause.
func (j *job) waitChunkDelay() error {
	if j.chunkDelayMS <= 0 {
		return nil
	}
	delay := time.Duration(j.chunkDelayMS) * time.Millisecond
	if j.testChunkDelay != nil {
		return j.testChunkDelay(delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-j.ctx.Done():
		return j.ctx.Err()
	}
}

func (j *job) receiveFiles(r io.ReadWriter) error {
	start, err := readWire(r)
	if err != nil {
		return err
	}
	if start.Type == "error" {
		return peerWireError(start)
	}
	if start.Type != "session_start" || start.JobID != j.ID || start.Direction != j.Direction {
		return permanent(errors.New("invalid session start"))
	}
	if err := writeWire(r, wireMsg{Type: "session_ready", JobID: j.ID}); err != nil {
		return err
	}
	for i, f := range j.files {
		if err := j.ctx.Err(); err != nil {
			return err
		}
		j.beginFile(i)
		begin, err := readWire(r)
		if err != nil {
			return err
		}
		if begin.Type == "error" {
			return peerWireError(begin)
		}
		if begin.Type != "file_begin" || begin.FileID != f.FileID || begin.Size != f.Size {
			return permanent(errors.New("unexpected file_begin"))
		}
		open, err := j.prepareReceive(f.FileMeta, i)
		if err != nil {
			err = permanent(err)
			wireError(r, err)
			return err
		}
		if open.skip {
			if err := writeWire(r, wireMsg{Type: "file_done", FileID: f.FileID, DestName: filepath.Base(open.finalPath)}); err != nil {
				return err
			}
			j.fileDone(i)
			continue
		}
		if err := writeWire(r, wireMsg{Type: "resume", FileID: f.FileID, Offset: open.offset}); err != nil {
			_ = open.fh.Close()
			return err
		}
		j.fileResumeProgress(i, open.offset)
		done, err := j.receiveChunks(r, open, i)
		if err != nil {
			if open.fh != nil {
				_ = open.fh.Close()
			}
			wireError(r, err)
			return err
		}
		j.a.log.Debug("transfer: receiver finalized file", "job", j.ID, "file", f.Name)
		if err := writeWire(r, wireMsg{Type: "file_done", FileID: f.FileID, DestName: filepath.Base(done)}); err != nil {
			return err
		}
		j.a.log.Debug("transfer: receiver sent file_done", "job", j.ID, "file", f.Name)
		j.fileDone(i)
	}
	return nil
}

type receiverOpen struct {
	fh        *os.File
	offset    int64
	finalPath string
	skip      bool
}

func (j *job) receiveChunks(r io.ReadWriter, open *receiverOpen, fileIndex int) (string, error) {
	f := j.files[fileIndex]
	chunk := protocol.ChunkSize
	expected := open.offset / chunk
	for {
		kind, payload, err := readFrame(r)
		if err != nil {
			return "", err
		}
		if kind == frameJSON {
			var m wireMsg
			if err := json.Unmarshal(payload, &m); err != nil {
				return "", permanent(err)
			}
			if m.Type == "error" {
				return "", peerWireError(m)
			}
			if m.Type != "file_complete" || m.FileID != f.FileID {
				return "", permanent(fmt.Errorf("unexpected file message %q", m.Type))
			}
			if open.offset != f.Size {
				return "", permanent(errors.New("file completed before all bytes were received"))
			}
			j.a.log.Debug("transfer: receiver got file_complete", "job", j.ID, "file", f.Name)
			done, err := j.finalizeReceive(open, fileIndex)
			if err != nil {
				return "", permanent(err)
			}
			return done, nil
		}
		if len(payload) < chunkHeader {
			return "", permanent(errors.New("short chunk frame"))
		}
		index := int64(binary.BigEndian.Uint64(payload[:8]))
		if index != expected {
			return "", permanent(errors.New("unexpected chunk index"))
		}
		wantHash := payload[8 : 8+sha256.Size]
		data := payload[8+sha256.Size:]
		pos := open.offset
		wantLen := f.Size - pos
		if wantLen > chunk {
			wantLen = chunk
		}
		if int64(len(data)) != wantLen {
			return "", permanent(errors.New("unexpected chunk length"))
		}
		sum := sha256.Sum256(data)
		if !bytesEqual(sum[:], wantHash) {
			return "", errors.New("分片 SHA-256 校验失败")
		}
		n, err := open.fh.WriteAt(data, pos)
		if err != nil || n != len(data) {
			if err == nil {
				err = io.ErrShortWrite
			}
			return "", permanent(fmt.Errorf("写临时文件失败: %w", err))
		}
		if err := open.fh.Sync(); err != nil {
			return "", permanent(fmt.Errorf("同步临时文件失败: %w", err))
		}
		open.offset = pos + int64(len(data))
		// Commit only after the data is durable. A crash before this save
		// leaves a larger temp file; resume truncates it back to the old
		// committed offset.
		st := &fileState{
			FileID:     f.FileID,
			SourceName: f.Name,
			Size:       f.Size,
			ChunkSize:  chunk,
			Received:   open.offset,
			TempPath:   j.tempPath(f.FileID),
			FinalPath:  open.finalPath,
			Completed:  false,
			UpdatedAt:  time.Now(),
		}
		if err := j.a.state.save(st); err != nil {
			return "", permanent(fmt.Errorf("保存续传状态失败: %w", err))
		}
		if err := writeWire(r, wireMsg{Type: "chunk_ack", Index: index}); err != nil {
			return "", err
		}
		j.fileProgress(fileIndex, open.offset)
		expected++
	}
}

func (j *job) finalizeReceive(open *receiverOpen, fileIndex int) (string, error) {
	f := j.files[fileIndex]
	st, err := os.Stat(j.tempPath(f.FileID))
	if err != nil {
		return "", err
	}
	if st.Size() != f.Size || open.offset != f.Size {
		return "", errors.New("临时文件大小与任务不一致")
	}
	if err := open.fh.Sync(); err != nil {
		return "", err
	}
	if err := open.fh.Close(); err != nil {
		return "", err
	}
	open.fh = nil
	finalPath := open.finalPath
	if _, err := os.Lstat(finalPath); err == nil {
		// A file appeared while we were receiving. Never overwrite it.
		base := sanitizeFilename(f.Name, isWindows())
		finalPath, err = uniqueDest(j.a.cfg.ReceiveDir, base)
		if err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.Rename(j.tempPath(f.FileID), finalPath); err != nil {
		return "", fmt.Errorf("落盘失败: %w", err)
	}
	state := &fileState{
		FileID:     f.FileID,
		SourceName: f.Name,
		Size:       f.Size,
		ChunkSize:  protocol.ChunkSize,
		Received:   f.Size,
		TempPath:   j.tempPath(f.FileID),
		FinalPath:  finalPath,
		Completed:  true,
		UpdatedAt:  time.Now(),
	}
	if err := j.a.state.save(state); err != nil {
		return "", fmt.Errorf("保存完成状态失败: %w", err)
	}
	return finalPath, nil
}

func (j *job) prepareReceive(f protocol.FileMeta, fileIndex int) (*receiverOpen, error) {
	base := sanitizeFilename(f.Name, isWindows())
	tempPath := j.tempPath(f.FileID)
	state, err := j.a.state.load(f.FileID)
	if err != nil {
		// Corrupt state must not permanently wedge a file; start this file
		// over, but keep the old JSON out of the active path.
		_ = os.Remove(tempPath)
		_ = j.a.state.remove(f.FileID)
		state = nil
	}
	if state != nil {
		if state.FileID != f.FileID || state.Size != f.Size || state.ChunkSize != protocol.ChunkSize {
			_ = os.Remove(tempPath)
			_ = j.a.state.remove(f.FileID)
			state = nil
		}
	}
	if state != nil && state.Completed {
		if st, err := os.Stat(state.FinalPath); err == nil && st.Mode().IsRegular() && st.Size() == f.Size {
			return &receiverOpen{skip: true, finalPath: state.FinalPath, offset: f.Size}, nil
		}
		// The final file disappeared or changed size. Receive it again.
		state.Completed = false
		state.Received = 0
		_ = os.Remove(tempPath)
	}
	if state == nil {
		state = &fileState{
			FileID:     f.FileID,
			SourceName: f.Name,
			Size:       f.Size,
			ChunkSize:  protocol.ChunkSize,
			Received:   0,
			TempPath:   tempPath,
			FinalPath:  "",
		}
	}
	state.SourceName = f.Name
	state.TempPath = tempPath
	state.ChunkSize = protocol.ChunkSize
	state.Size = f.Size

	// A partial state never overwrites an unrelated existing destination.
	if state.FinalPath == "" {
		p, err := uniqueDest(j.a.cfg.ReceiveDir, base)
		if err != nil {
			return nil, err
		}
		state.FinalPath = p
	} else if _, err := os.Lstat(state.FinalPath); err == nil {
		p, err := uniqueDest(j.a.cfg.ReceiveDir, base)
		if err != nil {
			return nil, err
		}
		state.FinalPath = p
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	fh, err := os.OpenFile(tempPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := fh.Stat()
	if err != nil {
		_ = fh.Close()
		return nil, err
	}
	tempSize := info.Size()
	offset := state.Received
	if offset < 0 || offset > f.Size || (offset%protocol.ChunkSize != 0 && offset != f.Size) {
		offset = 0
	}
	if tempSize < offset {
		offset = tempSize - tempSize%protocol.ChunkSize
	}
	if offset > f.Size {
		offset = 0
	}
	if err := fh.Truncate(offset); err != nil {
		_ = fh.Close()
		return nil, err
	}
	state.Received = offset
	state.Completed = false
	if err := j.a.state.save(state); err != nil {
		_ = fh.Close()
		return nil, err
	}
	return &receiverOpen{fh: fh, offset: offset, finalPath: state.FinalPath}, nil
}

func (j *job) tempPath(fileID string) string {
	return filepath.Join(j.a.cfg.ReceiveDir, ".p2p-tmp", fileID+".part")
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
