package xdrive

// The writer and the reader of segments, as in Xray-core
// (transport/internet/xdrive/wal.go): the object names and the order of
// operations are what the two sides have to agree on.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxCoalescedTicks = 8

	segSuffix    = ".seg"
	endSuffix    = ".end"
	errSuffix    = ".err"
	commitSuffix = ".commit"

	commitMagic = "XDWALC01"
	commitBytes = len(commitMagic) + 8 + sha256.Size
)

var errWriteStopped = errors.New("write stopped")

// needsCommit reports whether a segment counts only together with its commit
// object. An HTTP API described by a template promises nothing about what a
// reader sees of an object that is still being stored.
func needsCommit(storage Storage) bool {
	_, ok := storage.(*templateStorage)
	return ok
}

// encodeCommit is the content of the commit object: a magic, the length of the
// segment and its SHA-256.
func encodeCommit(segment []byte) []byte {
	commit := append(make([]byte, 0, commitBytes), commitMagic...)
	commit = binary.BigEndian.AppendUint64(commit, uint64(len(segment)))
	sum := sha256.Sum256(segment)
	return append(commit, sum[:]...)
}

func objectName(prefix string, seq int64, suffix string) string {
	return fmt.Sprintf("%s/%09d%s", prefix, seq, suffix)
}

func parseEntry(name string) (int64, bool) {
	dot := strings.LastIndexByte(name, '.')
	if dot < 0 {
		return 0, false
	}
	switch name[dot:] {
	case segSuffix, endSuffix, errSuffix:
	default:
		return 0, false
	}
	seq, err := strconv.ParseInt(name[:dot], 10, 64)
	if err != nil || seq < 0 {
		return 0, false
	}
	return seq, true
}

type walWriter struct {
	ctx     context.Context
	storage Storage
	prefix  string
	params
	sem       chan struct{} // held by every segment on its way to the storage
	wg        sync.WaitGroup
	flushDone chan struct{}
	stop      chan struct{} // closed by Close
	failed    chan struct{} // closed when err is set
	closeOnce sync.Once
	closeErr  error

	mu       sync.Mutex
	buf      []byte // never more than one segment
	seq      int64
	lastSize int
	held     int
	closed   bool
	err      error
}

func newWALWriter(ctx context.Context, storage Storage, prefix string, p params) *walWriter {
	w := &walWriter{
		ctx:       ctx,
		storage:   storage,
		prefix:    prefix,
		params:    p,
		sem:       make(chan struct{}, p.concurrency),
		flushDone: make(chan struct{}),
		stop:      make(chan struct{}),
		failed:    make(chan struct{}),
	}
	go w.flushLoop()
	return w
}

// writeUntil takes p until deadline or closing fires, then it returns how much
// it took and errWriteStopped. A storage that does not keep up holds it back.
func (w *walWriter) writeUntil(p []byte, deadline, closing <-chan struct{}) (n int, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		if w.err != nil {
			return n, w.err
		}
		if w.closed || w.ctx.Err() != nil {
			return n, io.ErrClosedPipe
		}
		if isClosed(deadline) || isClosed(closing) {
			return n, errWriteStopped
		}
		if n == len(p) {
			return n, nil
		}
		take := min(len(p)-n, w.segmentBytes-len(w.buf))
		w.buf = append(w.buf, p[n:n+take]...)
		n += take
		if len(w.buf) == w.segmentBytes {
			if err := w.flushLocked(deadline, closing); err != nil {
				return n, err
			}
			if n == len(p) {
				return n, nil
			}
		}
	}
}

func (w *walWriter) flushLoop() {
	defer close(w.flushDone)
	ticker := time.NewTicker(w.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-w.ctx.Done():
			return
		case <-w.stop:
			return
		case <-ticker.C:
			w.mu.Lock()
			if !w.closed && w.err == nil && len(w.buf) > 0 && w.readyToFlush() {
				_ = w.flushLocked(nil, w.stop)
			}
			done := w.closed || w.err != nil
			w.mu.Unlock()
			if done {
				return
			}
		}
	}
}

func (w *walWriter) readyToFlush() bool {
	grew := len(w.buf) > w.lastSize
	w.lastSize = len(w.buf)

	if grew && w.held < maxCoalescedTicks {
		w.held++
		return false
	}
	w.held = 0
	return true
}

// flushLocked hands the buffer to an upload. It waits for a free one with mu
// released, so the buffer may be gone or have grown when it goes on.
func (w *walWriter) flushLocked(deadline, closing <-chan struct{}) error {
	w.mu.Unlock()
	var err error
	select {
	case w.sem <- struct{}{}:
	case <-w.failed: // w.err says why
	case <-w.ctx.Done():
		err = w.ctx.Err()
	case <-deadline:
		err = errWriteStopped
	case <-closing:
		err = errWriteStopped
	}
	w.mu.Lock()
	if w.err != nil {
		return w.err // no upload follows, the permit does not matter any more
	}
	if err != nil {
		return err
	}
	if len(w.buf) == 0 {
		<-w.sem
		return nil
	}

	chunk := bytes.Clone(w.buf)
	seq := w.seq
	w.seq++
	w.buf = w.buf[:0]
	w.lastSize, w.held = 0, 0

	w.wg.Add(1)
	go w.upload(seq, chunk)
	return nil
}

func (w *walWriter) upload(seq int64, chunk []byte) {
	defer w.wg.Done()
	defer func() { <-w.sem }()

	err := w.storage.Put(w.ctx, objectName(w.prefix, seq, segSuffix), chunk)
	if err == nil && needsCommit(w.storage) {
		err = w.storage.Put(w.ctx, objectName(w.prefix, seq, commitSuffix), encodeCommit(chunk))
	}
	if err == nil || w.ctx.Err() != nil {
		return
	}
	w.mu.Lock()
	if w.err == nil {
		w.err = fmt.Errorf("xdrive: failed to store segment: %w", err)
		close(w.failed)
	}
	w.mu.Unlock()
	_ = w.storage.Put(w.ctx, objectName(w.prefix, seq, errSuffix), nil)
}

// Close stores what is buffered and, once all segments are there, the end mark.
func (w *walWriter) Close() error {
	w.closeOnce.Do(func() {
		w.mu.Lock()
		w.closed = true
		close(w.stop)
		w.mu.Unlock()
		<-w.flushDone

		w.mu.Lock()
		var err error
		if len(w.buf) > 0 {
			err = w.flushLocked(nil, nil)
		}
		w.mu.Unlock()
		w.wg.Wait()

		w.mu.Lock()
		if w.err != nil {
			err = w.err
		}
		seq := w.seq
		w.mu.Unlock()
		if err == nil {
			err = w.ctx.Err()
		}
		if err == nil {
			err = w.storage.Put(w.ctx, objectName(w.prefix, seq, endSuffix), nil)
		}
		w.closeErr = err
	})
	return w.closeErr
}

// walReader reads the segments of the server in order. It deletes nothing:
// the server removes the whole session once nobody uses it, and the
// credentials of a client need no permission to delete.
type walReader struct {
	ctx     context.Context
	storage Storage
	prefix  string
	params
	seq int64

	ch        chan []byte
	wake      chan struct{}
	holeSince time.Time

	errMu sync.Mutex
	err   error
}

func newWALReader(ctx context.Context, storage Storage, prefix string, p params) *walReader {
	r := &walReader{
		ctx:     ctx,
		storage: storage,
		prefix:  prefix,
		params:  p,
		ch:      make(chan []byte, p.concurrency),
		wake:    make(chan struct{}, 1),
	}
	go r.run()
	return r
}

func (r *walReader) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *walReader) run() {
	defer close(r.ch)

	delay := r.minPollInterval
	active := time.Now()
	for {
		polled := time.Now()
		advanced, eof, err := r.poll()
		if err != nil {
			r.setErr(err)
			return
		}
		if eof {
			return
		}

		switch {
		case advanced:
			active = time.Now()
			delay = r.minPollInterval
		case time.Since(active) < r.eagerWindow:
			delay = r.minPollInterval
		default:
			delay *= 2
			if delay > r.maxPollInterval {
				delay = r.maxPollInterval
			}
		}

		timer := time.NewTimer(delay)
		select {
		case <-r.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-r.wake:
			timer.Stop()
			active = time.Now()
			delay = r.minPollInterval
			if rest := r.minPollInterval - time.Since(polled); rest > 0 {
				select {
				case <-r.ctx.Done():
					return
				case <-time.After(rest):
				}
			}
		}
	}
}

func (r *walReader) poll() (advanced, eof bool, err error) {
	listed, err := r.storage.List(r.ctx, r.prefix)
	if err != nil {
		return false, false, err
	}

	pending := make(map[int64]string, len(listed))
	through := int64(-1) // the last segment there is a trace of
	for _, entry := range listed {
		seq, ok := parseEntry(entry.Name)
		if !ok {
			if number, isCommit := strings.CutSuffix(entry.Name, commitSuffix); isCommit && needsCommit(r.storage) {
				if seq, ok = parseEntry(number + segSuffix); ok {
					through = max(through, seq)
				}
			}
			continue
		}
		through = max(through, seq)
		if !strings.HasSuffix(pending[seq], errSuffix) { // a failure outweighs what else is there
			pending[seq] = entry.Name
		}
	}

	for {
		name, ok := pending[r.seq]
		switch {
		case !ok:
			return advanced, false, r.stalled(through >= r.seq)
		case strings.HasSuffix(name, errSuffix):
			return advanced, false, fmt.Errorf("xdrive: the peer could not store segment %d", r.seq)
		case strings.HasSuffix(name, endSuffix):
			return advanced, true, nil
		}

		chunks, err := r.fetch(r.nextBatch(pending))
		if err != nil {
			return advanced, false, err
		}
		if len(chunks) == 0 {
			return advanced, false, r.stalled(true)
		}
		for _, chunk := range chunks {
			select {
			case r.ch <- chunk:
			case <-r.ctx.Done():
				return advanced, true, nil
			}
			r.seq++
			r.holeSince = time.Time{}
			advanced = true
		}
	}
}

// stalled gives up on the next segment when it is not complete for holeTimeout
// since the first sign of it or of a later one.
func (r *walReader) stalled(observed bool) error {
	if r.holeSince.IsZero() {
		if observed {
			r.holeSince = time.Now()
		}
		return nil
	}
	if time.Since(r.holeSince) >= r.holeTimeout {
		return fmt.Errorf("xdrive: segment %d is still missing or incomplete, the peer lost it", r.seq)
	}
	return nil
}

// nextBatch returns the names of the segments from r.seq on without a gap.
func (r *walReader) nextBatch(pending map[int64]string) (batch []string) {
	for len(batch) < r.concurrency {
		name := pending[r.seq+int64(len(batch))]
		if !strings.HasSuffix(name, segSuffix) {
			break
		}
		batch = append(batch, name)
	}
	return batch
}

// fetch returns the segments of the batch, which starts at r.seq, up to the
// first one that is not complete yet.
func (r *walReader) fetch(batch []string) ([][]byte, error) {
	chunks := make([][]byte, len(batch))
	failures := make([]error, len(batch))

	var wg sync.WaitGroup
	for i, name := range batch {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			chunks[i], failures[i] = r.fetchSegment(r.seq+int64(i), name)
		}(i, name)
	}
	wg.Wait()

	for _, err := range failures {
		if err != nil && err != errNotFound {
			return nil, err
		}
	}
	for i, err := range failures {
		if err != nil {
			return chunks[:i], nil
		}
	}
	return chunks, nil
}

// fetchSegment returns errNotFound for a segment that is not complete: gone,
// empty, or without the commit object that matches it.
func (r *walReader) fetchSegment(seq int64, name string) ([]byte, error) {
	chunk, err := r.storage.Get(r.ctx, r.prefix+"/"+name, maxSegmentBytes)
	if err != nil {
		return nil, err
	}
	if len(chunk) == 0 {
		return nil, errNotFound
	}
	if needsCommit(r.storage) {
		commit, err := r.storage.Get(r.ctx, objectName(r.prefix, seq, commitSuffix), int64(commitBytes))
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(commit, encodeCommit(chunk)) {
			return nil, errNotFound
		}
	}
	return chunk, nil
}

func (r *walReader) setErr(err error) {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	if r.err == nil {
		r.err = err
	}
}

func (r *walReader) Err() error {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	if r.err != nil {
		return r.err
	}
	return io.EOF
}
