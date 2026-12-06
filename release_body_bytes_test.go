package recordprims

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// countBodyBytes totals the bytes body-file reads take from the files.
func countBodyBytes(s *Store) *int64 {
	n := new(int64)
	s.bodyRead = func(_ string, k int64) { *n += k }
	return n
}

// A served full-content release reads each distinct body file once: the
// bytes taken from the files equal the body lengths. A refused release takes
// none.
func TestReleaseReadsBodyFileBytesOnce(t *testing.T) {
	f := newReadServedFixture(t)
	read := countBodyBytes(f.s)
	got, err := f.st.ReadServed(ctx, f.pins["body"], ClosureFullContent, &collectSink{})
	if err != nil || got.Outcome != ServedReadServed || got.Frames != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	if *read != int64(len(f.body)) {
		t.Fatalf("read %d file bytes for a %d-byte body", *read, len(f.body))
	}

	*read = 0
	if got, err := f.st.ReadServed(ctx, f.pins["body"], ClosureMetadataOnly, &collectSink{}); err != nil || got.Outcome != ServedReadServed || *read != 0 {
		t.Fatalf("metadata-only: %+v, %v, %d bytes", got, err, *read)
	}

	// Shared bodies: three records, one body file, one read.
	s, _, clk := openBodyStore(t)
	st, err := s.OpenStream("shared", ModeRevisioned)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("one shared body")
	var pins []Pin
	for i := 0; i < 3; i++ {
		ref, lease := put(t, s, body)
		clk.t = clk.t.Add(time.Second)
		rc, err := st.Append(ctx, Write{Record: recordJSON("shared", fmt.Sprintf("r%d", i), 1, nil, "", &ref), IdempotencyKey: fmt.Sprintf("k%d", i), Lease: &lease})
		if err != nil || rc.Pin == nil {
			t.Fatal(rc, err)
		}
		pins = append(pins, *rc.Pin)
	}
	read = countBodyBytes(s)
	rel, err := st.Release(ctx, UseRequest{Purpose: PurposeServe, Selection: pins, Closure: ClosureFullContent}, &collectSink{})
	if err != nil || rel.Outcome != ReleaseReleased || rel.FramesCompleted != 6 {
		t.Fatalf("%+v, %v", rel, err)
	}
	if *read != int64(len(body)) {
		t.Fatalf("read %d file bytes for one %d-byte shared body", *read, len(body))
	}
}

func writeBodyFile(t *testing.T, f readServedFixture, b []byte) {
	t.Helper()
	p := filepath.Join(f.dir, filepath.FromSlash(bodyFile(digestHex(digestOf(f.body)))))
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A body file longer than its declared length is read no further than one
// byte past it and is not delivered.
func TestReleaseBoundsOverlongBodyRead(t *testing.T) {
	f := newReadServedFixture(t)
	writeBodyFile(t, f, append(append([]byte{}, f.body...), make([]byte, 4096)...))
	read := countBodyBytes(f.s)
	got, err := f.st.ReadServed(ctx, f.pins["body"], ClosureFullContent, &collectSink{})
	if err != nil || got.Outcome != ServedReadNotServed {
		t.Fatalf("%+v, %v", got, err)
	}
	if *read != int64(len(f.body))+1 {
		t.Fatalf("read %d file bytes for a %d-byte declared body", *read, len(f.body))
	}
}
