package format

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
)

func TestWalkIndexRetainedEntries(t *testing.T) {
	// Span scanner refills; retained strings must not alias its reused buffer.
	var want []IndexEntry
	for i := range 1_000 {
		want = append(want, IndexEntry{
			Path: fmt.Sprintf("./directory/%04d", i), Kind: KindFile,
			Ref: fmt.Sprintf("blake2b:%0128x", i), Size: uint64(i), Mode: 0o644, MtimeNS: int64(i),
		})
	}
	data, err := MarshalIndex(want)
	if err != nil {
		t.Fatal(err)
	}
	var got []IndexEntry
	if err := WalkIndex(bytes.NewReader(data), DefaultLimits(), func(entry IndexEntry) error {
		got = append(got, entry)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatal("retained index entries changed as the scanner advanced")
	}
}
