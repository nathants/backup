package format

import (
	"crypto/sha512"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

func BenchmarkWalkCatalogs(b *testing.B) {
	// Mixed hex digits exercise hash validation like real content digests.
	hashes := make([]string, 10_000)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("%x", sha512.Sum512([]byte(fmt.Sprint(i))))
	}
	slices.Sort(hashes)
	var index, objects strings.Builder
	for i, hash := range hashes {
		fmt.Fprintf(&index, "./source/tree/%08d\tfile\tblake2b:%s\t12345\t0644\t1234567890\n", i, hash)
		fmt.Fprintf(&objects, "%s\t12345\t%s\n", hash, hashes[len(hashes)-1-i])
	}
	for _, test := range []struct {
		name string
		data string
		walk func(io.Reader) error
	}{
		{"index", index.String(), func(reader io.Reader) error { return WalkIndex(reader, DefaultLimits(), nil) }},
		{"objects", objects.String(), func(reader io.Reader) error { return WalkObjects(reader, DefaultLimits(), nil) }},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.SetBytes(int64(len(test.data)))
			b.ReportAllocs()
			for b.Loop() {
				if err := test.walk(strings.NewReader(test.data)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
