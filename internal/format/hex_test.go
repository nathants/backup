package format

import (
	"fmt"
	"strings"
	"testing"
)

func TestLowerHex(t *testing.T) {
	const alphabet = "0123456789abcdef"
	for _, width := range []int{32, 64, 128} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			for length := 0; length <= 2*width; length++ {
				if got := isLowerHex(strings.Repeat("a", length), width); got != (length == width) {
					t.Fatalf("length %d: accepted=%t", length, got)
				}
			}
			value := []byte(strings.Repeat(alphabet, width/len(alphabet)))
			for position := range value {
				original := value[position]
				for char := range 256 {
					value[position] = byte(char)
					want := strings.IndexByte(alphabet, byte(char)) >= 0
					if got := isLowerHex(string(value), width); got != want {
						t.Fatalf("byte %02x at position %d: accepted=%t, want %t", char, position, got, want)
					}
				}
				value[position] = original
			}
		})
	}
}
