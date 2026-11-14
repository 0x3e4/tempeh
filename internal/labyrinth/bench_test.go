package labyrinth

import (
	"io"
	"math/rand/v2"
	"testing"
)

func BenchmarkPage(b *testing.B) {
	m, _ := New("")
	links := []Link{{"/a/b-c-abcdefghij", "b c"}, {"/a/d-e-abcdefghij", "d e"}, {"/a/f-g-abcdefghij", "f g"}}
	for i := 0; b.Loop(); i++ {
		_ = m.Page(io.Discard, rand.New(rand.NewPCG(uint64(i), 1)), links)
	}
}
