package buf

// slabSize is how many Buffer headers a Slab allocates at once. A Buffer
// keeps its whole slab reachable, so this also bounds what one long-lived
// Buffer can pin: slabSize headers, about 400 bytes, never their arrays.
const slabSize = 8

// Slab hands out Buffers whose headers are allocated a few at a time, for a
// reader or writer that makes one Buffer per chunk. Each Buffer is otherwise
// the same as one from New: it owns its own pooled array, can be released on
// its own, and may outlive the Slab.
//
// The zero value is ready to use. A Slab must not be used concurrently.
type Slab struct {
	free []Buffer
}

// New returns an empty Buffer of Size capacity, like New.
func (s *Slab) New() *Buffer {
	if len(s.free) == 0 {
		s.free = make([]Buffer, slabSize)
	}
	b := &s.free[0]
	s.free = s.free[1:]
	*b = StackNew()
	return b
}
