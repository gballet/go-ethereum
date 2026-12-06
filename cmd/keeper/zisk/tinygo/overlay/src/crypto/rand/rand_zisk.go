//go:build zisk && tinygo.riscv64

package rand

// The ZisK zkVM has no entropy source, and its execution must be deterministic:
// Reader is a fixed-seed splitmix64 stream. It is NOT a source of secrets; it
// only keeps the callers that seed themselves at startup (hash/maphash) working.

func init() {
	Reader = &ziskReader{state: 0x9e3779b97f4a7c15}
}

type ziskReader struct {
	state uint64
}

func (r *ziskReader) Read(b []byte) (n int, err error) {
	for n < len(b) {
		r.state += 0x9e3779b97f4a7c15
		z := r.state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		for i := 0; i < 8 && n < len(b); i++ {
			b[n] = byte(z >> (8 * i))
			n++
		}
	}
	return n, nil
}
