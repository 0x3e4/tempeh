package cluster

import (
	"crypto/rand"
	"sync/atomic"
)

// hashKey keys Hash. Workers that merge counts share it (SetHashKey).
var hashKey atomic.Pointer[[]byte]

func init() {
	k := make([]byte, 16)
	_, _ = rand.Read(k)
	hashKey.Store(&k)
}

// SetHashKey sets the key of Hash; every worker of a cluster needs the
// same one, or the counts they merge don't add up.
func SetHashKey(k []byte) {
	k = append([]byte(nil), k...)
	hashKey.Store(&k)
}

// Hash is a keyed 64-bit hash for counts the workers merge: the distinct
// paths of a client, the distinct clients and URIs of a swarm. The same
// input hashes the same on every worker, and nobody without the key can
// pick inputs that count as fewer than they are.
func Hash[T string | []byte](data T) uint64 {
	const prime = 1099511628211
	h := uint64(14695981039346656037) // FNV-1a
	for _, c := range *hashKey.Load() {
		h ^= uint64(c)
		h *= prime
	}
	for i := 0; i < len(data); i++ {
		h ^= uint64(data[i])
		h *= prime
	}
	// splitmix64's finalizer: FNV's high bits alone spread poorly, and
	// HyperLogLog picks its registers by them.
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}
