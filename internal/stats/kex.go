package stats

// TLSGroups are the key exchange groups the TLS connections agreed
// (x25519, X25519MLKEM768): a handful, as tempeh picks from its own.
const TLSGroups = "tls_groups"

// Kex counts the requests of a minute or a day by how their TLS key
// exchange went, where tempeh ended TLS itself: post-quantum, classical
// though the client offered a post-quantum group, or classical.
type Kex struct {
	PQ        uint64 `json:"tls_pq,omitempty"`
	Offered   uint64 `json:"tls_pq_offered,omitempty"`
	Classical uint64 `json:"tls_classical,omitempty"`
}

func (k *Kex) add(o *Observation) {
	switch {
	case o.TLSGroup == "":
	case o.TLSPQ:
		k.PQ++
	case o.TLSPQOffered:
		k.Offered++
	default:
		k.Classical++
	}
}

func (k Kex) total(t map[string]uint64) {
	t["tls_pq"] += k.PQ
	t["tls_pq_offered"] += k.Offered
	t["tls_classical"] += k.Classical
}

func (p *Point) addKex(k Kex) {
	p.TLSPQ += k.PQ
	p.TLSPQOffered += k.Offered
	p.TLSClassical += k.Classical
}
