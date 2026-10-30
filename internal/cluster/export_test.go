package cluster

import "context"

// Round runs one exchange, as Run does every sync interval.
func (c *Cluster) Round(ctx context.Context) { c.round(ctx) }
