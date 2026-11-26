package edge

import "github.com/0x3e4/tempeh/internal/campaign"

// knower is what the hosts' good traffic knows, for what is new in an
// attack; nil without learning (a nil *learn.Learner in the interface
// would not be nil).
func (s *Server) knower() campaign.Knower {
	if s.Learn == nil {
		return nil
	}
	return s.Learn
}
