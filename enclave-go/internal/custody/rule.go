package custody

// RecipientRule decides whether an attested instance may receive the epochs
// bound to the rule. Every epoch record carries the id of the rule it was
// made under. A holder exports an epoch only under that epoch's rule, and a
// build that does not implement a rule neither imports nor exports its
// epochs, so a stricter rule can be added later without a format change.
type RecipientRule interface {
	// ID is the rule id carried in epoch records.
	ID() string
	// Allow returns nil if recipient may receive an epoch bound to this
	// rule, given the holder's accepted, unexpired custody list.
	Allow(recipient PeerEvidence, list *CustodyList) error
}

// releaseListRule is release-list-v1: the recipient's image digest must be
// named in the holder's accepted custody list.
type releaseListRule struct{}

func (releaseListRule) ID() string { return RuleReleaseListV1 }

func (releaseListRule) Allow(recipient PeerEvidence, list *CustodyList) error {
	if list == nil || !list.Contains(recipient.ImageDigest) {
		return refuse(ReasonDigestNotListed)
	}
	return nil
}

// ruleByID returns the rule this build implements under id. The set is
// compiled in; nothing at run time adds to it.
func ruleByID(id string) (RecipientRule, bool) {
	if id == RuleReleaseListV1 {
		return releaseListRule{}, true
	}
	return nil, false
}
