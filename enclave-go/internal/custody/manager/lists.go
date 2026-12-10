package manager

import (
	"context"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func (m *Manager) listsLoop(ctx context.Context) {
	// Fetch immediately at start so the instance can accept its first list
	// right away, then every two minutes.
	for {
		if ctx.Err() != nil {
			return
		}
		m.loopPass("lists")
		m.fetchAndOfferLists(ctx)
		// This is a fixed two-minute delay after the fetch (up to 45s), not
		// an absolute deadline. The pass sample only gates the fetch budget.
		if !m.waitLoop(ctx, "lists", listFetchInterval) {
			return
		}
	}
}

// refreshListOnDemand is passed to custody.NewHandoff as RefreshList. It uses
// the same two-per-minute rate limiter as scheduled fetches.
func (m *Manager) refreshListOnDemand(ctx context.Context) {
	m.fetchLists(ctx)
}

func (m *Manager) allowListFetch() bool {
	now := m.now()
	m.listFetchMu.Lock()
	defer m.listFetchMu.Unlock()
	kept := m.listFetchTimes[:0]
	for _, at := range m.listFetchTimes {
		if now.Sub(at) < listRefreshWindow {
			kept = append(kept, at)
		}
	}
	m.listFetchTimes = kept
	if len(m.listFetchTimes) >= listMaxFetchesPerWindow {
		return false
	}
	m.listFetchTimes = append(m.listFetchTimes, now)
	return true
}

// fetchAndOfferLists is the scheduled fetch, also used by loop-pass tests.
func (m *Manager) fetchAndOfferLists(ctx context.Context) {
	m.fetchLists(ctx)
}

func (m *Manager) fetchLists(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if !m.allowListFetch() {
		return
	}
	fetchCtx, cancel := context.WithTimeout(ctx, fetchListsTimeout)
	pairs, err := m.opts.FetchLists(fetchCtx)
	cancel()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		m.counts.countOpError("fetch_lists")
		return
	}
	for _, pair := range pairs {
		if ctx.Err() != nil {
			return
		}
		listDocument := pair.Document
		listBundle := pair.Bundle
		adopted, offerErr := m.lists.Offer(ctx, listDocument, listBundle)
		if ctx.Err() != nil {
			return
		}
		if adopted {
			if parsed, parseErr := custody.ParseCustodyList(listDocument); parseErr == nil {
				m.logf("custody.list_accepted issued_at=%d digests=%d", parsed.IssuedAt(), len(parsed.Digests()))
			}
			m.wakeListAccepted()
			m.wakeDoc()
			continue
		}
		if offerErr != nil {
			if reason := custody.RefusalReason(offerErr); reason != "" {
				m.counts.addListRefusal(reason)
			} else {
				m.counts.countOpError("offer_list")
			}
		}
	}
}
