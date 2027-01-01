package trustedrouter

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// settleActivity is what an async-v1 settle says of its request beside what it
// used: who asked, how long it took and how it ended. buildSettleBody says the
// same facts on the older wire. It prices nothing, and no word of a prompt or an
// answer is in it. It is sent only when the request's own authorization said
// that it is read (Authorization.SettlementActivity): a control plane that
// doesn't know it refuses the settle.
//
// A fault in any of it refuses the whole settle, which then goes on the older
// wire. So what breaks a rule of the reader's is left out here. The rules are
// quill-router's services/settle_activity.py.
type settleActivity struct {
	V                int            `json:"v"`
	App              string         `json:"app"`
	FinishReason     string         `json:"finish_reason"`
	ElapsedMS        int64          `json:"elapsed_ms"`
	FirstTokenMS     int64          `json:"first_token_ms,omitempty"`
	Synthetic        bool           `json:"synthetic,omitempty"`
	User             string         `json:"user,omitempty"`
	SessionID        string         `json:"session_id,omitempty"`
	HTTPReferer      string         `json:"http_referer,omitempty"`
	AppCategories    []string       `json:"app_categories,omitempty"`
	GatewayRequestID string         `json:"gateway_request_id,omitempty"`
	Client           map[string]any `json:"client,omitempty"`
}

var activityFinishReason = regexp.MustCompile(`^[!-~]{1,64}$`)

func settleActivityOf(ctx context.Context, usage Usage) *settleActivity {
	said := &settleActivity{
		V: 1, App: gatewayApp, FinishReason: "stop",
		ElapsedMS:        activityMilliseconds(usage.ElapsedSeconds),
		Synthetic:        saysSynthetic(usage.Metadata),
		GatewayRequestID: requestLogIDFromContext(ctx),
	}
	if usage.FirstTokenSeconds > 0 {
		said.FirstTokenMS = activityMilliseconds(usage.FirstTokenSeconds)
	}
	if reason := strings.TrimSpace(usage.FinishReason); activityFinishReason.MatchString(reason) {
		said.FinishReason = reason
	} else if reason != "" {
		said.FinishReason = "unknown" // a provider's own words, and no "stop"
	}
	// The reader takes the space off a text's ends before it looks at it.
	app := strings.TrimSpace(usage.App)
	if app != "" && !strings.EqualFold(app, trustedSyntheticApp) && attributable(qtypes.OpenAIChatRequest{App: app}) {
		said.App = app
	}
	if user := strings.TrimSpace(usage.User); attributable(qtypes.OpenAIChatRequest{User: user}) {
		said.User = user
	}
	if session := strings.TrimSpace(usage.SessionID); attributable(qtypes.OpenAIChatRequest{SessionID: session}) {
		said.SessionID = session
	}
	if referer := strings.TrimSpace(usage.HTTPReferer); attributable(qtypes.OpenAIChatRequest{HTTPReferer: referer}) && plainHost(referer) {
		said.HTTPReferer = referer
	}
	if attributable(qtypes.OpenAIChatRequest{AppCategories: usage.AppCategories}) {
		said.AppCategories = usage.AppCategories
	}
	if client := ClientContextFromContext(ctx); client != nil && client.Validate() == nil {
		said.Client = client.AsBody()
	}
	return said
}

// attributable says whether a request may say this of itself: one rule, which it
// was held to before it was authorized too.
func attributable(said qtypes.OpenAIChatRequest) bool { return said.ValidateAttribution() == nil }

// plainHost leaves out the addresses that url.Parse takes and the reader's parser
// does not: a port past the last one, and a host with a letter that Unicode
// counts as another form of a sign with a meaning there. Of the hosts with a
// letter outside ASCII it takes none, which costs a true one its address alone.
func plainHost(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil {
		return false
	}
	if port := parsed.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	return !strings.ContainsFunc(parsed.Host, func(r rune) bool { return r > unicode.MaxASCII })
}

// activityMilliseconds is a whole number from 1 to a day's.
func activityMilliseconds(seconds float64) int64 {
	return int64(math.RoundToEven(min(max(seconds*1000, 1), 86_400_000)))
}

// saysSynthetic reads the mark of our own monitor's requests as the control
// plane reads it on the older wire (storage_models.is_synthetic_metadata).
func saysSynthetic(metadata map[string]any) bool {
	switch strings.ToLower(strings.TrimSpace(fmt.Sprint(metadata["trustedrouter_synthetic"]))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
