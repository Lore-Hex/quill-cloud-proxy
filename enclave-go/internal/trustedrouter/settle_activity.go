package trustedrouter

import (
	"context"
	"fmt"
	"math"
	"net/netip"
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
// A fault in any of it refuses the whole settle, which is then sent again without
// it (dropActivity). So what breaks a rule of the reader's is left out here. The
// rules are quill-router's services/settle_activity.py.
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
	elapsed, firstToken := usage.ElapsedSeconds, usage.FirstTokenSeconds
	if usage.AnsweredSeconds > 0 {
		elapsed, firstToken = usage.AnsweredSeconds, usage.AnsweredFirstTokenSeconds
	}
	said := &settleActivity{
		V: 1, App: gatewayApp, FinishReason: "stop",
		ElapsedMS:        activityMilliseconds(elapsed),
		Synthetic:        saysSynthetic(usage.Metadata),
		GatewayRequestID: requestLogIDFromContext(ctx),
	}
	if firstToken > 0 {
		said.FirstTokenMS = activityMilliseconds(firstToken)
	}
	if reason := trimmed(usage.FinishReason); activityFinishReason.MatchString(reason) {
		said.FinishReason = reason
	} else if reason != "" {
		said.FinishReason = "unknown" // a provider's own words, and no "stop"
	}
	app := trimmed(usage.App)
	if app != "" && !strings.EqualFold(app, trustedSyntheticApp) && attributable(qtypes.OpenAIChatRequest{App: app}) {
		said.App = app
	}
	if user := trimmed(usage.User); attributable(qtypes.OpenAIChatRequest{User: user}) {
		said.User = user
	}
	if session := trimmed(usage.SessionID); attributable(qtypes.OpenAIChatRequest{SessionID: session}) {
		said.SessionID = session
	}
	if referer := trimmed(usage.HTTPReferer); attributable(qtypes.OpenAIChatRequest{HTTPReferer: referer}) && plainHost(referer) {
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

// trimmed takes the space off a text's ends as the reader does before it looks at
// it. Its language counts four separators as space that Go does not.
func trimmed(text string) string {
	return strings.TrimFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f })
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// plainHost takes the addresses whose host is a plain name or an IP address, with
// a port that exists. url.Parse takes more, and what the reader's parser makes of
// the rest differs: brackets in a name, zones, letters that Unicode counts as
// another form of a sign. A true host in such letters loses its address alone.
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
	host := parsed.Hostname()
	if strings.HasPrefix(parsed.Host, "[") {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Zone() == ""
	}
	return plainName.MatchString(host)
}

// activityMilliseconds is a whole number from 1 to a day's.
func activityMilliseconds(seconds float64) int64 {
	if !(seconds > 0) { // also what is no number
		return 1
	}
	return int64(math.RoundToEven(min(max(seconds*1000, 1), 86_400_000)))
}

// saysSynthetic reads the mark of our own monitor's requests as the control
// plane reads it on the older wire (storage_models.is_synthetic_metadata).
func saysSynthetic(metadata map[string]any) bool {
	switch strings.ToLower(trimmed(fmt.Sprint(metadata["trustedrouter_synthetic"]))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
