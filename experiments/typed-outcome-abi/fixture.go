// Public-only synthetic receipt fixture for pinned Go MCP SDK v1.2.0.
// No protected repository names, credentials, endpoints, or effects.
package fixture

import (
	"context"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Args struct {
	Scenario string `json:"scenario"`
}
type Receipt struct {
	State                  string `json:"state"`
	ProviderAttempt        string `json:"provider_attempt"`
	EffectObserved         bool   `json:"effect_observed"`
	ReconciliationRequired bool   `json:"reconciliation_required"`
	RetryAllowed           bool   `json:"retry_allowed"`
}
func receipt(state, attempt string, observed, reconcile bool) Receipt {
	return Receipt{State: state, ProviderAttempt: attempt, EffectObserved: observed, ReconciliationRequired: reconcile}
}
func server() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "typed-outcome-fixture", Version: "0.1.0"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "synthetic_outcome", Description: "Synthetic-only tool outcome contract, no external effects."},
		func(_ context.Context, _ *mcp.CallToolRequest, a Args) (*mcp.CallToolResult, Receipt, error) {
			switch a.Scenario {
			case "observed":
				return nil, receipt("OBSERVED_OK", "reply_matched", true, false), nil
			case "denied":
				return &mcp.CallToolResult{IsError: true}, receipt("BLOCKED", "not_attempted", false, false), nil
			case "unknown":
				return &mcp.CallToolResult{IsError: true}, receipt("UNKNOWN_EFFECT", "unknown_effect", false, true), nil
			case "audit_loss":
				return &mcp.CallToolResult{IsError: true}, receipt("RECONCILIATION_REQUIRED", "reply_matched", true, true), nil
			case "accepted_unobserved":
				return &mcp.CallToolResult{IsError: true}, receipt("DISPATCH_UNOBSERVED", "accepted_unobserved", false, true), nil
			case "legacy_go_error":
				// Negative control: tagged SDK v1.2.0 discards typed Out for a
				// nonnil Go handler error. No actual provider call is made.
				return nil, receipt("UNKNOWN_EFFECT", "unknown_effect", false, true), errors.New("synthetic application error")
			default:
				return &mcp.CallToolResult{IsError: true}, receipt("BLOCKED", "not_attempted", false, false), nil
			}
		})
	return s
}
func handler() http.Handler {
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server() },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	mux := http.NewServeMux()
	mux.Handle("/mcp", h)
	return mux
}
