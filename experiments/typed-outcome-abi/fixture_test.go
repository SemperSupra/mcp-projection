package fixture

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRealStreamableHTTPStructuredOutcome(t *testing.T) {
	srv := httptest.NewServer(handler())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "original-native-probe", Version: "0.1.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp"}, nil)
	if err != nil { t.Fatalf("initialize: %v", err) }
	defer session.Close()
	list, err := session.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != "synthetic_outcome" {
		t.Fatalf("unexpected tools/list: %+v %v", list, err)
	}

	cases := []struct {
		scenario string
		state string
		attempt string
		isError bool
		observed bool
		reconcile bool
		legacy bool
	}{
		{"observed", "OBSERVED_OK", "reply_matched", false, true, false, false},
		{"denied", "BLOCKED", "not_attempted", true, false, false, false},
		{"unknown", "UNKNOWN_EFFECT", "unknown_effect", true, false, true, false},
		{"audit_loss", "RECONCILIATION_REQUIRED", "reply_matched", true, true, true, false},
		{"accepted_unobserved", "DISPATCH_UNOBSERVED", "accepted_unobserved", true, false, true, false},
		{"legacy_go_error", "UNKNOWN_EFFECT", "unknown_effect", true, false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.scenario, func(t *testing.T) {
			res, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name: "synthetic_outcome", Arguments: map[string]any{"scenario": tc.scenario},
			})
			if err != nil || res == nil || res.IsError != tc.isError {
				t.Fatalf("protocol/result mismatch: %+v %v", res, err)
			}
			if tc.legacy {
				if res.StructuredContent != nil {
					t.Fatalf("negative control unexpectedly preserved typed Out: %s", tc.scenario)
				}
				t.Log("LEGACY_GO_ERROR_DROPS_OUT=PASS")
				return
			}
			if res.StructuredContent == nil || len(res.Content) == 0 {
				t.Fatalf("lost structured/text tool receipt: %+v", res)
			}
			raw, err := json.Marshal(res.StructuredContent)
			if err != nil { t.Fatal(err) }
			var got Receipt
			if err = json.Unmarshal(raw, &got); err != nil { t.Fatal(err) }
			if got.State != tc.state || got.ProviderAttempt != tc.attempt ||
				got.EffectObserved != tc.observed ||
				got.ReconciliationRequired != tc.reconcile || got.RetryAllowed {
				t.Fatalf("unsafe or lost outcome: %+v", got)
			}
			for _, content := range res.Content {
				if txt, ok := content.(*mcp.TextContent); ok && strings.Contains(txt.Text, "secret-fixture-value") {
					t.Fatal("sentinel credential echoed")
				}
			}
			t.Logf("TYPED_OUTCOME=%s RESULT=%s IsError=%t observed=%t reconciliation=%t retry=false",
				tc.scenario, got.State, res.IsError, got.EffectObserved, got.ReconciliationRequired)
		})
	}
}
