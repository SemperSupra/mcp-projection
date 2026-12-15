package mcp_test

import (
 "context"
 "errors"
 "fmt"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync"
 "sync/atomic"
 "testing"
 "time"

 "github.com/modelcontextprotocol/go-sdk/auth"
 "github.com/modelcontextprotocol/go-sdk/mcp"
 "golang.org/x/oauth2"
)

const syntheticResource = "https://example.invalid/mcp"

type grant struct {
 mu sync.Mutex
 principal string
 resource string
 activeRefresh string
 generation int
 revoked bool
 rotations int
 denials int
}

func (g *grant) refresh(old string) (*oauth2.Token, error) {
 g.mu.Lock()
 defer g.mu.Unlock()
 if g.revoked || old == "" || old != g.activeRefresh {
  g.denials++
  return nil, errors.New("invalid_grant")
 }
 g.generation++
 g.rotations++
 g.activeRefresh = fmt.Sprintf("%s-r%d", g.principal, g.generation)
 return &oauth2.Token{AccessToken: fmt.Sprintf("%s-a%d", g.principal, g.generation), RefreshToken: g.activeRefresh, TokenType: "Bearer", Expiry: time.Now().Add(time.Hour)}, nil
}

type rotatingSource struct { grant *grant; mu sync.Mutex; token *oauth2.Token }
func (s *rotatingSource) Token() (*oauth2.Token, error) {
 s.mu.Lock()
 defer s.mu.Unlock()
 if s.token != nil && s.token.Valid() { return s.token, nil }
 if s.token == nil { return nil, errors.New("missing synthetic grant") }
 next, err := s.grant.refresh(s.token.RefreshToken)
 if err != nil { return nil, err }
 s.token = next
 return next, nil
}

type testOAuthHandler struct { source oauth2.TokenSource }
func (h *testOAuthHandler) TokenSource(context.Context) (oauth2.TokenSource, error) { return h.source, nil }
func (h *testOAuthHandler) Authorize(context.Context, *http.Request, *http.Response) error { return errors.New("interactive authorization is outside this synthetic test") }

type recordingTransport struct { base http.RoundTripper; session atomic.Value }
func (t *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
 resp, err := t.base.RoundTrip(req)
 if err == nil {
  if id := resp.Header.Get("Mcp-Session-Id"); id != "" { t.session.Store(id) }
 }
 return resp, err
}

func TestPublicSyntheticSessionOwnershipAndBoundRefresh(t *testing.T) {
 ctx := context.Background()
 grants := map[string]*grant{}
 var endpoint string
 var effects atomic.Int64

 server := mcp.NewServer(&mcp.Implementation{Name: "synthetic-server", Version: "1"}, nil)
 mcp.AddTool(server, &mcp.Tool{Name: "effect"}, func(_ context.Context, _ *mcp.CallToolRequest, _ any) (*mcp.CallToolResult, map[string]bool, error) {
  effects.Add(1)
  return nil, map[string]bool{"ok": true}, nil
 })
 verifier := func(_ context.Context, token string, req *http.Request) (*auth.TokenInfo, error) {
  parts := strings.Split(token, "-")
  if len(parts) != 2 || req.URL.Path != "/mcp" { return nil, auth.ErrInvalidToken }
  principal := parts[0]
  g := grants[principal]
  if g == nil { return nil, auth.ErrInvalidToken }
  g.mu.Lock()
  defer g.mu.Unlock()
  if g.revoked || g.resource != syntheticResource || token != fmt.Sprintf("%s-a%d", principal, g.generation) { return nil, auth.ErrInvalidToken }
  return &auth.TokenInfo{UserID: principal, Scopes: []string{"tools:call"}, Expiration: time.Now().Add(time.Hour)}, nil
 }
 protected := auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{Scopes: []string{"tools:call"}})(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
 httpServer := httptest.NewServer(protected)
 defer httpServer.Close()
 endpoint = httpServer.URL + "/mcp"

 connect := func(principal string) (*mcp.ClientSession, *recordingTransport, *grant, *rotatingSource) {
  g := &grant{principal: principal, resource: syntheticResource, activeRefresh: principal + "-r0"}
  grants[principal] = g
  source := &rotatingSource{grant: g, token: &oauth2.Token{AccessToken: principal + "-a0", RefreshToken: g.activeRefresh, TokenType: "Bearer", Expiry: time.Now().Add(-time.Hour)}}
  transport := &recordingTransport{base: http.DefaultTransport}
  client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "1"}, nil)
  session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: &http.Client{Transport: transport}, OAuthHandler: &testOAuthHandler{source: source}, DisableStandaloneSSE: true}, nil)
  if err != nil { t.Fatalf("connect %s: %v", principal, err) }
  return session, transport, g, source
 }

 alice, aliceTransport, aliceGrant, aliceSource := connect("alice")
 defer alice.Close()
 bob, _, bobGrant, _ := connect("bob")
 defer bob.Close()
 if aliceTransport.session.Load() == nil { t.Fatal("Alice's initialized MCP session ID was not observed") }
 if _, err := alice.CallTool(ctx, &mcp.CallToolParams{Name: "effect"}); err != nil { t.Fatalf("Alice call: %v", err) }
 if _, err := bob.CallTool(ctx, &mcp.CallToolParams{Name: "effect"}); err != nil { t.Fatalf("Bob call: %v", err) }

 // A foreign principal presenting Alice's real stateful session is denied before tool dispatch.
 body := `{"jsonrpc":"2.0","id":991,"method":"tools/call","params":{"name":"effect","arguments":{}}}`
 stolen, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
 stolen.Header.Set("Authorization", "Bearer bob-a1")
 stolen.Header.Set("Mcp-Session-Id", aliceTransport.session.Load().(string))
 stolen.Header.Set("Mcp-Protocol-Version", "2025-03-26")
 stolen.Header.Set("Content-Type", "application/json")
 stolen.Header.Set("Accept", "application/json, text/event-stream")
 stolenResp, err := http.DefaultClient.Do(stolen)
 if err != nil { t.Fatal(err) }
 stolenResp.Body.Close()
 if stolenResp.StatusCode != http.StatusForbidden || effects.Load() != 2 { t.Fatalf("foreign session status=%d effects=%d", stolenResp.StatusCode, effects.Load()) }

 // The same principal's grant bound to another resource is denied with no effect.
 bobGrant.mu.Lock(); bobGrant.resource = "https://example.invalid/other"; bobGrant.mu.Unlock()
 wrongResource, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
 wrongResource.Header.Set("Authorization", "Bearer bob-a1")
 wrongResource.Header.Set("Mcp-Protocol-Version", "2025-03-26")
 wrongResource.Header.Set("Content-Type", "application/json")
 wrongResource.Header.Set("Accept", "application/json, text/event-stream")
 wrongResp, err := http.DefaultClient.Do(wrongResource)
 if err != nil { t.Fatal(err) }
 wrongResp.Body.Close()
 if wrongResp.StatusCode != http.StatusUnauthorized || effects.Load() != 2 { t.Fatalf("wrong resource status=%d effects=%d", wrongResp.StatusCode, effects.Load()) }
 bobGrant.mu.Lock(); bobGrant.resource = syntheticResource; bobGrant.mu.Unlock()

 // Concurrent calls use each SDK client session. The refresh source serializes rotation per principal.
 var wg sync.WaitGroup
 errs := make(chan error, 40)
 for i := 0; i < 20; i++ {
  for _, session := range []*mcp.ClientSession{alice, bob} {
   wg.Add(1)
   go func(s *mcp.ClientSession) { defer wg.Done(); _, callErr := s.CallTool(ctx, &mcp.CallToolParams{Name: "effect"}); errs <- callErr }(session)
  }
 }
 wg.Wait(); close(errs)
 for err := range errs { if err != nil { t.Fatalf("concurrent call: %v", err) } }
 if aliceGrant.rotations != 1 || bobGrant.rotations != 1 { t.Fatalf("refresh rotations alice=%d bob=%d, want one each", aliceGrant.rotations, bobGrant.rotations) }

 if _, err := aliceGrant.refresh("alice-r0"); err == nil { t.Fatal("old refresh token replay accepted") }
 beforeRevocation := effects.Load()
 aliceGrant.mu.Lock(); aliceGrant.revoked = true; aliceGrant.mu.Unlock()
 aliceSource.mu.Lock(); aliceSource.token.Expiry = time.Now().Add(-time.Hour); aliceSource.mu.Unlock()
 if _, err := alice.CallTool(ctx, &mcp.CallToolParams{Name: "effect"}); err == nil { t.Fatal("revoked grant unexpectedly returned a token or tool result") }
 if effects.Load() != beforeRevocation { t.Fatal("revoked grant caused tool effect") }
 if aliceGrant.denials != 2 { t.Fatalf("refresh denials=%d, want replay + revoked grant", aliceGrant.denials) }
 if _, err := bob.CallTool(ctx, &mcp.CallToolParams{Name: "effect"}); err != nil { t.Fatalf("Bob recovery call after Alice revocation: %v", err) }
 t.Logf("C3_SESSION_OWNERSHIP=PASS EFFECTS=%d FOREIGN_SESSION_ZERO_EFFECT=PASS WRONG_RESOURCE_ZERO_EFFECT=PASS ROTATIONS_ALICE=%d ROTATIONS_BOB=%d REPLAY_DENIALS=%d REVOKED_ZERO_EFFECT=PASS BOB_RECOVERY=PASS", effects.Load(), aliceGrant.rotations, bobGrant.rotations, aliceGrant.denials)
}

