// Original public synthetic stateful MCP principal/session isolation experiment.
// Uses the pinned donor SDK and loopback transport only; no provider accounts or credentials.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

const publicSyntheticResource = "https://example.invalid/mcp"

type publicSyntheticGrant struct {
	principal string
	resource  string
	revoked   bool
	expires   time.Time
}

type publicSyntheticBearer struct {
	mu     sync.RWMutex
	token  string
	wire   *http.Transport
}

func (b *publicSyntheticBearer) set(token string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.token = token
}

func (b *publicSyntheticBearer) RoundTrip(req *http.Request) (*http.Response, error) {
	b.mu.RLock()
	token := b.token
	b.mu.RUnlock()
	copy := req.Clone(req.Context())
	copy.Header = req.Header.Clone()
	copy.Header.Set("Authorization", "Bearer "+token)
	return b.wire.RoundTrip(copy)
}

func TestPublicSyntheticPrincipalSessionIsolation(t *testing.T) {
	var (
		mu      sync.Mutex
		grants  = map[string]*publicSyntheticGrant{
			"fixture-a-old": {principal: "principal-a", resource: publicSyntheticResource, expires: time.Now().Add(time.Hour)},
			"fixture-b-old": {principal: "principal-b", resource: publicSyntheticResource, expires: time.Now().Add(time.Hour)},
			"fixture-b-new": {principal: "principal-b", resource: publicSyntheticResource, expires: time.Now().Add(time.Hour)},
			"fixture-wrong-resource": {principal: "principal-b", resource: "https://other.invalid/mcp", expires: time.Now().Add(time.Hour)},
		}
		effects = map[string]int{}
	)
	verify := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		mu.Lock()
		defer mu.Unlock()
		grant, ok := grants[token]
		if !ok || grant.revoked || time.Now().After(grant.expires) || grant.resource != publicSyntheticResource {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{
			Scopes: []string{"tool:call"},
			Expiration: grant.expires,
			UserID: grant.principal,
		}, nil
	}

	wire := &http.Transport{Proxy: nil}
	defer wire.CloseIdleConnections()
	server := NewServer(&Implementation{Name: "synthetic-session-isolation", Version: "1.0.0"}, nil)
	AddTool(server, &Tool{Name: "record"}, func(ctx context.Context, _ *CallToolRequest, _ map[string]any) (*CallToolResult, any, error) {
		info := auth.TokenInfoFromContext(ctx)
		if info == nil || info.UserID == "" {
			return nil, nil, fmt.Errorf("authenticated principal missing")
		}
		mu.Lock()
		effects[info.UserID]++
		mu.Unlock()
		return &CallToolResult{Content: []Content{&TextContent{Text: info.UserID}}}, nil, nil
	})
	handler := NewStreamableHTTPHandler(func(*http.Request) *Server { return server }, nil)
	authenticated := auth.RequireBearerToken(verify, &auth.RequireBearerTokenOptions{Scopes: []string{"tool:call"}})(handler)
	httpServer := httptest.NewServer(authenticated)
	defer httpServer.Close()

	transportA := &publicSyntheticBearer{token: "fixture-a-old", wire: wire}
	transportB := &publicSyntheticBearer{token: "fixture-b-old", wire: wire}
	connect := func(name string, transport *publicSyntheticBearer) *ClientSession {
		t.Helper()
		client := NewClient(&Implementation{Name: name, Version: "1.0.0"}, nil)
		session, err := client.Connect(context.Background(), &StreamableClientTransport{
			Endpoint: httpServer.URL,
			HTTPClient: &http.Client{Transport: transport},
		}, nil)
		if err != nil {
			t.Fatalf("%s connect: %v", name, err)
		}
		if session.ID() == "" {
			t.Fatalf("%s did not receive a stateful session ID", name)
		}
		return session
	}
	sessionA := connect("principal-a-client", transportA)
	defer sessionA.Close()
	sessionB := connect("principal-b-client", transportB)
	defer sessionB.Close()

	call := func(session *ClientSession, want string) error {
		t.Helper()
		result, err := session.CallTool(context.Background(), &CallToolParams{Name: "record", Arguments: map[string]any{}})
		if err != nil {
			return err
		}
		if len(result.Content) != 1 || result.Content[0].(*TextContent).Text != want {
			return fmt.Errorf("unexpected tool result for %s", want)
		}
		return nil
	}

	// Independent sessions make concurrent authorized calls.
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs <- call(sessionA, "principal-a") }()
	go func() { defer wg.Done(); errs <- call(sessionB, "principal-b") }()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	if effects["principal-a"] != 1 || effects["principal-b"] != 1 {
		t.Fatalf("own-session effects=%v, want one per principal", effects)
	}
	mu.Unlock()
	t.Log("CONCURRENT_OWN_SESSIONS=PASS EFFECTS=2")

	// Replay A's session ID with B's valid bearer token; the SDK's session
	// principal binding must reject the request before the tool executes.
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 41, "method": "tools/call",
		"params": map[string]any{"name": "record", "arguments": map[string]any{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, httpServer.URL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer fixture-b-old")
	req.Header.Set("Mcp-Session-Id", sessionA.ID())
	req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := (&http.Client{Transport: wire}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		t.Fatalf("foreign session replay unexpectedly succeeded: %d", resp.StatusCode)
	}
	mu.Lock()
	if effects["principal-a"] != 1 || effects["principal-b"] != 1 {
		t.Fatalf("foreign session replay caused an effect: %v", effects)
	}
	mu.Unlock()
	t.Logf("FOREIGN_SESSION_REPLAY=DENIED HTTP=%d EFFECT_DELTA=0", resp.StatusCode)

	// A token for another resource is rejected before session creation.
	wrongClient := NewClient(&Implementation{Name: "wrong-resource-client", Version: "1.0.0"}, nil)
	_, err = wrongClient.Connect(context.Background(), &StreamableClientTransport{
		Endpoint: httpServer.URL,
		HTTPClient: &http.Client{Transport: &publicSyntheticBearer{token: "fixture-wrong-resource", wire: wire}},
	}, nil)
	if err == nil {
		t.Fatal("wrong-resource token unexpectedly initialized a session")
	}
	t.Log("WRONG_RESOURCE=DENIED")

	// Revocation blocks the old grant without a tool effect. A replacement
	// token for the same principal and resource recovers the existing session.
	mu.Lock()
	grants["fixture-b-old"].revoked = true
	mu.Unlock()
	if err := call(sessionB, "principal-b"); err == nil {
		t.Fatal("revoked bearer unexpectedly called a tool")
	}
	mu.Lock()
	if effects["principal-b"] != 1 {
		t.Fatalf("revoked token caused an effect: %v", effects)
	}
	mu.Unlock()
	t.Log("REVOKED_OLD_GRANT=DENIED EFFECT_DELTA=0")

	transportB.set("fixture-b-new")
	if err := call(sessionB, "principal-b"); err == nil {
		t.Fatal("revoked session unexpectedly recovered in place")
	}
	sessionBRecovered := connect("principal-b-restarted-client", transportB)
	defer sessionBRecovered.Close()
	if sessionBRecovered.ID() == sessionB.ID() {
		t.Fatal("replacement grant reused the revoked session identity")
	}
	if err := call(sessionBRecovered, "principal-b"); err != nil {
		t.Fatalf("fresh same-principal session did not recover: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if effects["principal-a"] != 1 || effects["principal-b"] != 2 {
		t.Fatalf("final independent effect counters=%v, want A=1 B=2", effects)
	}
	t.Log("REPLACEMENT_GRANT_NEW_SESSION_RECOVERY=PASS OLD_SESSION_FAIL_CLOSED=PASS FINAL_EFFECTS_A=1_B=2")
}
