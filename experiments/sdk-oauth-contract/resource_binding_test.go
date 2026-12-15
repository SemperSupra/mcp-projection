// Public synthetic protocol observer; used only with the pinned public SDK tests.
// No real accounts, services, callbacks, or credentials.
package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/internal/oauthtest"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

type syntheticObserverTransport func(*http.Request) (*http.Response, error)

func (f syntheticObserverTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPublicSyntheticResourceBinding(t *testing.T) {
	as := oauthtest.NewFakeAuthorizationServer(oauthtest.Config{
		RegistrationConfig: &oauthtest.RegistrationConfig{DynamicClientRegistrationEnabled: true},
	})
	as.Start(t)
	mux := http.NewServeMux()
	rs := httptest.NewServer(mux)
	defer rs.Close()
	resource := rs.URL + "/fixture"
	prm := rs.URL + "/.well-known/oauth-protected-resource/fixture"
	mux.Handle("/.well-known/oauth-protected-resource/fixture", ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource: resource, AuthorizationServers: []string{as.URL()},
	}))
	issuer, err := url.Parse(as.URL())
	if err != nil { t.Fatal("invalid fixture issuer") }
	rsURL, err := url.Parse(rs.URL)
	if err != nil { t.Fatal("invalid fixture resource") }
	const callback = "http://127.0.0.1:7777/callback"
	var mu sync.Mutex
	var registered, exchanged, fetched int
	var challenge string
	wire := &http.Transport{}
	defer wire.CloseIdleConnections()
	client := &http.Client{
		Timeout: 5*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: syntheticObserverTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Scheme != "http" || (req.URL.Host != issuer.Host && req.URL.Host != rsURL.Host) {
				return nil, errors.New("non-fixture network destination")
			}
			if req.URL.Host == issuer.Host && req.Method == http.MethodPost &&
				(req.URL.Path == "/register" || req.URL.Path == "/token") {
				if req.Body == nil { return nil, errors.New("missing synthetic request body") }
				data, err := io.ReadAll(io.LimitReader(req.Body, 65537))
				req.Body.Close()
				if err != nil || len(data) > 65536 { return nil, errors.New("synthetic body unavailable or oversized") }
				req = req.Clone(req.Context())
				req.Body = io.NopCloser(bytes.NewReader(data))
				mu.Lock()
				defer mu.Unlock()
				switch req.URL.Path {
				case "/register":
					var v struct { RedirectURIs []string `json:"redirect_uris"` }
					if err := json.Unmarshal(data, &v); err != nil || len(v.RedirectURIs) != 1 || v.RedirectURIs[0] != callback {
						return nil, errors.New("registration redirect not exact")
					}
					registered++
				case "/token":
					v, err := url.ParseQuery(string(data))
					digest := sha256.Sum256([]byte(v.Get("code_verifier")))
					if err != nil || len(v["resource"]) != 1 || v.Get("resource") != resource ||
						v.Get("redirect_uri") != callback || v.Get("grant_type") != "authorization_code" ||
						v.Get("code") == "" || v.Get("code_verifier") == "" ||
						challenge == "" || base64.RawURLEncoding.EncodeToString(digest[:]) != challenge {
						return nil, errors.New("token request resource, redirect, or PKCE binding mismatch")
					}
					exchanged++
				}
			}
			return wire.RoundTrip(req)
		}),
	}
	handler, err := NewAuthorizationCodeHandler(&AuthorizationCodeHandlerConfig{
		Client: client,
		RedirectURL: callback,
		DynamicClientRegistrationConfig: &DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{RedirectURIs: []string{callback}},
		},
		AuthorizationCodeFetcher: func(ctx context.Context, args *AuthorizationArgs) (*AuthorizationResult, error) {
			u, err := url.Parse(args.URL)
			if err != nil || u.Host != issuer.Host || u.Scheme != "http" || u.Path != "/authorize" {
				return nil, errors.New("unexpected synthetic authorization destination")
			}
			v := u.Query()
			if len(v["resource"]) != 1 || v.Get("resource") != resource ||
				v.Get("redirect_uri") != callback || v.Get("state") == "" ||
				v.Get("code_challenge_method") != "S256" || v.Get("code_challenge") == "" {
				return nil, errors.New("authorization request resource, redirect, or PKCE mismatch")
			}
			mu.Lock()
			challenge = v.Get("code_challenge")
			fetched++
			mu.Unlock()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, args.URL, nil)
			if err != nil { return nil, err }
			resp, err := client.Do(req)
			if err != nil { return nil, err }
			defer resp.Body.Close()
			loc, err := resp.Location()
			if err != nil || loc.Scheme+"://"+loc.Host+loc.Path != callback {
				return nil, errors.New("unexpected synthetic callback")
			}
			return &AuthorizationResult{Code:loc.Query().Get("code"), State:loc.Query().Get("state"), Iss:loc.Query().Get("iss")}, nil
		},
	})
	if err != nil { t.Fatal("synthetic client configuration rejected") }
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, resource, nil)
	resp := &http.Response{StatusCode:http.StatusUnauthorized, Header:make(http.Header), Body:http.NoBody, Request:req}
	resp.Header.Set("WWW-Authenticate", "Bearer resource_metadata=\""+prm+"\"")
	if err := handler.Authorize(ctx, req, resp); err != nil { t.Fatalf("synthetic authorization failed: %v", err) }
	ts, err := handler.TokenSource(ctx)
	if err != nil { t.Fatal("synthetic token source missing") }
	tok, err := ts.Token()
	if err != nil || tok == nil || tok.AccessToken == "" { t.Fatal("synthetic token unavailable") }
	mu.Lock()
	defer mu.Unlock()
	if registered != 1 || fetched != 1 || exchanged != 1 {
		t.Fatalf("unexpected synthetic exchange counts: registration=%d authorization=%d token=%d", registered, fetched, exchanged)
	}
	t.Log("EXACT_DCR_REDIRECT=PASS RFC8707_AUTH_AND_TOKEN=PASS S256_VERIFIER_BINDING=PASS")
}
