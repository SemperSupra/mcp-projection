// Original public synthetic OAuth refresh rotation experiment.
// Uses the pinned donor's real exchange and token source, no account or credential.
package auth

import (
 "context"
 "encoding/json"
 "fmt"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "sync"
 "testing"
 "time"

 "github.com/modelcontextprotocol/go-sdk/oauthex"
 "golang.org/x/oauth2"
)

func TestPublicSyntheticRefreshRotation(t *testing.T) {
 const resource="https://example.invalid/synthetic-mcp"
 const verifier="fixture-verifier-0123456789012345678901234567890123456789"
 var mu sync.Mutex
 exchanges,attempts,rotations,denials,resourcePresent,resourceAbsent:=0,0,0,0,0,0
 active:=""
 revoked:=false
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  mu.Lock()
  defer mu.Unlock()
  w.Header().Set("Content-Type","application/json")
  deny:=func(code string){denials++;w.WriteHeader(http.StatusBadRequest);_ = json.NewEncoder(w).Encode(map[string]string{"error":code})}
  issue:=func(n int){
   _ = json.NewEncoder(w).Encode(map[string]any{"access_token":fmt.Sprintf("fixture-a%d",n),"refresh_token":fmt.Sprintf("fixture-r%d",n),"token_type":"Bearer","expires_in":1})
  }
  if r.Method!=http.MethodPost||r.URL.Path!="/token"||r.ParseForm()!=nil||r.Form.Get("client_id")!="fixture-client"{deny("invalid_request");return}
  switch r.Form.Get("grant_type") {
  case "authorization_code":
   exchanges++
   if exchanges!=1||r.Form.Get("resource")!=resource||r.Form.Get("code_verifier")!=verifier||r.Form.Get("code")!="fixture-code"{deny("invalid_request");return}
   active="fixture-r1"
   issue(1)
  case "refresh_token":
   attempts++
   // RFC 8707 permits resource omission on refresh; the synthetic AS binds
   // the rotating refresh grant to its original resource independently.
   if r.Form.Get("resource")==""{resourceAbsent++}else if r.Form.Get("resource")==resource{resourcePresent++}else{deny("invalid_target");return}
   if revoked||r.Form.Get("refresh_token")!=active||active==""{deny("invalid_grant");return}
   rotations++
   n:=rotations+1
   active=fmt.Sprintf("fixture-r%d",n)
   issue(n)
  default:deny("unsupported_grant_type")
  }
 }))
 defer server.Close()
 wire:=&http.Transport{Proxy:nil}
 defer wire.CloseIdleConnections()
 client:=&http.Client{Transport:wire,Timeout:3*time.Second}
 handler,err:=NewAuthorizationCodeHandler(&AuthorizationCodeHandlerConfig{
  RedirectURL:"http://localhost/callback",
  PreregisteredClient:&oauthex.ClientCredentials{ClientID:"fixture-client"},
  AuthorizationCodeFetcher:func(context.Context,*AuthorizationArgs)(*AuthorizationResult,error){return nil,fmt.Errorf("unexpected browser authorization")},
  Client:client,
 })
 if err!=nil{t.Fatal(err)}
 cfg:=&oauth2.Config{ClientID:"fixture-client",RedirectURL:"http://localhost/callback",Endpoint:oauth2.Endpoint{TokenURL:server.URL+"/token",AuthStyle:oauth2.AuthStyleInParams}}
 ctx,cancel:=context.WithCancel(context.Background())
 if err:=handler.exchangeAuthorizationCode(ctx,cfg,&authResult{AuthorizationResult:&AuthorizationResult{Code:"fixture-code"},usedCodeVerifier:verifier},resource);err!=nil{cancel();t.Fatal(err)}
 cancel()
 if ctx.Err()!=context.Canceled{t.Fatal("authorization context was not canceled")}
 ts,err:=handler.TokenSource(context.Background())
 if err!=nil||ts==nil{t.Fatal("missing token source")}
 next:=func(n int){
  t.Helper()
  tok,err:=ts.Token()
  if err!=nil||tok==nil||tok.AccessToken!=fmt.Sprintf("fixture-a%d",n)||tok.RefreshToken!=fmt.Sprintf("fixture-r%d",n){t.Fatalf("rotation %d failed: %v",n,err)}
  t.Logf("ROTATION_%d=PASS",n)
 }
 // The 1-second TTL is below the donor dependency's early-expiry margin;
 // deterministic refresh is exercised without wall-clock sleeps.
 next(2)
 old:=url.Values{"client_id":{"fixture-client"},"grant_type":{"refresh_token"},"refresh_token":{"fixture-r1"}}
 response,err:=client.Post(server.URL+"/token","application/x-www-form-urlencoded",strings.NewReader(old.Encode()))
 if err!=nil{t.Fatal(err)}
 response.Body.Close()
 if response.StatusCode!=400{t.Fatalf("old refresh replay status=%d",response.StatusCode)}
 t.Log("OLD_REFRESH_REPLAY_DENIED=PASS")
 next(3)
 mu.Lock();revoked=true;mu.Unlock()
 tok,err:=ts.Token()
 if err==nil||tok!=nil{t.Fatal("revoked refresh unexpectedly produced a token")}
 mu.Lock()
 defer mu.Unlock()
 if exchanges!=1||attempts!=4||rotations!=2||denials!=2||resourceAbsent+resourcePresent!=4{t.Fatalf("unexpected independent observer totals: exchange=%d attempts=%d rotations=%d denials=%d",exchanges,attempts,rotations,denials)}
 t.Logf("REFRESH_RESOURCE_OBSERVATION absent=%d present=%d",resourceAbsent,resourcePresent)
 t.Log("NATIVE_REFRESH_ROTATION=PASS EXCHANGES=1 REFRESH_ATTEMPTS=4 ROTATIONS=2 DENIALS=2 POST_CANCEL=PASS")
}
