// Original public synthetic OAuth/MCP transport composition test.
// All listeners and authorization responses belong to disposable local fixtures.
package auth_test

import (
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "net/http/httptest"
 "net/url"
 "sync"
 "sync/atomic"
 "testing"
 "time"

 "github.com/modelcontextprotocol/go-sdk/auth"
 "github.com/modelcontextprotocol/go-sdk/internal/oauthtest"
 "github.com/modelcontextprotocol/go-sdk/mcp"
 "github.com/modelcontextprotocol/go-sdk/oauthex"
)

type publicCompositionReply struct {
 Value string `json:"value"`
}

type publicCompositionWire func(*http.Request) (*http.Response,error)
func (f publicCompositionWire) RoundTrip(r *http.Request) (*http.Response,error) { return f(r) }

func TestPublicSyntheticMCPComposition(t *testing.T) {
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
 defer cancel()
 as:=oauthtest.NewFakeAuthorizationServer(oauthtest.Config{
  RegistrationConfig:&oauthtest.RegistrationConfig{DynamicClientRegistrationEnabled:true},
 })
 as.Start(t)

 var mu sync.Mutex
 var expectedState string
 var consumed bool
 received:=make(chan *auth.AuthorizationResult,1)
 var callbackHost string
 callbackServer:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store")
  w.Header().Set("Content-Type","text/plain")
  w.Header().Set("Referrer-Policy","no-referrer")
  if r.Host!=callbackHost || r.URL.Path!="/callback" || r.Method!=http.MethodGet {
   w.WriteHeader(http.StatusBadRequest);return
  }
  q,err:=url.ParseQuery(r.URL.RawQuery)
  if err!=nil || len(q["state"])!=1 || len(q["code"])!=1 || len(q["iss"])>1 || q.Get("error")!="" || q.Get("code")=="" {
   w.WriteHeader(http.StatusBadRequest);return
  }
  mu.Lock()
  defer mu.Unlock()
  if expectedState=="" || q.Get("state")!=expectedState || consumed {
   w.WriteHeader(http.StatusBadRequest);return
  }
  consumed=true
  received<-&auth.AuthorizationResult{Code:q.Get("code"),State:q.Get("state"),Iss:q.Get("iss")}
  w.WriteHeader(http.StatusOK)
  _,_=w.Write([]byte("Synthetic callback received."))
 }))
 defer callbackServer.Close()
 cb,err:=url.Parse(callbackServer.URL)
 if err!=nil { t.Fatal("bad callback fixture URL") }
 callbackHost=cb.Host
 callback:=callbackServer.URL+"/callback"

 var calls,denials,accepted atomic.Int64
 m:=mcp.NewServer(&mcp.Implementation{Name:"public-composition-fixture",Version:"0.1.0"},nil)
 mcp.AddTool(m,&mcp.Tool{Name:"probe",Description:"Return a fixed synthetic marker"},
  func(_ context.Context,_ *mcp.CallToolRequest,_ struct{})(*mcp.CallToolResult,publicCompositionReply,error){
   calls.Add(1)
   return nil,publicCompositionReply{Value:"synthetic-ok"},nil
  })
 stream:=mcp.NewStreamableHTTPHandler(func(*http.Request)*mcp.Server{return m},&mcp.StreamableHTTPOptions{Stateless:true,JSONResponse:true})
 mux:=http.NewServeMux()
 rs:=httptest.NewServer(mux)
 defer rs.Close()
 resource:=rs.URL+"/mcp"
 prm:=rs.URL+"/.well-known/oauth-protected-resource/mcp"
 mux.Handle("/.well-known/oauth-protected-resource/mcp",auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
  Resource:resource,AuthorizationServers:[]string{as.URL()},
 }))
 mux.Handle("/mcp",http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer test_access_token" {
   denials.Add(1)
   w.Header().Set("WWW-Authenticate","Bearer resource_metadata=\""+prm+"\"")
   w.WriteHeader(http.StatusUnauthorized)
   return
  }
  accepted.Add(1)
  stream.ServeHTTP(w,r)
 }))

 issuer,err:=url.Parse(as.URL())
 if err!=nil { t.Fatal("bad issuer fixture URL") }
 ru,err:=url.Parse(rs.URL)
 if err!=nil { t.Fatal("bad resource fixture URL") }
 wire:=&http.Transport{}
 defer wire.CloseIdleConnections()
 client:=&http.Client{Timeout:5*time.Second,
  CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},
  Transport:publicCompositionWire(func(req *http.Request)(*http.Response,error){
   if req.URL.Scheme!="http" || (req.URL.Host!=issuer.Host && req.URL.Host!=ru.Host && req.URL.Host!=callbackHost) {
    return nil,errors.New("non-fixture network destination")
   }
   return wire.RoundTrip(req)
  }),
 }
 getStatus:=func(raw string)(int,error){
  req,err:=http.NewRequestWithContext(ctx,http.MethodGet,raw,nil)
  if err!=nil{return 0,err}
  resp,err:=client.Do(req)
  if err!=nil{return 0,err}
  defer resp.Body.Close()
  return resp.StatusCode,nil
 }
 if code,err:=getStatus(resource);err!=nil || code!=401 || calls.Load()!=0 {t.Fatal("unauthenticated negative failed")}

 var browserCalls atomic.Int64
 handler,err:=auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
  Client:client,RedirectURL:callback,
  DynamicClientRegistrationConfig:&auth.DynamicClientRegistrationConfig{
   Metadata:&oauthex.ClientRegistrationMetadata{RedirectURIs:[]string{callback}},
  },
  AuthorizationCodeFetcher:func(ctx context.Context,args *auth.AuthorizationArgs)(*auth.AuthorizationResult,error){
   browserCalls.Add(1)
   u,err:=url.Parse(args.URL)
   if err!=nil || u.Host!=issuer.Host || u.Scheme!="http" || u.Path!="/authorize" {
    return nil,errors.New("unexpected fixture authorization destination")
   }
   query:=u.Query()
   if query.Get("resource")!=resource || query.Get("redirect_uri")!=callback ||
      query.Get("code_challenge_method")!="S256" || query.Get("state")=="" {
    return nil,errors.New("synthetic authorization binding mismatch")
   }
   mu.Lock();expectedState=query.Get("state");mu.Unlock()
   if status,err:=getStatus(callback+"?code=synthetic&state=wrong");err!=nil || status!=400 {
    return nil,errors.New("wrong-state negative failed")
   }
   if status,err:=getStatus(callback+"?code=synthetic&state="+url.QueryEscape(query.Get("state"))+"&state=extra");err!=nil || status!=400 {
    return nil,errors.New("duplicate-state negative failed")
   }
   req,err:=http.NewRequestWithContext(ctx,http.MethodGet,args.URL,nil)
   if err!=nil{return nil,err}
   resp,err:=client.Do(req)
   if err!=nil{return nil,err}
   defer resp.Body.Close()
   loc,err:=resp.Location()
   if err!=nil || loc.Scheme+"://"+loc.Host+loc.Path!=callback {
    return nil,errors.New("unexpected callback target")
   }
   if status,err:=getStatus(loc.String());err!=nil || status!=200 {
    return nil,errors.New("actual loopback callback failed")
   }
   if status,err:=getStatus(loc.String());err!=nil || status!=400 {
    return nil,errors.New("duplicate callback not rejected")
   }
   select {
   case v:=<-received:return v,nil
   case <-ctx.Done():return nil,ctx.Err()
   }
  },
 })
 if err!=nil {t.Fatal("fixture handler configuration rejected")}
 transport:=&mcp.StreamableClientTransport{Endpoint:resource,HTTPClient:client,OAuthHandler:handler,DisableStandaloneSSE:true,MaxRetries:-1}
 session,err:=mcp.NewClient(&mcp.Implementation{Name:"public-composition-client",Version:"0.1.0"},nil).Connect(ctx,transport,nil)
 if err!=nil {t.Fatalf("native fixture MCP connection failed: %v",err)}
 defer session.Close()
 tools,err:=session.ListTools(ctx,nil)
 if err!=nil || len(tools.Tools)!=1 || tools.Tools[0].Name!="probe" {t.Fatal("unexpected synthetic tool catalog")}
 result,err:=session.CallTool(ctx,&mcp.CallToolParams{Name:"probe",Arguments:map[string]any{}})
 if err!=nil || result==nil || result.IsError {t.Fatal("synthetic tool call failed")}
 var out publicCompositionReply
 raw,err:=json.Marshal(result.StructuredContent)
 if err!=nil || json.Unmarshal(raw,&out)!=nil || out.Value!="synthetic-ok" || calls.Load()!=1 {
  t.Fatal("synthetic result or invocation count mismatch")
 }
 if browserCalls.Load()!=1 || denials.Load()<2 || accepted.Load()==0 {t.Fatal("synthetic transport sequence mismatch")}
 t.Log("ACTUAL_LOOPBACK_CALLBACK=PASS WRONG_AND_DUPLICATE_STATE=PASS CALLBACK_REPLAY_DENIED=PASS MCP_401_AUTH_INITIALIZE_LIST_CALL=PASS UNAUNTHENTICATED_DENIAL=PASS")
}
