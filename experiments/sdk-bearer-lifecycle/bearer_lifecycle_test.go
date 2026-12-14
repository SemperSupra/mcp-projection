// Original public synthetic donor SDK middleware qualification.
// No real credential, identity, authorization service or external listener.
package auth_test

import (
 "context"
 "errors"
 "io"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync/atomic"
 "testing"
 "time"

 "github.com/modelcontextprotocol/go-sdk/auth"
)

func TestPublicSyntheticBearerLifecycle(t *testing.T) {
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
 defer cancel()
 var revoked atomic.Bool
 var checks,effects atomic.Int64
 now:=time.Now()
 verifier:=func(_ context.Context,token string,r *http.Request)(*auth.TokenInfo,error){
  checks.Add(1)
  if r.URL.Path!="/probe" {return nil,auth.ErrInvalidToken}
  info:=&auth.TokenInfo{UserID:"fixture-user",Scopes:[]string{"probe"},Expiration:now.Add(time.Hour)}
  switch token {
  case "fixture-live":
   if revoked.Load(){return nil,auth.ErrInvalidToken}
  case "fixture-replacement":
  case "fixture-expired":
   info.Expiration=now.Add(-time.Hour)
  case "fixture-expired-wrong-scope":
   info.Expiration=now.Add(-time.Hour);info.Scopes=[]string{"other"}
  case "fixture-missing-exp":
   info.Expiration=time.Time{}
  case "fixture-wrong-scope":
   info.Scopes=[]string{"other"}
  case "fixture-foreign-audience":
   return nil,auth.ErrInvalidToken
  case "fixture-unavailable":
   return nil,errors.New("synthetic verifier unavailable")
  default:
   return nil,auth.ErrInvalidToken
  }
  return info,nil
 }
 effect:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  info:=auth.TokenInfoFromContext(r.Context())
  if info==nil||info.UserID!="fixture-user"||r.URL.Path!="/probe"||r.Method!=http.MethodPost{
   w.WriteHeader(http.StatusInternalServerError);return
  }
  effects.Add(1)
  w.WriteHeader(http.StatusNoContent)
 })
 server:=httptest.NewServer(auth.RequireBearerToken(verifier,&auth.RequireBearerTokenOptions{Scopes:[]string{"probe"}})(effect))
 defer server.Close()
 wire:=&http.Transport{Proxy:nil}
 defer wire.CloseIdleConnections()
 client:=&http.Client{Transport:wire,Timeout:3*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 type trial struct{name,header,path string;status int;challenge string;effect,check int64}
 run:=func(x trial){
  t.Helper()
  beforeEffect,beforeCheck:=effects.Load(),checks.Load()
  req,err:=http.NewRequestWithContext(ctx,http.MethodPost,server.URL+x.path,nil)
  if err!=nil{t.Fatal(err)}
  if x.header!=""{req.Header.Set("Authorization",x.header)}
  resp,err:=client.Do(req)
  if err!=nil{t.Fatal(err)}
  body,err:=io.ReadAll(io.LimitReader(resp.Body,4096));resp.Body.Close()
  if err!=nil{t.Fatal(err)}
  if resp.StatusCode!=x.status{t.Fatalf("%s: status=%d want=%d",x.name,resp.StatusCode,x.status)}
  if x.challenge!=""&&!strings.Contains(resp.Header.Get("WWW-Authenticate"),x.challenge){t.Fatalf("%s: missing challenge",x.name)}
  if strings.Contains(string(body),"fixture-live")||strings.Contains(string(body),"fixture-replacement"){t.Fatalf("%s: token echoed",x.name)}
  if effects.Load()-beforeEffect!=x.effect||checks.Load()-beforeCheck!=x.check{t.Fatalf("%s: effect or verifier count mismatch",x.name)}
  t.Logf("CONTROL %s PASS status=%d effect=%d verifier=%d",x.name,x.status,x.effect,x.check)
 }
 for _,x:=range []trial{
  {"NO_TOKEN","","/probe",401,"",0,0},
  {"MALFORMED","Bearer","/probe",401,"",0,0},
  {"VALID","Bearer fixture-live","/probe",204,"",1,1},
  {"EXPIRED","Bearer fixture-expired","/probe",401,"invalid_token",0,1},
  {"EXPIRED_PRECEDES_SCOPE","Bearer fixture-expired-wrong-scope","/probe",401,"invalid_token",0,1},
  {"MISSING_EXPIRY","Bearer fixture-missing-exp","/probe",401,"invalid_token",0,1},
  {"INSUFFICIENT_SCOPE","Bearer fixture-wrong-scope","/probe",403,"insufficient_scope",0,1},
  {"FOREIGN_AUDIENCE_VERIFIER","Bearer fixture-foreign-audience","/probe",401,"invalid_token",0,1},
  {"WRONG_RESOURCE_VERIFIER","Bearer fixture-live","/other",401,"invalid_token",0,1},
  {"VERIFIER_UNAVAILABLE","Bearer fixture-unavailable","/probe",500,"",0,1},
 }{run(x)}
 revoked.Store(true)
 run(trial{"REVOKED_SAME_BEARER","Bearer fixture-live","/probe",401,"invalid_token",0,1})
 run(trial{"REVOKED_REPLAY","Bearer fixture-live","/probe",401,"invalid_token",0,1})
 run(trial{"REPLACEMENT","Bearer fixture-replacement","/probe",204,"",1,1})
 run(trial{"OLD_AFTER_REPLACEMENT","Bearer fixture-live","/probe",401,"invalid_token",0,1})
 if effects.Load()!=2||checks.Load()!=12{t.Fatalf("aggregate effect or verifier count mismatch: %d/%d",effects.Load(),checks.Load())}
 t.Log("NATIVE_BEARER_LIFECYCLE=PASS CONTROLS=14 EFFECTS=2 VERIFIER_CALLS=12")
}
