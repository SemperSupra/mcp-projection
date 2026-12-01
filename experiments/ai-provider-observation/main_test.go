package main
import (
 "context"
 "encoding/json"
 "io"
 "net/http"
 "strings"
 "testing"
)
type roundTrip func(*http.Request)(*http.Response,error)
func (f roundTrip) RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func TestNormalize(t *testing.T) {
 cases:=[]struct{name,op,body,status string; count int; quote string}{
 {"router-zero","openrouter.models",`{"data":[{"id":"test/free","pricing":{"prompt":"0","completion":"0","request":"0"}}]}`,"OBSERVED_PAGE_ONLY",1,"ZERO_CATALOG_QUOTE_ONLY"},
 {"router-extra-charge","openrouter.models",`{"data":[{"id":"test/a","pricing":{"prompt":"0","completion":"0","request":"0.001"}}]}`,"OBSERVED_PAGE_ONLY",1,"NONZERO_CATALOG_QUOTE"},
 {"router-missing-price","openrouter.models",`{"data":[{"id":"test/a","pricing":{"prompt":"0"}}]}`,"OBSERVED_PAGE_ONLY",1,"UNKNOWN"},
 {"router-null-price","openrouter.models",`{"data":[{"id":"test/a","pricing":{"prompt":"0","completion":"0","other":null}}]}`,"OBSERVED_PAGE_ONLY",1,"UNKNOWN"},
 {"router-negative-price","openrouter.models",`{"data":[{"id":"test/a","pricing":{"prompt":"-1","completion":"0"}}]}`,"OBSERVED_PAGE_ONLY",1,"UNKNOWN"},
 {"router-malformed-price","openrouter.models",`{"data":[{"id":"test/a","pricing":{"prompt":"1e99999","completion":"0"}}]}`,"OBSERVED_PAGE_ONLY",1,"UNKNOWN"},
 {"google-page","google.models",`{"models":[{"name":"models/test"}],"nextPageToken":"private-cursor"}`,"OBSERVED_PAGE_ONLY",1,"UNKNOWN"},
 {"openai-list","openai.models",`{"object":"list","data":[{"id":"test-model","owned_by":"not-retained"}]}`,"OBSERVED_PAGE_ONLY",1,"UNKNOWN"},
 {"deepseek-list","deepseek.models",`{"object":"list","data":[{"id":"test-model"}]}`,"OBSERVED_PAGE_ONLY",1,"UNKNOWN"},
 {"projects-page","openai.projects",`{"data":[{"id":"proj_test","name":"private-label"}],"has_more":true}`,"OBSERVED_PAGE_ONLY",1,""},
 {"balance","deepseek.balance",`{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"1.00","granted_balance":"0","topped_up_balance":"1.00"}]}`,"OBSERVED_METADATA_ONLY",-1,""},
 {"credits","openrouter.credits",`{"data":{"total_credits":10,"total_usage":2}}`,"OBSERVED_METADATA_ONLY",-1,""},
 {"key","openrouter.key",`{"data":{"usage":0,"is_free_tier":true,"limit":null,"label":"private-label"}}`,"OBSERVED_METADATA_ONLY",-1,""},
 {"duplicate-key","openrouter.models",`{"data":[],"data":[]}`,"INVALID_RESPONSE",-1,""},
 {"duplicate-id","openrouter.models",`{"data":[{"id":"a"},{"id":"a"}]}`,"INVALID_RESPONSE",-1,""},
 {"error-envelope","deepseek.models",`{"error":{"message":"private-secret"},"data":[]}`,"INVALID_RESPONSE",-1,""},
 {"wrong-shape","google.models",`{"data":[]}`,"INVALID_RESPONSE",-1,""},
 {"bad-id","openai.models",`{"data":[{"id":"bad id"}]}`,"INVALID_RESPONSE",-1,""},
 {"trailing","openai.models",`{"data":[]} {}`,"INVALID_RESPONSE",-1,""},
 {"wrong-pagination-type","google.models",`{"models":[],"nextPageToken":1}`,"INVALID_RESPONSE",-1,""},
 {"negative-credit","openrouter.credits",`{"data":{"total_credits":-1,"total_usage":0}}`,"INVALID_RESPONSE",-1,""},
 {"balance-currency","deepseek.balance",`{"is_available":true,"balance_infos":[{"currency":"other","total_balance":"1","granted_balance":"1","topped_up_balance":"0"}]}`,"INVALID_RESPONSE",-1,""},
 }
 for _,c:=range cases{t.Run(c.name,func(t *testing.T){
  o,_:=lookup(c.op);r:=normalize(o,[]byte(c.body),"synthetic-test")
  if r.Status!=c.status || r.SpendAuthorized || r.AccountAccess || r.InferenceExecuted{t.Fatalf("unexpected status/authority: %s",r.Status)}
  if c.count>=0&&(r.Count==nil||*r.Count!=c.count){t.Fatal("count mismatch")}
  if c.quote!=""&&(len(r.Models)!=1||r.Models[0].CatalogQuote!=c.quote){t.Fatal("quote mismatch")}
  b,_:=json.Marshal(r);s:=string(b)
  for _,needle:=range []string{"private-cursor","private-label","private-secret","not-retained","proj_test"}{
   if strings.Contains(s,needle){t.Fatal("unapproved field retained")}
  }
  if c.name=="google-page"||c.name=="projects-page"{if r.More==nil||!*r.More{t.Fatal("lost pagination")}}
 })}
}
func TestPublicBoundary(t *testing.T){
 for _,o:=range operations[1:] {r:=fetchPublic(context.Background(),o,roundTrip(func(*http.Request)(*http.Response,error){t.Fatal("unexpected authenticated request");return nil,nil}));if r.Status!="AUTH_REQUIRED"{t.Fatal(o.Name)}}
 altered:=operations[0];altered.URL="https://example.com";r:=fetchPublic(context.Background(),altered,roundTrip(func(*http.Request)(*http.Response,error){t.Fatal("arbitrary URL");return nil,nil}));if r.Status!="AUTH_REQUIRED"{t.Fatal("altered op")}
 for _,c:=range []struct{code int;status string}{{200,"OBSERVED_PAGE_ONLY"},{302,"REDIRECT_DENIED"},{401,"AUTH_REQUIRED"},{402,"BILLING_OR_BALANCE_BOUNDARY"},{403,"POLICY_DENIED"},{429,"RATE_LIMITED"},{503,"PROVIDER_UNAVAILABLE"}}{
  t.Run(c.status,func(t *testing.T){
   n:=0
   r:=fetchPublic(context.Background(),operations[0],roundTrip(func(req *http.Request)(*http.Response,error){
    n++;if req.Method!="GET"||req.URL.String()!=operations[0].URL||req.Header.Get("Authorization")!=""||req.Header.Get("X-Goog-Api-Key")!=""{t.Fatal("request boundary")}
    return &http.Response{StatusCode:c.code,Header:http.Header{"Location":{"https://example.com"}},Body:io.NopCloser(strings.NewReader(`{"data":[]}`)),Request:req},nil
   }))
   if n!=1||r.Status!=c.status||r.SpendAuthorized{t.Fatalf("%d %s",n,r.Status)}
  })
 }
}
func TestBodyBound(t *testing.T){r:=normalize(operations[0],make([]byte,maxBody+1),"synthetic-test");if r.Status!="BODY_LIMIT"{t.Fatal(r.Status)}}
