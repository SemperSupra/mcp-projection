// Read-only provider metadata adapter. No inference, account mutation, or
// credential store. Authenticated calls are deliberately not enabled in R1.
package main

import (
 "context"
 "crypto/sha256"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math/big"
 "net/http"
 "os"
 "regexp"
 "sort"
 "strings"
 "time"
)

const maxBody = 8 << 20

type operation struct {
 Name string `json:"operation"`
 Provider string `json:"provider"`
 URL string `json:"url"`
 Auth string `json:"required_auth"`
 Shape string `json:"response_shape"`
}

var operations = []operation{
 {"openrouter.models", "openrouter", "https://openrouter.ai/api/v1/models", "public", "models"},
 {"openrouter.key", "openrouter", "https://openrouter.ai/api/v1/key", "provider-key", "key"},
 {"openrouter.credits", "openrouter", "https://openrouter.ai/api/v1/credits", "management-key", "credits"},
 {"google.models", "google", "https://generativelanguage.googleapis.com/v1beta/models", "gemini-api-key-or-supported-oauth", "models"},
 {"openai.models", "openai", "https://api.openai.com/v1/models", "project-key", "models"},
 {"openai.projects", "openai", "https://api.openai.com/v1/organization/projects", "admin-key", "projects"},
 {"deepseek.models", "deepseek", "https://api.deepseek.com/models", "provider-key", "models"},
 {"deepseek.balance", "deepseek", "https://api.deepseek.com/user/balance", "provider-key", "balance"},
}

func lookup(name string) (operation, bool) {
 for _, o := range operations {
  if o.Name == name { return o, true }
 }
 return operation{}, false
}

type result struct {
 Operation string `json:"operation"`
 Status string `json:"status"`
 Diagnostic string `json:"diagnostic,omitempty"`
 Evidence string `json:"evidence"`
 ObservedAt string `json:"observed_at"`
 SourceSHA string `json:"source_sha,omitempty"`
 RunID string `json:"run_id,omitempty"`
 HTTPStatus int `json:"http_status,omitempty"`
 SHA256 string `json:"response_sha256,omitempty"`
 Count *int `json:"record_count,omitempty"`
 More *bool `json:"more_pages_reported,omitempty"`
 Models []model `json:"models,omitempty"`
 QuoteCounts map[string]int `json:"catalog_quote_counts,omitempty"`
 Amounts map[string]string `json:"observed_amounts,omitempty"`
 Flags map[string]bool `json:"observed_flags,omitempty"`
 AccountAccess bool `json:"account_access"`
 InferenceExecuted bool `json:"inference_executed"`
 SpendAuthorized bool `json:"spend_authorized"`
}

type model struct {
 ID string `json:"id"`
 CatalogQuote string `json:"catalog_quote"`
}

func base(name, status, evidence string) result {
 return result{Operation:name, Status:status, Evidence:evidence,
 ObservedAt:time.Now().UTC().Format(time.RFC3339),
 SourceSHA:os.Getenv("QUALIFICATION_SHA"), RunID:os.Getenv("GITHUB_RUN_ID")}
}

// Model identifiers are opaque observation strings, not URL or command input.
// Printable non-whitespace ASCII admits provider punctuation such as @ and +.
var idPattern = regexp.MustCompile(`^[!-~]{1,512}// Read-only provider metadata adapter. No inference, account mutation, or
// credential store. Authenticated calls are deliberately not enabled in R1.
package main

import (
 "context"
 "crypto/sha256"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "math/big"
 "net/http"
 "os"
 "regexp"
 "sort"
 "strings"
 "time"
)

const maxBody = 8 << 20

type operation struct {
 Name string `json:"operation"`
 Provider string `json:"provider"`
 URL string `json:"url"`
 Auth string `json:"required_auth"`
 Shape string `json:"response_shape"`
}

var operations = []operation{
 {"openrouter.models", "openrouter", "https://openrouter.ai/api/v1/models", "public", "models"},
 {"openrouter.key", "openrouter", "https://openrouter.ai/api/v1/key", "provider-key", "key"},
 {"openrouter.credits", "openrouter", "https://openrouter.ai/api/v1/credits", "management-key", "credits"},
 {"google.models", "google", "https://generativelanguage.googleapis.com/v1beta/models", "gemini-api-key-or-supported-oauth", "models"},
 {"openai.models", "openai", "https://api.openai.com/v1/models", "project-key", "models"},
 {"openai.projects", "openai", "https://api.openai.com/v1/organization/projects", "admin-key", "projects"},
 {"deepseek.models", "deepseek", "https://api.deepseek.com/models", "provider-key", "models"},
 {"deepseek.balance", "deepseek", "https://api.deepseek.com/user/balance", "provider-key", "balance"},
}

func lookup(name string) (operation, bool) {
 for _, o := range operations {
  if o.Name == name { return o, true }
 }
 return operation{}, false
}

type result struct {
 Operation string `json:"operation"`
 Status string `json:"status"`
 Diagnostic string `json:"diagnostic,omitempty"`
 Evidence string `json:"evidence"`
 ObservedAt string `json:"observed_at"`
 SourceSHA string `json:"source_sha,omitempty"`
 RunID string `json:"run_id,omitempty"`
 HTTPStatus int `json:"http_status,omitempty"`
 SHA256 string `json:"response_sha256,omitempty"`
 Count *int `json:"record_count,omitempty"`
 More *bool `json:"more_pages_reported,omitempty"`
 Models []model `json:"models,omitempty"`
 QuoteCounts map[string]int `json:"catalog_quote_counts,omitempty"`
 Amounts map[string]string `json:"observed_amounts,omitempty"`
 Flags map[string]bool `json:"observed_flags,omitempty"`
 AccountAccess bool `json:"account_access"`
 InferenceExecuted bool `json:"inference_executed"`
 SpendAuthorized bool `json:"spend_authorized"`
}

type model struct {
 ID string `json:"id"`
 CatalogQuote string `json:"catalog_quote"`
}

func base(name, status, evidence string) result {
 return result{Operation:name, Status:status, Evidence:evidence,
 ObservedAt:time.Now().UTC().Format(time.RFC3339),
 SourceSHA:os.Getenv("QUALIFICATION_SHA"), RunID:os.Getenv("GITHUB_RUN_ID")}
}

)
var decimalPattern = regexp.MustCompile(`^[0-9]{1,32}(\.[0-9]{1,32})?$`)

func money(v any) (string, bool) {
 var s string
 switch a := v.(type) {
 case string: s = a
 case json.Number: s = string(a)
 default: return "", false
 }
 if !decimalPattern.MatchString(s) { return "", false }
 q, ok := new(big.Rat).SetString(s)
 if !ok || q.Sign() < 0 { return "", false }
 return s, true
}

func zero(v any) (bool, bool) {
 s, ok := money(v)
 if !ok { return false, false }
 r, _ := new(big.Rat).SetString(s)
 return r.Sign()==0, true
}

func quote(v any) string {
 // Catalog quote is not executable pricing or authorization. Unknown fields,
 // omitted prompt/completion, or malformed amounts are never assumed free.
 p, ok := v.(map[string]any)
 if !ok { return "UNKNOWN" }
 for _, key := range []string{"prompt","completion"} {
  if _, ok := p[key]; !ok { return "UNKNOWN" }
 }
 nonzero := false
 for _, price := range p {
  z, ok := zero(price)
  if !ok { return "UNKNOWN" }
  nonzero = nonzero || !z
 }
 if nonzero { return "NONZERO_CATALOG_QUOTE" }
 return "ZERO_CATALOG_QUOTE_ONLY"
}

// Decode a bounded JSON object, rejecting duplicate object keys even in nested
// data. Provider error bodies never become diagnostics or model instructions.
func readJSON(dec *json.Decoder, depth int) (any,error) {
 if depth > 64 { return nil, errors.New("invalid response") }
 token, err := dec.Token()
 if err != nil { return nil, errors.New("invalid response") }
 switch token {
 case json.Delim('{'):
  obj := map[string]any{}
  for dec.More() {
   k, err := dec.Token(); key, ok := k.(string)
   if err != nil || !ok { return nil, errors.New("invalid response") }
   if _, exists := obj[key]; exists { return nil, errors.New("duplicate key") }
   val, err := readJSON(dec,depth+1)
   if err != nil { return nil,err }
   obj[key]=val
  }
  end, err := dec.Token()
  if err != nil || end != json.Delim('}') { return nil,errors.New("invalid response") }
  return obj,nil
 case json.Delim('['):
  var arr []any
  for dec.More() {
   if len(arr)>=20000 { return nil,errors.New("response item limit") }
   val, err := readJSON(dec,depth+1)
   if err != nil { return nil,err }
   arr=append(arr,val)
  }
  end, err := dec.Token()
  if err != nil || end != json.Delim(']') { return nil,errors.New("invalid response") }
  return arr,nil
 default:
  switch token.(type) {
  case json.Delim: return nil,errors.New("invalid response")
  default: return token,nil
  }
 }
}

func normalize(o operation, body []byte, evidence string) result {
 r:=base(o.Name,"INVALID_RESPONSE",evidence)
 r.Diagnostic="SCHEMA_MISMATCH"
 if len(body)>maxBody { r.Status="BODY_LIMIT"; return r }
 // Include a digest only for actual public response or synthetic fixture,
 // not for an operator-supplied private account export.
 if evidence=="public-http" || evidence=="synthetic-test" {
  r.SHA256=fmt.Sprintf("%x",sha256.Sum256(body))
 }
 dec:=json.NewDecoder(strings.NewReader(string(body))); dec.UseNumber()
 raw,err:=readJSON(dec,0)
 if err!=nil { r.Diagnostic="JSON_INVALID"; if err.Error()=="duplicate key" {r.Diagnostic="JSON_DUPLICATE_KEY"}; if err.Error()=="response item limit" {r.Diagnostic="ITEM_LIMIT"}; return r }
 if _,err=dec.Token(); err!=io.EOF {r.Diagnostic="JSON_TRAILING_DATA"; return r}
 obj,ok:=raw.(map[string]any)
 if !ok {r.Diagnostic="ROOT_NOT_OBJECT"; return r}
 if _, exists:=obj["error"]; exists {r.Diagnostic="PROVIDER_ERROR_ENVELOPE"; return r}
 if o.Shape=="models" || o.Shape=="projects" {
  key,idKey:="data","id"
  if o.Provider=="google" { key,idKey="models","name" }
  arr,ok:=obj[key].([]any); if !ok { r.Diagnostic="LIST_FIELD_MISSING_OR_WRONG_TYPE"; return r }
  more:=false
  if v, exists:=obj["nextPageToken"]; exists {
   p,ok:=v.(string); if !ok {r.Diagnostic="PAGINATION_TYPE";return r}; more=p!=""
  }
  if v,exists:=obj["has_more"];exists {
   b,ok:=v.(bool); if !ok {r.Diagnostic="PAGINATION_TYPE";return r}; more=more||b
  }
  seen:=map[string]bool{}
  models:=[]model{}
  quotes:=map[string]int{}
  for _,item:=range arr {
   m,ok:=item.(map[string]any); if !ok {r.Diagnostic="RECORD_NOT_OBJECT";return r}
   id,ok:=m[idKey].(string); if !ok || !idPattern.MatchString(id) {r.Diagnostic="INVALID_OPAQUE_ID";return r}; if seen[id] {r.Diagnostic="DUPLICATE_ID";return r}
   seen[id]=true
   q:="UNKNOWN"
   if o.Provider=="openrouter" && o.Shape=="models" {q=quote(m["pricing"])}
   if o.Shape=="models" {
    models=append(models,model{ID:id,CatalogQuote:q})
    quotes[q]++
   }
  }
  sort.Slice(models,func(i,j int)bool{return models[i].ID<models[j].ID})
  count:=len(arr); r.Count=&count; r.More=&more; r.Models=models
  if o.Shape=="models" {r.QuoteCounts=quotes}
  r.Diagnostic="";r.Status="OBSERVED_PAGE_ONLY"
  return r
 }
 amounts:=map[string]string{}
 flags:=map[string]bool{}
 switch o.Shape {
 case "key","credits":
  d,ok:=obj["data"].(map[string]any); if !ok {return r}
  required:=[]string{"total_credits","total_usage"}
  if o.Shape=="key" {
   required=[]string{"usage"}
   b,ok:=d["is_free_tier"].(bool);if !ok{return r}
   flags["is_free_tier"]=b
   for _,k:=range []string{"limit","limit_remaining"} {
    if v,exists:=d[k];exists && v!=nil {
     s,ok:=money(v); if !ok{return r}; amounts[k]=s
    }
   }
  }
  for _,k:=range required {
   s,ok:=money(d[k]); if !ok{return r}; amounts[k]=s
  }
 case "balance":
  b,ok:=obj["is_available"].(bool);if !ok{return r};flags["is_available"]=b
  arr,ok:=obj["balance_infos"].([]any);if !ok{return r}
  seen:=map[string]bool{}
  for _,item:=range arr {
   m,ok:=item.(map[string]any);if !ok{return r}
   cur,ok:=m["currency"].(string);if !ok||(cur!="CNY"&&cur!="USD")||seen[cur]{return r}
   seen[cur]=true
   for _,k:=range []string{"total_balance","granted_balance","topped_up_balance"} {
    s,ok:=money(m[k]);if !ok{return r};amounts[cur+"."+k]=s
   }
  }
 default:return r
 }
 r.Amounts=amounts;r.Flags=flags;r.Diagnostic="";r.Status="OBSERVED_METADATA_ONLY";return r
}

func httpClass(code int) string {
 switch code {
 case 401: return "AUTH_REQUIRED"
 case 403: return "POLICY_DENIED"
 case 402: return "BILLING_OR_BALANCE_BOUNDARY"
 case 429: return "RATE_LIMITED"
 default:
  if code>=300&&code<400{return "REDIRECT_DENIED"}
  if code>=500{return "PROVIDER_UNAVAILABLE"}
  return "HTTP_ERROR"
 }
}

func fetchPublic(ctx context.Context, o operation, rt http.RoundTripper) result {
 r:=base(o.Name,"AUTH_REQUIRED","no-account-call")
 // This exact public endpoint is the only implemented network operation.
 if o!=operations[0] {return r}
 r.Evidence="public-http"
 client:=http.Client{Transport:rt,Timeout:15*time.Second,
 CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,o.URL,nil)
 if err!=nil {r.Status="INVALID_REQUEST";return r}
 req.Header.Set("Accept","application/json")
 req.Header.Set("User-Agent","provider-metadata-qualification/0.1")
 resp,err:=client.Do(req)
 if err!=nil {r.Status="NETWORK_UNAVAILABLE";return r}
 defer resp.Body.Close()
 r.HTTPStatus=resp.StatusCode
 if resp.StatusCode!=200 {r.Status=httpClass(resp.StatusCode);return r}
 body,err:=io.ReadAll(io.LimitReader(resp.Body,maxBody+1))
 if err!=nil {r.Status="NETWORK_UNAVAILABLE";return r}
 if len(body)>maxBody {r.Status="BODY_LIMIT";return r}
 r=normalize(o,body,"public-http");r.HTTPStatus=resp.StatusCode
 return r
}

func emit(v any) {e:=json.NewEncoder(os.Stdout);e.SetIndent("","  ");_ = e.Encode(v)}

func main() {
 if len(os.Args)==2 && os.Args[1]=="describe" {
  emit(map[string]any{"operations":operations,"scope":"read-only R1; no credential resolution or inference","spend_authorized":false});return
 }
 if len(os.Args)!=3 {fmt.Fprintln(os.Stderr,"usage: provider-meta describe | plan OPERATION | public OPERATION | normalize OPERATION");os.Exit(2)}
 o,ok:=lookup(os.Args[2]);if !ok {fmt.Fprintln(os.Stderr,"unknown operation");os.Exit(2)}
 var r result
 switch os.Args[1] {
 case "plan":
  r=base(o.Name,"AUTH_REQUIRED","plan-only")
  if o.Auth=="public" {r.Status="PUBLIC_READ_AVAILABLE"}
 case "normalize":
  b,e:=io.ReadAll(io.LimitReader(os.Stdin,maxBody+1))
  if e!=nil {r=base(o.Name,"INVALID_RESPONSE","caller-supplied-unverified")} else {r=normalize(o,b,"caller-supplied-unverified")}
 case "public":
  t:=http.DefaultTransport.(*http.Transport).Clone();t.Proxy=nil
  r=fetchPublic(context.Background(),o,t)
 default:fmt.Fprintln(os.Stderr,"unknown command");os.Exit(2)
 }
 emit(r)
 if r.Status!="OBSERVED_PAGE_ONLY" && r.Status!="OBSERVED_METADATA_ONLY" && r.Status!="PUBLIC_READ_AVAILABLE" {os.Exit(3)}
}
