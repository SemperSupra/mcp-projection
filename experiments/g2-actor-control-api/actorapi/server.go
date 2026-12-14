// Public synthetic HTTPS actor-to-Go-Tool-Belt control-plane bridge.
// This is a feasibility reference, not a production or multi-tenant admission service.
// It neither exposes a generic MCP relay nor provides authentic IdP/workset attestation.
package actorapi

import (
 "context"
 "crypto/ecdsa"
 "crypto/sha256"
 "encoding/base64"
 "encoding/json"
 "errors"
 "io"
 "math/big"
 "net/http"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "strconv"
 "sync"
 "time"
)

const (
 Issuer="https://synthetic-issuer.invalid/toolbelt"
 Audience="synthetic-toolbelt-control"
 KeyID="public-synthetic-p256"
 MaxTokenSeconds int64=300
)

type Header struct {
 Alg string `json:"alg"`
 Typ string `json:"typ"`
 Kid string `json:"kid"`
}
type Claims struct {
 Iss string `json:"iss"`
 Aud string `json:"aud"`
 Sub string `json:"sub"`
 AgentID string `json:"agentId"`
 DelegatedHuman string `json:"delegatedHuman"`
 WorksetRef string `json:"worksetRef"`
 PrincipalClass string `json:"principalClass"`
 SelectedBelt string `json:"selectedBelt"`
 GrantEpoch uint64 `json:"grantEpoch"`
 Iat int64 `json:"iat"`
 Nbf int64 `json:"nbf"`
 Exp int64 `json:"exp"`
}
type Admission struct {
 AgentID string
 DelegatedHuman string
 WorksetRef string
 SelectedBelt string
 GrantEpoch uint64
 Revoked bool
}
type API struct {
 mu sync.Mutex
 key *ecdsa.PublicKey
 bin string
 state string
 admissions map[string]Admission
 effects int
 audit []Audit
}
type Audit struct {
 Kind string `json:"kind"`
 Principal string `json:"principal,omitempty"`
 HTTPStatus int `json:"http_status"`
}
type Selection struct {
 Belt string `json:"belt"`
 ExpectedGeneration uint64 `json:"expected_generation"`
}
type Response struct {
 Status string `json:"status"`
 SelectedBelt string `json:"selected_belt,omitempty"`
 Generation uint64 `json:"generation,omitempty"`
 ErrorCode string `json:"error_code,omitempty"`
}
type CLIResult struct {
 Status string `json:"status"`
 Generation uint64 `json:"generation"`
 ErrorCode string `json:"error_code"`
 State struct {
  Principals map[string]struct{
   Selected string `json:"selected"`
   Revoked bool `json:"revoked"`
  } `json:"principals"`
 } `json:"state"`
}
func New(key *ecdsa.PublicKey,bin,state string,admissions map[string]Admission) (*API,error) {
 if key==nil||key.Curve==nil||!filepath.IsAbs(bin)||!filepath.IsAbs(state) {
  return nil,errors.New("INVALID_API_CONFIG")
 }
 if len(admissions)==0 {return nil,errors.New("MISSING_ADMISSIONS")}
 copied:=make(map[string]Admission,len(admissions))
 for k,v:=range admissions {copied[k]=v}
 return &API{key:key,bin:bin,state:state,admissions:copied},nil
}

// scanJSON recursively rejects duplicate AND mixed-case keys before Go's
// case-insensitive struct-field binding can reinterpret authority claims.
func scanJSON(dec *json.Decoder) error {
 tok,err:=dec.Token()
 if err!=nil {return errors.New("MALFORMED_JSON")}
 d,ok:=tok.(json.Delim)
 if !ok{return nil}
 switch d {
 case '{':
  seen:=map[string]bool{}
  for dec.More() {
   t,err:=dec.Token()
   key,ok:=t.(string)
   if err!=nil||!ok{return errors.New("MALFORMED_JSON")}
   folded:=strings.ToLower(key)
   if seen[folded] {return errors.New("DUPLICATE_JSON_FIELD")}
   if key!=folded { // exception: only signed claims use camelCase, parsed by schema-aware validator below
    // Canonical camelCase claims are permitted only through explicit allowlist.
    switch key {
    case "agentId","delegatedHuman","worksetRef","principalClass","selectedBelt","grantEpoch","expectedGeneration":
    default: return errors.New("NONCANONICAL_JSON_FIELD")
    }
   }
   seen[folded]=true
   if err:=scanJSON(dec);err!=nil{return err}
  }
  end,err:=dec.Token()
  if err!=nil||end!=json.Delim('}') {return errors.New("MALFORMED_JSON")}
 case '[':
  for dec.More(){if err:=scanJSON(dec);err!=nil{return err}}
  end,err:=dec.Token()
  if err!=nil||end!=json.Delim(']') {return errors.New("MALFORMED_JSON")}
 default:
  return errors.New("MALFORMED_JSON")
 }
 return nil
}
func strictDecode(raw []byte, out interface{}) error {
 s:=json.NewDecoder(strings.NewReader(string(raw)))
 if err:=scanJSON(s);err!=nil{return err}
 var trailing interface{}
 if err:=s.Decode(&trailing);!errors.Is(err,io.EOF){return errors.New("TRAILING_JSON")}
 dec:=json.NewDecoder(strings.NewReader(string(raw)))
 dec.DisallowUnknownFields()
 if err:=dec.Decode(out);err!=nil{return errors.New("INVALID_JSON_SCHEMA")}
 return nil
}
func parseToken(raw string,key *ecdsa.PublicKey,now time.Time) (Claims,error) {
 var c Claims
 parts:=strings.Split(raw,".")
 if len(parts)!=3 {return c,errors.New("INVALID_TOKEN_SHAPE")}
 headerBytes,e1:=base64.RawURLEncoding.DecodeString(parts[0])
 claimBytes,e2:=base64.RawURLEncoding.DecodeString(parts[1])
 sig,e3:=base64.RawURLEncoding.DecodeString(parts[2])
 if e1!=nil||e2!=nil||e3!=nil||len(sig)!=64||
    len(headerBytes)>512||len(claimBytes)>4096 {return c,errors.New("INVALID_TOKEN_BYTES")}
 var head Header
 if strictDecode(headerBytes,&head)!=nil || head.Alg!="ES256"||
    head.Typ!="JWT"||head.Kid!=KeyID {return c,errors.New("INVALID_JWT_HEADER")}
 hashed:=sha256.Sum256([]byte(parts[0]+"."+parts[1]))
 rr:=new(big.Int).SetBytes(sig[:32])
 ss:=new(big.Int).SetBytes(sig[32:])
 if !ecdsa.Verify(key,hashed[:],rr,ss){return c,errors.New("INVALID_JWT_SIGNATURE")}
 if strictDecode(claimBytes,&c)!=nil {return c,errors.New("INVALID_JWT_CLAIMS")}
 epoch:=now.Unix()
 if c.Iss!=Issuer||c.Aud!=Audience||c.Sub==""||c.AgentID==""||
    c.PrincipalClass!="agent"||c.DelegatedHuman==""||c.WorksetRef==""||
    c.SelectedBelt==""||c.GrantEpoch==0||c.Iat<=0||
    c.Iat>epoch+5||c.Nbf>epoch||c.Exp<=epoch||
    c.Exp-c.Iat>MaxTokenSeconds||c.Exp<=c.Iat {
    return c,errors.New("INVALID_JWT_AUTHORITY")
 }
 return c,nil
}
func (a *API) extractClaims(r *http.Request) (Claims,error) {
 var c Claims
 headers:=r.Header.Values("Authorization")
 if len(headers)!=1 || len(headers[0])>5000 ||
    !strings.HasPrefix(headers[0],"Bearer ") {
  return c,errors.New("MISSING_BEARER")
 }
 token:=strings.TrimPrefix(headers[0],"Bearer ")
 if token==""||strings.ContainsAny(token," \t\r\n") {
  return c,errors.New("INVALID_BEARER")
 }
 return parseToken(token,a.key,time.Now())
}
func (a *API) cli(ctx context.Context, op string, args ...string) (CLIResult,int,error) {
 var result CLIResult
 argv:=append([]string{op,"-state",a.state},args...)
 cmd:=exec.CommandContext(ctx,a.bin,argv...)
 // No bearer, human data, or incoming request environment passed to child.
 cmd.Env=[]string{"PATH=/usr/bin:/bin","HOME="+filepath.Dir(a.state),"LANG=C","LC_ALL=C"}
 stdout,err:=cmd.Output()
 status:=0
 if err!=nil {
  if exit,ok:=err.(*exec.ExitError);ok{status=exit.ExitCode()}else{return result,0,errors.New("CONTROLLER_UNAVAILABLE")}
 }
 if len(stdout)>32768||json.Unmarshal(stdout,&result)!=nil {
  return result,0,errors.New("INVALID_CONTROLLER_REPLY")
 }
 return result,status,nil
}
func writeJSON(w http.ResponseWriter,status int,v Response) {
 w.Header().Set("Content-Type","application/json")
 w.Header().Set("Cache-Control","no-store")
 w.WriteHeader(status)
 _=json.NewEncoder(w).Encode(v)
}
func (a *API) record(kind,principal string,status int) {
 a.audit=append(a.audit,Audit{Kind:kind,Principal:principal,HTTPStatus:status})
}
func (a *API) Revoke(worksetPrincipal string) {
 a.mu.Lock()
 defer a.mu.Unlock()
 p,ok:=a.admissions[worksetPrincipal]
 if !ok{return}
 p.Revoked=true
 a.admissions[worksetPrincipal]=p
}
func (a *API) Regrant(principal string,next Admission) {
 a.mu.Lock()
 defer a.mu.Unlock()
 a.admissions[principal]=next
}
func (a *API) Snapshot() (int,[]Audit) {
 a.mu.Lock()
 defer a.mu.Unlock()
 c:=make([]Audit,len(a.audit))
 copy(c,a.audit)
 return a.effects,c
}
func (a *API) ServeHTTP(w http.ResponseWriter,r *http.Request) {
 if r.TLS==nil {
  writeJSON(w,http.StatusUpgradeRequired,Response{Status:"DENY",ErrorCode:"TLS_REQUIRED"})
  return
 }
 if r.URL.Path!="/v1/belts/selection" || r.URL.RawQuery!="" {
  writeJSON(w,http.StatusNotFound,Response{Status:"DENY",ErrorCode:"UNKNOWN_ROUTE"})
  return
 }
 if r.Method!="GET"&&r.Method!="POST"{
  w.Header().Set("Allow","GET, POST")
  writeJSON(w,http.StatusMethodNotAllowed,Response{Status:"DENY",ErrorCode:"METHOD_DENIED"})
  return
 }
 c,err:=a.extractClaims(r)
 if err!=nil {
  a.mu.Lock()
  a.record("authn_denied","",http.StatusUnauthorized)
  a.mu.Unlock()
  writeJSON(w,http.StatusUnauthorized,Response{Status:"DENY",ErrorCode:"UNAUTHENTICATED"})
  return
 }
 a.mu.Lock()
 defer a.mu.Unlock()
 admission,exists:=a.admissions[c.Sub]
 if !exists||admission.Revoked||c.AgentID!=admission.AgentID||
   c.DelegatedHuman!=admission.DelegatedHuman||
   c.WorksetRef!=admission.WorksetRef||
   c.SelectedBelt!=admission.SelectedBelt||
   c.GrantEpoch!=admission.GrantEpoch {
  a.record("admission_denied",c.Sub,http.StatusForbidden)
  writeJSON(w,http.StatusForbidden,Response{Status:"DENY",ErrorCode:"NOT_ADMITTED"})
  return
 }
 current,exit,err:=a.cli(r.Context(),"read")
 if err!=nil||exit!=0||current.Status!="OK"{
  a.record("controller_unavailable",c.Sub,http.StatusServiceUnavailable)
  writeJSON(w,http.StatusServiceUnavailable,Response{Status:"DENY",ErrorCode:"STATE_UNAVAILABLE"})
  return
 }
 principal,exists:=current.State.Principals[c.Sub]
 if !exists||principal.Revoked||principal.Selected!=admission.SelectedBelt {
  a.record("state_binding_denied",c.Sub,http.StatusForbidden)
  writeJSON(w,http.StatusForbidden,Response{Status:"DENY",ErrorCode:"STATE_NOT_BOUND"})
  return
 }
 if r.Method=="GET" {
  a.record("read",c.Sub,http.StatusOK)
  writeJSON(w,http.StatusOK,Response{Status:"OK",SelectedBelt:principal.Selected,
    Generation:current.Generation})
  return
 }
 if r.Header.Get("Content-Type")!="application/json" {
  a.record("body_denied",c.Sub,http.StatusBadRequest)
  writeJSON(w,http.StatusBadRequest,Response{Status:"DENY",ErrorCode:"INVALID_MEDIA_TYPE"})
  return
 }
 requestBytes,err:=io.ReadAll(io.LimitReader(r.Body,2049))
 if err!=nil||len(requestBytes)>2048 {
  a.record("body_denied",c.Sub,http.StatusBadRequest)
  writeJSON(w,http.StatusBadRequest,Response{Status:"DENY",ErrorCode:"BODY_TOO_LARGE"})
  return
 }
 var update Selection
 if strictDecode(requestBytes,&update)!=nil||
    update.Belt==""||update.ExpectedGeneration==0{
  a.record("body_denied",c.Sub,http.StatusBadRequest)
  writeJSON(w,http.StatusBadRequest,Response{Status:"DENY",ErrorCode:"INVALID_SELECTION"})
  return
 }
 if update.ExpectedGeneration!=current.Generation {
  a.record("stale_denied",c.Sub,http.StatusConflict)
  writeJSON(w,http.StatusConflict,Response{Status:"DENY",ErrorCode:"STALE_GENERATION"})
  return
 }
 result,code,err:=a.cli(r.Context(),"select","-principal",c.Sub,
    "-belt",update.Belt,"-expected",uintString(update.ExpectedGeneration))
 if err!=nil{
  a.record("controller_unavailable",c.Sub,http.StatusServiceUnavailable)
  writeJSON(w,http.StatusServiceUnavailable,Response{Status:"DENY",ErrorCode:"CONTROLLER_UNAVAILABLE"})
  return
 }
 if code!=0||result.Status!="COMMITTED" {
  status:=http.StatusConflict
  if result.ErrorCode=="UNKNOWN_BELT"||result.ErrorCode=="PRINCIPAL_DENIED" {
   status=http.StatusForbidden
  }
  a.record("mutation_denied",c.Sub,status)
  writeJSON(w,status,Response{Status:"DENY",ErrorCode:"CONTROLLER_REJECTED"})
  return
 }
 admission.SelectedBelt=update.Belt
 a.admissions[c.Sub]=admission
 a.effects++
 a.record("selection_committed",c.Sub,http.StatusOK)
 writeJSON(w,http.StatusOK,Response{Status:"COMMITTED",SelectedBelt:update.Belt,
    Generation:result.Generation})
}
func uintString(v uint64) string {
 // Keep strconv dependency explicit so input generation is always decimal.
 return strconv.FormatUint(v,10)
}
