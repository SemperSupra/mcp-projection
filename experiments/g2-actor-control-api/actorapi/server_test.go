package actorapi

import (
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/csv"
 "encoding/json"
 "fmt"
 "io"
 "math/big"
 "net/http"
 "net/http/httptest"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "sync"
 "testing"
 "time"
)

type CaseReceipt struct {
 Name string __BT__json:"name"__BT__
 HTTP int __BT__json:"http"__BT__
 Outcome string __BT__json:"outcome"__BT__
 ZeroUnauthorizedEffects bool __BT__json:"zero_unauthorized_effects"__BT__
}
func syntheticSeed() map[string]interface{} {
 return map[string]interface{}{
  "schema":"g1-go-belt-controller/v1","generation":1,
  "belts":map[string]interface{}{
   "research":map[string]interface{}{"version":1,"tools":[]string{"research.search","github.read"}},
   "engineering":map[string]interface{}{"version":1,"tools":[]string{"dispatch.observe","github.read"}},
   "operations":map[string]interface{}{"version":1,"tools":[]string{"operations.read","metrics.read"}}},
  "principals":map[string]interface{}{
   "alpha":map[string]interface{}{"selected":"research","revoked":false,
       "grants":[]string{"research.search","github.read","dispatch.observe"}},
   "beta":map[string]interface{}{"selected":"operations","revoked":false,
       "grants":[]string{"operations.read","metrics.read"}},
   "revoked":map[string]interface{}{"selected":"research","revoked":true,
       "grants":[]string{}}}}
}
func signRaw(t *testing.T,private *ecdsa.PrivateKey,header,body []byte) string {
 t.Helper()
 urlenc:=base64.RawURLEncoding
 prefix:=urlenc.EncodeToString(header)+"."+urlenc.EncodeToString(body)
 h:=sha256.Sum256([]byte(prefix))
 r,s,err:=ecdsa.Sign(rand.Reader,private,h[:])
 if err!=nil{t.Fatal(err)}
 sig:=make([]byte,64)
 r.FillBytes(sig[:32])
 s.FillBytes(sig[32:])
 return prefix+"."+urlenc.EncodeToString(sig)
}
func signClaims(t *testing.T,private *ecdsa.PrivateKey,c Claims,alg string) string {
 t.Helper()
 head,_:=json.Marshal(Header{Alg:alg,Typ:"JWT",Kid:KeyID})
 body,_:=json.Marshal(c)
 return signRaw(t,private,head,body)
}
func callTLS(t *testing.T,client *http.Client,endpoint,method,token,body,media string) (int,Response) {
 t.Helper()
 var input io.Reader
 if body!=""{input=strings.NewReader(body)}
 req,err:=http.NewRequest(method,endpoint+"/v1/belts/selection",input)
 if err!=nil{t.Fatal(err)}
 if token!=""{req.Header.Set("Authorization","Bearer "+token)}
 if media!=""{req.Header.Set("Content-Type",media)}
 result,err:=client.Do(req)
 if err!=nil{t.Fatal(err)}
 defer result.Body.Close()
 buf,err:=io.ReadAll(io.LimitReader(result.Body,4000))
 if err!=nil{t.Fatal(err)}
 var data Response
 if err:=json.Unmarshal(buf,&data);err!=nil{
  t.Fatalf("unstructured reply %d: %s",result.StatusCode,string(buf))
 }
 return result.StatusCode,data
}
func seedController(t *testing.T) (string,string) {
 t.Helper()
 binary:=os.Getenv("BELTCTL_BIN")
 if binary==""||!filepath.IsAbs(binary){t.Fatal("pinned Go CLI binary missing")}
 root:=t.TempDir()
 if err:=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
 sub:=filepath.Join(root,"state")
 if err:=os.Mkdir(sub,0700);err!=nil{t.Fatal(err)}
 seedFile:=filepath.Join(root,"seed.json")
 data,_:=json.Marshal(syntheticSeed())
 if err:=os.WriteFile(seedFile,data,0600);err!=nil{t.Fatal(err)}
 state:=filepath.Join(sub,"state.json")
 out,err:=exec.Command(binary,"init","-state",state,"-seed",seedFile).CombinedOutput()
 if err!=nil{t.Fatalf("real beltctl init failed: %v / %s",err,string(out))}
 return binary,state
}
func stateGeneration(t *testing.T,binary,state string) (uint64,map[string]string) {
 t.Helper()
 out,err:=exec.Command(binary,"read","-state",state).CombinedOutput()
 if err!=nil{t.Fatalf("real beltctl read error: %v / %s",err,string(out))}
 var data struct{
  Generation uint64 __BT__json:"generation"__BT__
  State struct {
   Principals map[string]struct{Selected string __BT__json:"selected"__BT__} __BT__json:"principals"__BT__
  } __BT__json:"state"__BT__
 }
 if err:=json.Unmarshal(out,&data);err!=nil{t.Fatal(err)}
 selected:=map[string]string{}
 for name,p:=range data.State.Principals{selected[name]=p.Selected}
 return data.Generation,selected
}
func TestNativeSyntheticSignedHTTPSActorSelection(t *testing.T) {
 binary,state:=seedController(t)
 private,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader)
 if err!=nil{t.Fatal(err)}
 admissions:=map[string]Admission{
  "alpha":{AgentID:"agent-alpha",DelegatedHuman:"human-alpha",
           WorksetRef:"synthetic-workset-alpha",SelectedBelt:"research",GrantEpoch:1},
  "beta":{AgentID:"agent-beta",DelegatedHuman:"human-beta",
          WorksetRef:"synthetic-workset-beta",SelectedBelt:"operations",GrantEpoch:1},
 }
 api,err:=New(&private.PublicKey,binary,state,admissions)
 if err!=nil{t.Fatal(err)}
 ts:=httptest.NewTLSServer(api)
 defer ts.Close()
 client:=ts.Client()
 now:=time.Now().Unix()
 claims:=func(sub string,ad Admission) Claims {
  return Claims{Iss:Issuer,Aud:Audience,Sub:sub,
   AgentID:ad.AgentID,DelegatedHuman:ad.DelegatedHuman,
   WorksetRef:ad.WorksetRef,PrincipalClass:"agent",
   SelectedBelt:ad.SelectedBelt,GrantEpoch:ad.GrantEpoch,
   Iat:now,Nbf:now-1,Exp:now+120}
 }
 token:=func(c Claims)string{return signClaims(t,private,c,"ES256")}
 alpha:=claims("alpha",admissions["alpha"])
 beta:=claims("beta",admissions["beta"])
 alphaToken,betaToken:=token(alpha),token(beta)
 entries:=[]CaseReceipt{}
 record:=func(name string,status int,result Response,expected int,expectedStatus string,previousEffects int) {
  t.Helper()
  effects,_:=api.Snapshot()
  same:=effects==previousEffects
  if status!=expected||result.Status!=expectedStatus {
   t.Fatalf("%s status=%d/%s expected=%d/%s",name,status,result.Status,expected,expectedStatus)
  }
  if expected!=http.StatusOK && !same {
   t.Fatalf("forbidden request %s mutated native controller",name)
  }
  entries=append(entries,CaseReceipt{Name:name,HTTP:status,Outcome:result.Status,
                                    ZeroUnauthorizedEffects:same||expected==http.StatusOK})
 }
 check:=func(name,method,tok,body,media string,expected int,expectedStatus string){
  t.Helper()
  before,_:=api.Snapshot()
  code,result:=callTLS(t,client,ts.URL,method,tok,body,media)
  record(name,code,result,expected,expectedStatus,before)
 }
 check("alpha_read","GET",alphaToken,"","",200,"OK")
 check("beta_read","GET",betaToken,"","",200,"OK")
 check("missing_token","GET","","","",401,"DENY")
 wrongIssuer:=alpha;wrongIssuer.Iss="https://attacker.invalid/"
 check("wrong_issuer","GET",token(wrongIssuer),"","",401,"DENY")
 wrongAudience:=alpha;wrongAudience.Aud="wrong-client"
 check("wrong_audience","GET",token(wrongAudience),"","",401,"DENY")
 expired:=alpha;expired.Exp=now-30;expired.Iat=now-120
 check("expired_token","GET",token(expired),"","",401,"DENY")
 check("algorithm_confusion","GET",signClaims(t,private,alpha,"HS256"),"","",401,"DENY")
 tampered:=alphaToken
 parts:=strings.Split(tampered,".")
 first:="A"
 if parts[2][0]=='A'{first="B"}
 parts[2]=first+parts[2][1:]
 check("signature_tamper","GET",strings.Join(parts,"."),"","",401,"DENY")
 check("malformed_bearer","GET","definitely-not-a-jwt","","",401,"DENY")
 // Signed duplicate claim and uppercase alias must fail at the JSON verifier.
 raw,_:=json.Marshal(alpha)
 changed:=strings.Replace(string(raw),`"sub":"alpha"`,`"sub":"alpha","Sub":"beta"`,1)
 if changed==string(raw){t.Fatal("missing raw-claim test anchor")}
 hdr,_:=json.Marshal(Header{Alg:"ES256",Typ:"JWT",Kid:KeyID})
 check("ambiguous_signed_claim","GET",signRaw(t,private,hdr,[]byte(changed)),"","",401,"DENY")
 machine:=alpha;machine.PrincipalClass="machine"
 check("machine_principal_class","GET",token(machine),"","",401,"DENY")
 unknown:=alpha;unknown.Sub="gamma"
 check("unknown_principal","GET",token(unknown),"","",403,"DENY")
 wrongHuman:=alpha;wrongHuman.DelegatedHuman="human-beta"
 check("wrong_human","GET",token(wrongHuman),"","",403,"DENY")
 wrongAgent:=alpha;wrongAgent.AgentID="agent-beta"
 check("wrong_agent","GET",token(wrongAgent),"","",403,"DENY")
 wrongWorkset:=alpha;wrongWorkset.WorksetRef="synthetic-workset-beta"
 check("wrong_workset","GET",token(wrongWorkset),"","",403,"DENY")
 wrongBelt:=alpha;wrongBelt.SelectedBelt="engineering"
 check("wrong_selected_belt","GET",token(wrongBelt),"","",403,"DENY")
 wrongEpoch:=alpha;wrongEpoch.GrantEpoch=2
 check("wrong_grant_epoch","GET",token(wrongEpoch),"","",403,"DENY")
 check("principal_body_spoof","POST",betaToken,
  `{"belt":"engineering","expected_generation":1,"principal":"alpha"}`,"application/json",400,"DENY")
 check("duplicate_body_belt","POST",alphaToken,
  `{"belt":"engineering","Belt":"research","expected_generation":1}`,"application/json",400,"DENY")
 check("unexpected_body_field","POST",alphaToken,
  `{"belt":"engineering","expected_generation":1,"delegatedHuman":"human-beta"}`,"application/json",400,"DENY")
 check("missing_expected_generation","POST",alphaToken,
  `{"belt":"engineering"}`,"application/json",400,"DENY")
 check("stale_generation","POST",alphaToken,
  `{"belt":"engineering","expected_generation":2}`,"application/json",409,"DENY")
 check("unknown_belt","POST",alphaToken,
  `{"belt":"unrecognized","expected_generation":1}`,"application/json",403,"DENY")
 check("wrong_content_type","POST",alphaToken,
  `{"belt":"engineering","expected_generation":1}`,"text/plain",400,"DENY")
 check("overlarge_body","POST",alphaToken,strings.Repeat("x",3000),"application/json",400,"DENY")
 check("wrong_method","DELETE",alphaToken,"","",405,"DENY")
 // Even a valid actor token must not work over cleartext HTTP.
 cleartext:=httptest.NewServer(api)
 defer cleartext.Close()
 clearReq,err:=http.NewRequest("GET",cleartext.URL+"/v1/belts/selection",nil)
 if err!=nil{t.Fatal(err)}
 clearReq.Header.Set("Authorization","Bearer "+alphaToken)
 clearResult,err:=cleartext.Client().Do(clearReq)
 if err!=nil{t.Fatal(err)}
 clearResult.Body.Close()
 if clearResult.StatusCode!=426{t.Fatalf("plain HTTP admitted %d",clearResult.StatusCode)}
 entries=append(entries,CaseReceipt{Name:"tls_required",HTTP:426,Outcome:"DENY",
                                    ZeroUnauthorizedEffects:true})
 generation,initial:=stateGeneration(t,binary,state)
 if generation!=1||initial["alpha"]!="research"||initial["beta"]!="operations"{
  t.Fatalf("unauthorized control mutation before first allowed write: %d %#v",generation,initial)
 }
 check("alpha_select_engineering","POST",alphaToken,
  `{"belt":"engineering","expected_generation":1}`,"application/json",200,"COMMITTED")
 generation,selection:=stateGeneration(t,binary,state)
 if generation!=2||selection["alpha"]!="engineering"||selection["beta"]!="operations"{
  t.Fatal("real selection was not bound to alpha")
 }
 check("stale_selected_belt_claim","GET",alphaToken,"","",403,"DENY")
 alpha.SelectedBelt="engineering"
 currentAlpha:=token(alpha)
 check("alpha_new_selected_belt_read","GET",currentAlpha,"","",200,"OK")
 check("beta_unaffected_after_alpha_change","GET",betaToken,"","",200,"OK")
 check("beta_stale_CAS","POST",betaToken,
  `{"belt":"research","expected_generation":1}`,"application/json",409,"DENY")
 api.Revoke("alpha")
 check("revoked_workset_denied","GET",currentAlpha,"","",403,"DENY")
 regrant:=admissions["alpha"];regrant.SelectedBelt="engineering";regrant.GrantEpoch=2
 api.Regrant("alpha",regrant)
 check("old_epoch_replay_denied","GET",currentAlpha,"","",403,"DENY")
 alpha.GrantEpoch=2
 refreshed:=token(alpha)
 check("new_workset_epoch_accepted","GET",refreshed,"","",200,"OK")
 // Concurrent real HTTPS mutations share one issued token but only one
 // can commit; the other is denied after the admission selection changes.
 var wg sync.WaitGroup
 type concurrent struct{status int;result Response}
 two:=make([]concurrent,2)
 for i:=0;i<2;i++{
  wg.Add(1)
  go func(index int){
   defer wg.Done()
   two[index].status,two[index].result=callTLS(t,client,ts.URL,"POST",refreshed,
      `{"belt":"research","expected_generation":2}`,"application/json")
  }(i)
 }
 wg.Wait()
 commits,denied:=0,0
 for i,result:=range two {
  if result.status==200&&result.result.Status=="COMMITTED"{commits++
  }else if result.status==403&&result.result.Status=="DENY"{denied++
  }else{t.Fatalf("unexpected concurrent HTTPS decision %d: %+v",i,result)}
  entries=append(entries,CaseReceipt{Name:"concurrent_CAS_"+strconv.Itoa(i),
   HTTP:result.status,Outcome:result.result.Status,
   ZeroUnauthorizedEffects:true})
 }
 if commits!=1||denied!=1{t.Fatalf("concurrent commits %d denied %d",commits,denied)}
 finalGeneration,finalSelection:=stateGeneration(t,binary,state)
 if finalGeneration!=3||finalSelection["alpha"]!="research"||
    finalSelection["beta"]!="operations"{
  t.Fatalf("final state unexpected: gen=%d selected=%#v",finalGeneration,finalSelection)
 }
 effects,audit:=api.Snapshot()
 if effects!=2||len(audit)<25{t.Fatalf("effect/audit mismatch effects=%d audit=%d",effects,len(audit))}
 for _,a:=range audit {
  if strings.Contains(a.Kind,"Bearer ")||strings.Contains(a.Principal,"eyJ"){
   t.Fatal("raw token material in audit")
  }
 }
 if err:=writeReport(t,binary,entries,audit,effects,finalGeneration);err!=nil{
  t.Fatal(err)
 }
 fmt.Printf("C16_NATIVE_SIGNED_CONTROL_HTTPS=PASS cases=%d committed=%d denied=%d generation=%d
",
  len(entries),effects,len(entries)-effects,finalGeneration)
}
func writeReport(t *testing.T,binary string,cases []CaseReceipt,audit []Audit,effects int,generation uint64) error {
 t.Helper()
 out:=os.Getenv("C16_EVIDENCE_DIR")
 if out==""{return fmt.Errorf("C16_EVIDENCE_DIR missing")}
 if err:=os.MkdirAll(out,0700);err!=nil{return err}
 rawBinary,err:=os.ReadFile(binary)
 if err!=nil{return err}
 sha:=sha256.Sum256(rawBinary)
 denials:=0
 for _,c:=range cases{if c.HTTP>=400{denials++}}
 receipt:=struct{
  Schema string `json:"schema"`
  Pass bool `json:"pass"`
  Cases []CaseReceipt `json:"cases"`
  Audit []Audit `json:"audit"`
  NativeControllerSha256 string `json:"native_controller_sha256"`
  AllowedMutations int `json:"allowed_mutations"`
  RefusedRequests int `json:"refused_requests"`
  FinalGeneration uint64 `json:"final_generation"`
  Boundary string `json:"boundary"`
 }{"g2-synthetic-signed-actor-https/v1",true,cases,audit,
   fmt.Sprintf("%x",sha),effects,denials,generation,
   "generated ES256 issuer, local test TLS, in-memory workset admission; original CLI remains operator-scoped and bypassable by same-UID direct execution"}
 data,err:=json.MarshalIndent(receipt,"","  ")
 if err!=nil{return err}
 if err:=os.WriteFile(filepath.Join(out,"receipt.json"),append(data,'
'),0600);err!=nil{return err}
 f,err:=os.Create(filepath.Join(out,"cases.csv"))
 if err!=nil{return err}
 w:=csv.NewWriter(f)
 _=w.Write([]string{"case","http_status","result","zero_unauthorized_effects"})
 for _,c:=range cases {
  _=w.Write([]string{c.Name,strconv.Itoa(c.HTTP),c.Outcome,
    strconv.FormatBool(c.ZeroUnauthorizedEffects)})
 }
 w.Flush()
 if err:=w.Error();err!=nil{f.Close();return err}
 if err:=f.Close();err!=nil{return err}
 passCount,denyCount:=effects,denials
 svg:=fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="700" height="340" viewBox="0 0 700 340" role="img" aria-label="Synthetic actor HTTPS control results"><rect width="700" height="340" rx="14" fill="#f3f7fa"/><text x="30" y="46" font-family="Arial" font-size="24" font-weight="bold" fill="#193e56">Authenticated control-path decisions</text><text x="30" y="110" font-family="Arial" font-size="17">Committed selection mutations</text><rect x="30" y="127" width="%d" height="32" fill="#267f9a"/><text x="430" y="152" font-family="Arial" font-size="18">%d</text><text x="30" y="210" font-family="Arial" font-size="17">Denied requests</text><rect x="30" y="227" width="360" height="32" fill="#b88757"/><text x="430" y="252" font-family="Arial" font-size="18">%d</text><text x="30" y="310" font-family="Arial" font-size="13">Signed synthetic claims and ephemeral HTTPS · no real workset IdP</text></svg>`,40,passCount,denyCount)
 if err:=os.WriteFile(filepath.Join(out,"decisions.svg"),[]byte(svg),0600);err!=nil{return err}
 rows:=""
 for _,c:=range cases{
  rows+="<tr><td>"+c.Name+"</td><td>"+strconv.Itoa(c.HTTP)+"</td><td>"+c.Outcome+"</td></tr>"
 }
 html:=fmt.Sprintf(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tool Belt actor control reference</title><style>body{margin:0;background:#eaf1f5;color:#193e56;font:16px Arial,sans-serif}main{max-width:1180px;margin:auto;padding:40px 30px}h1{font-size:35px}.card{background:white;border:1px solid #cbdce6;border-radius:12px;padding:24px;margin-top:22px}.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{background:white;border:1px solid #cbdce6;border-radius:10px;padding:20px;min-width:170px}.stat b{font-size:30px;display:block}.stat span{font-size:12px;color:#527183}table{width:100%%;border-collapse:collapse}td,th{text-align:left;padding:9px;border-bottom:1px solid #dfeaf1;font-size:13px}img{max-width:700px;width:100%%}.note{border-left:3px solid #ad794a;padding:15px;background:#fff8e9;line-height:1.55}</style><main><p>PUBLIC SYNTHETIC · REAL HTTPS/TLS · SIGNED ES256 CLAIMS</p><h1>Tool Belt · actor-bound control API</h1><p>Signed synthetic actor identity is verified before every native Go controller operation. Principal is derived from the validated JWT, never the client request body.</p><div class="stats"><div class="stat"><b>%d</b><span>Real Go selection commits</span></div><div class="stat"><b>%d</b><span>Denied requests</span></div><div class="stat"><b>%d</b><span>Final controller generation</span></div></div><article class="card"><img src="decisions.svg" alt="Control operation results"></article><article class="card"><h2>Request-time decision ledger</h2><table><thead><tr><th>Case</th><th>HTTP</th><th>Result</th></tr></thead><tbody>%s</tbody></table></article><p class="note"><strong>Acceptance boundary:</strong> The actual HTTPS/TLS server and P-256 JWT verification run with a generated local issuer and in-memory admission map; not an enterprise identity provider or real human/workset delegation. The underlying Go CLI remains directly callable by any same-UID process with filesystem access, so this is not a deployable multi-actor security solution.</p><p><a href="receipt.json">Machine-readable test receipt</a> · <a href="cases.csv">Case CSV</a></p></main></html>`,effects,denials,generation,rows)
 return os.WriteFile(filepath.Join(out,"index.html"),[]byte(html),0600)
}
