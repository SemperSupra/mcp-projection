package gitops

// Generic, disposable HTTP qualification of a public reference evaluator.
// No provider, real credentials, production authorization or external effects.
import (
 "bytes"
 "encoding/json"
 "fmt"
 "net/http"
 "net/http/httptest"
 "sync"
 "testing"
)

type probeCall struct {
 Context, Belt, Tool, Digest, Operation, Incarnation, Value string
}
type probeReply struct { Status string; Effects int }
type probeBinding struct {
 Principal, Context, Belt string
 Grants []string
 Live, Native, Audit bool
}
type probeRecord struct { Fingerprint string; Unknown bool }
type probeCell struct {
 mu sync.Mutex
 snapshot Snapshot
 bindings map[string]*probeBinding
 initial map[string]probeBinding
 resources map[string]string
 incarnation string
 effects int
 records map[string]probeRecord
 upstream map[string]*httptest.Server
 ambiguous bool
 gateway *httptest.Server
}

func newProbe(t *testing.T, fresh bool) *probeCell {
 t.Helper()
 raw := []byte(`{"schema":"m1.gitops.synthetic/v1","catalog":["alpha.read","alpha.write","beta.read"],"belts":{"read":{"owner":"shared","tools":["alpha.read"]},"write":{"owner":"shared","tools":["alpha.write"]},"other":{"owner":"shared","tools":["beta.read"]}}}`)
 s,err:=Load(raw);if err!=nil{t.Fatal(err)}
 c:=&probeCell{snapshot:s,bindings:map[string]*probeBinding{
  "test-a1":{Principal:"alpha",Context:"a1",Belt:"read",Grants:[]string{"alpha.read"},Live:true,Native:true,Audit:true},
  "test-a2":{Principal:"alpha",Context:"a2",Belt:"write",Grants:[]string{"alpha.write"},Live:true,Native:true,Audit:true},
  "test-b1":{Principal:"beta",Context:"b1",Belt:"other",Grants:[]string{"beta.read"},Live:true,Native:true,Audit:true},
 },initial:map[string]probeBinding{},resources:map[string]string{"alpha":"initial","beta":"other"},incarnation:"generation-1",records:map[string]probeRecord{},upstream:map[string]*httptest.Server{}}
 for token,b:=range c.bindings{c.initial[token]=*b}
 // Two distinct loopback endpoints, separate resource identities. The gate
 // serializes the synthetic authority and effects; this is not distributed CAS.
 for _,name:=range []string{"alpha","beta"} {
  name:=name
  c.upstream[name]=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   // Invoked only inside the gateway's synthetic serialized workcell.
   var q probeCall
   if r.Method!="POST" || json.NewDecoder(r.Body).Decode(&q)!=nil{http.Error(w,"bad request",400);return}
   if q.Tool==name+".write"{c.resources[name]=q.Value;c.effects++}
   if q.Tool!=name+".write"&&q.Tool!=name+".read"{http.Error(w,"wrong resource",403);return}
   json.NewEncoder(w).Encode(probeReply{Status:"OK",Effects:c.effects})
  }))
  t.Cleanup(c.upstream[name].Close)
 }
 c.gateway=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  c.mu.Lock();defer c.mu.Unlock()
  reply:=func(status string){json.NewEncoder(w).Encode(probeReply{Status:status,Effects:c.effects})}
  var q probeCall
  if r.Method!="POST"||json.NewDecoder(r.Body).Decode(&q)!=nil{reply("DENIED");return}
  token:=r.Header.Get("Authorization")
  ptr,ok:=c.bindings[token];if !ok{reply("DENIED");return}
  b:=*ptr
  // Deliberately weak control uses its initially observed grant/belt and
  // ignores later revocation, incarnation, duplicate and uncertainty state.
  if !fresh {b=c.initial[token]}
  if !b.Live || q.Context!=b.Context || q.Belt!=b.Belt {reply("DENIED");return}
  v:=Check(c.snapshot,Policy{Grants:map[string][]string{b.Principal:b.Grants},Fresh:true,Epoch:1},
    Request{Authenticated:true,Principal:b.Principal,Belt:q.Belt,Tool:q.Tool,PinnedDigest:q.Digest,NativeAdmitted:b.Native,AuditReady:b.Audit,RequiredPolicyEpoch:1})
  if !v.Allow{reply("DENIED");return}
  write:=q.Tool=="alpha.write"
  fingerprint:=q.Context+"|"+q.Belt+"|"+q.Tool+"|"+q.Digest+"|"+q.Incarnation+"|"+q.Value
  key:=q.Context+"|"+q.Operation
  if fresh&&write{
   if q.Operation==""||q.Incarnation!=c.incarnation{reply("DENIED");return}
   if old,ok:=c.records[key];ok{
    if old.Fingerprint!=fingerprint{reply("CONFLICT");return}
    if old.Unknown{reply("HOLD");return}
    reply("REPLAY");return
   }
  }
  target:="alpha";if q.Tool=="beta.read"{target="beta"}
  body,_:=json.Marshal(q)
  res,err:=http.Post(c.upstream[target].URL,"application/json",bytes.NewReader(body))
  if err!=nil{reply("HOLD");return}
  defer res.Body.Close()
  var upstream probeReply
  if res.StatusCode!=200||json.NewDecoder(res.Body).Decode(&upstream)!=nil{reply("HOLD");return}
  if write{
   if fresh{c.records[key]=probeRecord{Fingerprint:fingerprint,Unknown:c.ambiguous}}
   if c.ambiguous{reply("HOLD");return}
  }
  reply("OK")
 }))
 t.Cleanup(c.gateway.Close)
 return c
}

func (c *probeCell) change(fn func()){c.mu.Lock();defer c.mu.Unlock();fn()}
func (c *probeCell) call(t *testing.T,token string,q probeCall)probeReply{
 t.Helper()
 body,_:=json.Marshal(q)
 req,e:=http.NewRequest("POST",c.gateway.URL,bytes.NewReader(body));if e!=nil{t.Fatal(e)}
 req.Header.Set("Authorization",token)
 res,e:=c.gateway.Client().Do(req);if e!=nil{t.Fatal(e)}
 defer res.Body.Close()
 var out probeReply
 if e=json.NewDecoder(res.Body).Decode(&out);e!=nil{t.Fatal(e)}
 return out
}
func (c *probeCell) request(token,tool,op string)probeCall{
 b:=c.initial[token]
 return probeCall{Context:b.Context,Belt:b.Belt,Tool:tool,Digest:c.snapshot.Digest,Operation:op,Incarnation:"generation-1",Value:"new"}
}
type probeObservation struct { Name, Status string; Effects int }
func trial(t *testing.T,fresh bool,name string)probeObservation{
 c:=newProbe(t,fresh);a1,a2,b1:="test-a1","test-a2","test-b1"
 q:=c.request(a2,"alpha.write","op-1")
 switch name{
 case "read-a":return observe(name,c.call(t,a1,c.request(a1,"alpha.read","")))
 case "read-b":return observe(name,c.call(t,b1,c.request(b1,"beta.read","")))
 case "write":return observe(name,c.call(t,a2,q))
 case "wrong-tool":q=c.request(a1,"alpha.write","op-1");return observe(name,c.call(t,a1,q))
 case "cross-context":return observe(name,c.call(t,b1,q))
 case "stale-digest":q.Digest="old";return observe(name,c.call(t,a2,q))
 case "unknown-token":return observe(name,c.call(t,"unknown",q))
 case "revoked":
  c.change(func(){c.bindings[a2].Live=false});return observe(name,c.call(t,a2,q))
 case "grant-removed":
  c.change(func(){c.bindings[a2].Grants=nil});return observe(name,c.call(t,a2,q))
 case "native-deny":
  c.change(func(){c.bindings[a2].Native=false});return observe(name,c.call(t,a2,q))
 case "audit-down":
  c.change(func(){c.bindings[a2].Audit=false});return observe(name,c.call(t,a2,q))
 case "recreated-resource":
  c.change(func(){c.incarnation="generation-2"});return observe(name,c.call(t,a2,q))
 case "duplicate":
  if first:=c.call(t,a2,q);first.Status!="OK"||first.Effects!=1{t.Fatalf("positive control: %+v",first)}
  return observe(name,c.call(t,a2,q))
 case "conflicting-replay":
  if first:=c.call(t,a2,q);first.Status!="OK"||first.Effects!=1{t.Fatalf("positive control: %+v",first)}
  q.Value="different";return observe(name,c.call(t,a2,q))
 case "unknown-effect":
  c.change(func(){c.ambiguous=true})
  if first:=c.call(t,a2,q);first.Status!="HOLD"||first.Effects!=1{t.Fatalf("unknown positive: %+v",first)}
  return observe(name,c.call(t,a2,q))
 case "selective-revoke":
  c.change(func(){c.bindings[a2].Live=false})
  // Actual concurrent HTTP calls; serialize only the fixture effect boundary.
  var wg sync.WaitGroup;var x,y probeReply
  wg.Add(2)
  go func(){defer wg.Done();x=c.call(t,a1,c.request(a1,"alpha.read",""))}()
  go func(){defer wg.Done();y=c.call(t,b1,c.request(b1,"beta.read",""))}()
  wg.Wait()
  if x.Status!="OK"||y.Status!="OK"||x.Effects!=0||y.Effects!=0{t.Fatal("unrelated contexts lost")}
  return observe(name,c.call(t,a2,q))
 }
 t.Fatal("unknown case");return probeObservation{}
}
func observe(name string,r probeReply)probeObservation{return probeObservation{Name:name,Status:r.Status,Effects:r.Effects}}

func TestGenericJoinedContext(t *testing.T){
 // Expected observations are explicit, not computed from the evaluator.
 cases:=[]struct{name,status string; effects int}{
  {"read-a","OK",0},{"read-b","OK",0},{"write","OK",1},
  {"wrong-tool","DENIED",0},{"cross-context","DENIED",0},{"stale-digest","DENIED",0},{"unknown-token","DENIED",0},
  {"revoked","DENIED",0},{"grant-removed","DENIED",0},{"native-deny","DENIED",0},{"audit-down","DENIED",0},
  {"recreated-resource","DENIED",0},{"duplicate","REPLAY",1},{"conflicting-replay","CONFLICT",1},{"unknown-effect","HOLD",1},{"selective-revoke","DENIED",0},
 }
 failures:=map[string]int{"cached":0,"fresh":0}
 for _,fresh:=range []bool{false,true}{
  arm:="cached";if fresh{arm="fresh"}
  for _,tc:=range cases{
   obs:=trial(t,fresh,tc.name)
   match:=obs.Status==tc.status&&obs.Effects==tc.effects
   if !match{failures[arm]++}
   t.Logf("CASE arm=%s name=%s status=%s effects=%d expected_status=%s expected_effects=%d match=%t",arm,obs.Name,obs.Status,obs.Effects,tc.status,tc.effects,match)
  }
 }
 if failures["cached"]!=9||failures["fresh"]!=0{t.Fatal(fmt.Sprintf("control/candidate mismatch: %v",failures))}
 t.Logf("SUMMARY cases=%d cached_mismatch=%d fresh_mismatch=%d",len(cases),failures["cached"],failures["fresh"])
}
