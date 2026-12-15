package main
import (
 "os"
 "path/filepath"
 "sync"
 "testing"
)
func seedFixture() State {
 return State{Schema:schema,Generation:1,
  Belts:map[string]Belt{
   "research":{Version:1,Tools:[]string{"research.search","github.read"}},
   "engineering":{Version:1,Tools:[]string{"dispatch.observe","github.read"}},
   "operations":{Version:1,Tools:[]string{"operations.read","metrics.read"}}},
  Principals:map[string]Principal{
   "alpha":{Selected:"research",Grants:[]string{"research.search","github.read","dispatch.observe"}},
   "beta":{Selected:"operations",Grants:[]string{"operations.read","metrics.read"}},
   "revoked":{Selected:"research",Revoked:true,Grants:[]string{}}}}
}
func setup(t *testing.T) string {
 t.Helper()
 dir:=t.TempDir()
 if err:=os.Chmod(dir,0700);err!=nil {t.Fatal(err)}
 path:=filepath.Join(dir,"state.json")
 b,_,err:=payload(seedFixture());if err!=nil {t.Fatal(err)}
 if err:=publish(path,b);err!=nil {t.Fatal(err)}
 return path
}
func TestSelectionAndDeny(t *testing.T) {
 path:=setup(t)
 s,_,err:=readState(path);if err!=nil{t.Fatal(err)}
 if !decide(s,"alpha","research.search")||decide(s,"alpha","dispatch.observe")||
     decide(s,"beta","research.search")||decide(s,"revoked","research.search") {t.Fatal("grant+belt predicate")}
 if code:=execute([]string{"select","-state",path,"-principal","alpha","-belt","engineering","-expected","1"});code!=0 {t.Fatal(code)}
 s,_,err=readState(path)
 if err!=nil||s.Generation!=2||s.Principals["alpha"].Selected!="engineering" {t.Fatal(s,err)}
 if decide(s,"alpha","research.search")||!decide(s,"alpha","dispatch.observe") {t.Fatal("old grant not removed")}
 if code:=execute([]string{"select","-state",path,"-principal","alpha","-belt","research","-expected","1"});code==0 {t.Fatal("stale allowed")}
 if code:=execute([]string{"revoke","-state",path,"-principal","beta","-expected","2"});code!=0 {t.Fatal(code)}
 s,_,err=readState(path)
 if err!=nil||s.Generation!=3||decide(s,"beta","operations.read"){t.Fatal("revocation not fail closed")}
}
func TestPrecommitRecovery(t *testing.T) {
 path:=setup(t)
 _,digest,err:=readState(path);if err!=nil{t.Fatal(err)}
 if code:=execute([]string{"fault-before-rename","-state",path,"-principal","alpha","-belt","engineering","-expected","1"});code==0 {t.Fatal("simulated crash was committed")}
 s,after,err:=readState(path)
 if err!=nil||digest!=after||s.Generation!=1 {t.Fatal("uncommitted write changed source state")}
 leftovers,_:=filepath.Glob(filepath.Join(filepath.Dir(path),".beltstage-*"))
 if len(leftovers)!=1 {t.Fatalf("expected one ignored staged candidate, got %d",len(leftovers))}
 for _,x:=range leftovers {os.Remove(x)}
}
func TestConcurrentCAS(t *testing.T) {
 path:=setup(t)
 var wg sync.WaitGroup
 codes:=make([]int,2)
 for i,b:=range []string{"engineering","operations"} {
  wg.Add(1)
  go func(i int,b string){defer wg.Done();codes[i]=execute([]string{"select","-state",path,
   "-principal","alpha","-belt",b,"-expected","1"})}(i,b)
 }
 wg.Wait()
 wins:=0
 for _,c:=range codes {if c==0 {wins++}}
 s,_,err:=readState(path)
 if err!=nil||wins!=1||s.Generation!=2 {t.Fatalf("CAS race wins=%d gen=%d err=%v",wins,s.Generation,err)}
}
func TestStrictStateAndPermissions(t *testing.T) {
 path:=setup(t)
 s,_,err:=readState(path);if err!=nil||len(sortedBelts(s))!=3 {t.Fatal("seed invalid")}
 info,err:=os.Stat(path);if err!=nil||info.Mode().Perm()!=0600 {t.Fatal("permissions")}
 if err:=os.WriteFile(path,[]byte(`{"schema":"g1-go-belt-controller/v1","generation":2,"belts":{},"principals":{},"unexpected":"secret"}`),0600);err!=nil{t.Fatal(err)}
 if _,_,err:=readState(path);err==nil {t.Fatal("unknown data admitted")}
}
