package main
import("encoding/json";"testing";"strings")
func fixture(rev string,epoch int64)[]byte{
 raw,_:=json.Marshal(job{XY:1,Type:"event",Plugin:"public_repo_observe",ID:"job-001",Event:"evt-001",Source:"scheduler",Now:json.Number("1760000000"),Params:json.RawMessage(`{"revision":"`+rev+`","logical_id":"public-repo-observation-001"}`)})
 return raw
}
func TestRevisionIndependentOccurrence(t *testing.T){
 fetch:=func(p params)(string,error){return blobs[p.Revision],nil}
 a,e:=observe(fixture("v1",1760000000),fetch);if e!=nil{t.Fatal(e)}
 b,e:=observe(fixture("v2",1760000000),fetch);if e!=nil{t.Fatal(e)}
 if strings.Fields(a)[4]!=strings.Fields(b)[4]{t.Fatal("method revision changed occurrence key")}
 if strings.Fields(a)[2]==strings.Fields(b)[2]{t.Fatal("fixture revisions not distinguished")}
 if occurrence("public-repo-observation-001",1760000000)==occurrence("public-repo-observation-001",1760000060){t.Fatal("distinct occurrence collision")}
}
func TestUnknownAndManualNeverFetch(t *testing.T){
 fetch:=func(p params)(string,error){t.Fatal("unexpected fetch");return "",nil}
 for _,raw:=range [][]byte{fixture("unknown",1760000000),[]byte(strings.ReplaceAll(string(fixture("v1",1760000000)),"scheduler","user")),[]byte(strings.ReplaceAll(string(fixture("v1",1760000000)),"\"revision\":","\"extra\":1,\"revision\":")),{0}}{
 if _,e:=observe(raw,fetch);e==nil{t.Fatal("invalid job accepted")}
 }
}
