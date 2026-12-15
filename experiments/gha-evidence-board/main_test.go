package main

import (
 "os"
 "strconv"
 "path/filepath"
 "strings"
 "testing"
)

func synthetic(w expected)(run,jobList,artifactList){
 r:=run{ID:w.ID,HeadSHA:w.SHA,Name:"public-fixed-probe",Status:"completed",
  Conclusion:w.Conclusion,Event:"pull_request",HTMLURL:"https://github.com/SemperSupra/mcp-projection/actions/runs/99",
  Repository:repository{ID:repoID,FullName:repoName,Visibility:"public"}}
 r.HTMLURL="https://github.com/SemperSupra/mcp-projection/actions/runs/"+strconv.FormatInt(w.ID,10)
 j:=jobList{TotalCount:2,Jobs:[]job{
  {Name:"native x64",Labels:[]string{"ubuntu-24.04"},Status:"completed",Conclusion:"success"},
  {Name:"native arm",Labels:[]string{"ubuntu-24.04-arm"},Status:"completed",Conclusion:"success"},
 }}
 a:=artifactList{TotalCount:1,Artifacts:[]artifact{{ID:7,Name:"synthetic",Digest:"sha256:"+strings.Repeat("a",64)}}}
 return r,j,a
}
func TestStrictPublicSourceAndNativeIdentity(t *testing.T){
 w:=expected{Label:"synthetic",ID:99,SHA:strings.Repeat("b",40),Conclusion:"success",RequireBoth:true}
 r,j,a:=synthetic(w)
 got,err:=validateRun(w,r,j,a)
 if err!=nil || got.Outcome!="QUALIFIED_PUBLIC_NATIVE_SUCCESS" || !got.NativeAMD64 || !got.NativeARM64 {t.Fatalf("positive proof refused: %+v %v",got,err)}
 cases:=[]struct{name string;change func(*run,*jobList,*artifactList)}{
  {"wrong_sha",func(r *run,_ *jobList,_ *artifactList){r.HeadSHA=strings.Repeat("c",40)}},
  {"wrong_repo_id",func(r *run,_ *jobList,_ *artifactList){r.Repository.ID++}},
  {"private_visibility",func(r *run,_ *jobList,_ *artifactList){r.Repository.Private=true;r.Repository.Visibility="private"}},
  {"internal_visibility",func(r *run,_ *jobList,_ *artifactList){r.Repository.Visibility="internal"}},
  {"redirected_link",func(r *run,_ *jobList,_ *artifactList){r.HTMLURL="https://example.invalid"}},
  {"wrong_event",func(r *run,_ *jobList,_ *artifactList){r.Event="workflow_dispatch"}},
  {"missing_arm",func(_ *run,j *jobList,_ *artifactList){j.Jobs[1].Labels=[]string{"self-hosted"}}},
  {"missing_job",func(_ *run,j *jobList,_ *artifactList){j.Jobs=j.Jobs[:1]}},
  {"expired_artifact",func(_ *run,_ *jobList,a *artifactList){a.Artifacts[0].Expired=true}},
  {"missing_artifact_digest",func(_ *run,_ *jobList,a *artifactList){a.Artifacts[0].Digest=""}},
  {"missing_artifact",func(_ *run,_ *jobList,a *artifactList){a.TotalCount=0;a.Artifacts=nil}},
 }
 for _,tc:=range cases{
  t.Run(tc.name,func(t *testing.T){
   x,y,z:=synthetic(w);tc.change(&x,&y,&z)
   if _,err:=validateRun(w,x,y,z);err==nil{t.Fatal("expected rejection")}
  })
 }
}
func TestHistoricalFailuresAreNotPromoted(t *testing.T){
 w:=expected{Label:"initial failed attempt",ID:99,SHA:strings.Repeat("b",40),Conclusion:"failure"}
 r,j,a:=synthetic(w)
 j.Jobs[0].Conclusion="failure"
 got,err:=validateRun(w,r,j,a)
 if err!=nil || got.Outcome!="HISTORICAL_FAILURE_RETAINED" || got.FailedJobs!=1{
  t.Fatalf("historical failure mislabeled: %+v %v",got,err)
 }
 j.Jobs[0].Conclusion="success"
 if _,err=validateRun(w,r,j,a);err==nil{t.Fatal("failure without failed job accepted")}
}
func TestNativeOutputArtifactAndEscaping(t *testing.T){
 dir:=t.TempDir()
 r:=report{Schema:"public-ghops-actions-board/v1",SourceSHA:strings.Repeat("b",40),
  Runtime:"go1.23.2 linux/amd64",PublicRepositoryID:repoID,
  Rows:[]row{{Label:"safe<script>synthetic",RunID:99,SourceSHA:strings.Repeat("b",40),Outcome:"QUALIFIED_PUBLIC_NATIVE_SUCCESS",
    NativeAMD64:true,NativeARM64:true,ArtifactCount:1,URL:"https://github.com/SemperSupra/mcp-projection/actions/runs/99"}},
  SelectedRuns:1,QualifiedNativeSuccesses:1}
 if err:=render(dir,r);err!=nil{t.Fatal(err)}
 for _,name:=range []string{"board.json","board.csv","index.html","board.svg","board.png","SHA256SUMS"} {
  data,err:=os.ReadFile(filepath.Join(dir,name))
  if err!=nil||len(data)==0{t.Fatalf("%s missing: %v",name,err)}
  if name=="index.html"&&strings.Contains(string(data),"<script>"){t.Fatal("HTML injection not escaped")}
  if name=="board.svg"&&strings.Contains(string(data),"<script>"){t.Fatal("SVG injection not escaped")}
  if name=="board.png"&&string(data[:4])!="\x89PNG"{t.Fatal("PNG signature incorrect")}
 }
}

func TestExplicitRootPublicVisibilityAndAbbreviatedRunIdentity(t *testing.T){
 full:=repository{ID:repoID,FullName:repoName,Visibility:"public"}
 if !full.valid(){t.Fatal("valid root denied")}
 reduced:=full
 reduced.Visibility=""
 if !reduced.runIdentityValid() {t.Fatal("GitHub abbreviated run repo wrongly rejected")}
 if reduced.valid() {t.Fatal("missing explicit root visibility accepted")}
 for _,bad:=range []repository{
  {ID:repoID,FullName:repoName,Visibility:"internal"},
  {ID:repoID,FullName:repoName,Visibility:"private",Private:true},
  {ID:repoID+1,FullName:repoName,Visibility:"public"},
  {ID:repoID,FullName:repoName,Visibility:"public",Archived:true},
 }{
  if bad.valid()||bad.runIdentityValid(){t.Fatalf("invalid repository admitted: %+v",bad)}
 }
}
