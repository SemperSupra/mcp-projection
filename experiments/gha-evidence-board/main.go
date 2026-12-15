// Public-only GitHub Actions evidence board. No protected inputs or effects.
package main

import (
 "context"
 "crypto/sha256"
 "encoding/csv"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "html"
 "image"
 "image/color"
 "image/draw"
 "image/png"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "runtime"
 "sort"
 "strconv"
 "strings"
 "time"
)

const apiRoot = "https://api.github.com/repos/SemperSupra/mcp-projection"
const repoName = "SemperSupra/mcp-projection"
const repoID int64 = 1336123150

// Fixed and intentionally non-exhaustive selection of real public Actions
// receipts. Historical failed attempts are not silently omitted or promoted.
type expected struct {
 Label string
 ID int64
 SHA string
 Conclusion string
 RequireBoth bool
}
var selection = []expected{
 {"MCP typed receipt ABI",49248849984,"6b5c09811a2181aa423850d01689030cc6396f51","success",true},
 {"Native OCI observer",49230467493,"b056f937d044a0dc836747a3f78a84e522dfe5aa","success",true},
 {"Corrected visual provenance",49251491261,"1db20b80e486255eb01d73e45a6fb434d5300ed5","success",true},
 {"Cross-run OCI consumer",49249891765,"54dd8b2cf06df11a50cc6cecbcc80ac3222301e5","success",true},
 {"Offline SDK custody",49243291373,"a40b333fe409e51eef39743fb8e281fe1468510d","success",true},
 {"Initial OCI product failure",49229491188,"463350d56fa001637fe5f2092b769184d44197e9","failure",false},
 {"OCI correction partial failure",49229817041,"091194112937d19fd3e7a33fe8e5c15f7cc77b48","failure",false},
}
type repository struct {
 ID int64 `json:"id"`
 FullName string `json:"full_name"`
 Visibility string `json:"visibility"`
 Private bool `json:"private"`
 Archived bool `json:"archived"`
}
type run struct {
 ID int64 `json:"id"`
 Name string `json:"name"`
 HeadSHA string `json:"head_sha"`
 Status string `json:"status"`
 Conclusion string `json:"conclusion"`
 Event string `json:"event"`
 HTMLURL string `json:"html_url"`
 Repository repository `json:"repository"`
}
type job struct {
 Name string `json:"name"`
 Labels []string `json:"labels"`
 Status string `json:"status"`
 Conclusion string `json:"conclusion"`
}
type jobList struct {
 TotalCount int `json:"total_count"`
 Jobs []job `json:"jobs"`
}
type artifact struct {
 ID int64 `json:"id"`
 Name string `json:"name"`
 Digest string `json:"digest"`
 Expired bool `json:"expired"`
}
type artifactList struct {
 TotalCount int `json:"total_count"`
 Artifacts []artifact `json:"artifacts"`
}
type row struct {
 Label string `json:"label"`
 RunID int64 `json:"run_id"`
 SourceSHA string `json:"source_sha"`
 Workflow string `json:"workflow"`
 Outcome string `json:"outcome"`
 Status string `json:"status"`
 JobCount int `json:"job_count"`
 NativeAMD64 bool `json:"native_amd64_success"`
 NativeARM64 bool `json:"native_arm64_success"`
 FailedJobs int `json:"failed_jobs"`
 ArtifactCount int `json:"artifact_count"`
 ArtifactIDs []int64 `json:"artifact_ids"`
 URL string `json:"url"`
}
type report struct {
 Schema string `json:"schema"`
 SelectionNote string `json:"selection_note"`
 SourceSHA string `json:"source_sha"`
 Runtime string `json:"runtime"`
 GeneratedUTC string `json:"generated_utc"`
 PublicRepositoryID int64 `json:"public_repository_id"`
 SelectedRuns int `json:"selected_runs"`
 QualifiedNativeSuccesses int `json:"qualified_native_successes"`
 PreservedHistoricalFailures int `json:"preserved_historical_failures"`
 Rows []row `json:"rows"`
}

func (r repository) valid() bool {
 return r.ID==repoID && r.FullName==repoName && r.Visibility=="public" && !r.Private && !r.Archived
}
// GitHub's embedded workflow_run.repository is a reduced repository shape and
// may omit visibility. Only call this AFTER independently verifying the full
// GET /repos identity with explicit public visibility via valid() above.
func (r repository) runIdentityValid() bool {
 return r.ID==repoID && r.FullName==repoName && !r.Private && !r.Archived &&
  (r.Visibility=="" || r.Visibility=="public")
}
func validateRun(w expected,r run, j jobList, a artifactList)(row,error){
 if r.ID!=w.ID || r.HeadSHA!=w.SHA || r.Status!="completed" || r.Conclusion!=w.Conclusion || r.Event!="pull_request" || !r.Repository.runIdentityValid() {
  return row{},errors.New("run identity, visibility, SHA, event, or conclusion mismatch")
 }
 wantedURL:=fmt.Sprintf("https://github.com/SemperSupra/mcp-projection/actions/runs/%d",w.ID)
 if r.HTMLURL!=wantedURL {return row{},errors.New("untrusted workflow link")}
 if len(j.Jobs)==0 || len(j.Jobs)!=j.TotalCount {return row{},errors.New("incomplete job readback")}
 if a.TotalCount!=len(a.Artifacts) {return row{},errors.New("artifact pagination incomplete")}
 out:=row{Label:w.Label,RunID:w.ID,SourceSHA:w.SHA,Workflow:r.Name,Status:r.Status,
  JobCount:len(j.Jobs),ArtifactCount:len(a.Artifacts),URL:wantedURL,ArtifactIDs:[]int64{}}
 for _,it:=range j.Jobs{
  if it.Status!="completed"{return row{},errors.New("nonterminal job")}
  if it.Conclusion=="failure"{out.FailedJobs++}
  for _,label:=range it.Labels{
   if label=="ubuntu-24.04" && it.Conclusion=="success"{out.NativeAMD64=true}
   if label=="ubuntu-24.04-arm" && it.Conclusion=="success"{out.NativeARM64=true}
  }
 }
 for _,it:=range a.Artifacts{
  if it.ID<=0 || !strings.HasPrefix(it.Digest,"sha256:") || len(it.Digest)!=71 || it.Expired {return row{},errors.New("invalid or expired public artifact")}
  out.ArtifactIDs=append(out.ArtifactIDs,it.ID)
 }
 if w.Conclusion=="success"{
  if w.RequireBoth && (!out.NativeAMD64 || !out.NativeARM64) {return row{},errors.New("native two-architecture proof missing")}
  if out.FailedJobs!=0 || out.ArtifactCount==0{return row{},errors.New("success lacked jobs or artifact custody")}
  out.Outcome="QUALIFIED_PUBLIC_NATIVE_SUCCESS"
 }else{
  if out.FailedJobs==0{return row{},errors.New("historical failed run not evidenced")}
  out.Outcome="HISTORICAL_FAILURE_RETAINED"
 }
 return out,nil
}
type reader struct{
 client *http.Client
 token string
}
func newReader(token string)(*reader,error){
 if len(token)<20{return nil,errors.New("ephemeral read-only job identity unavailable")}
 return &reader{client:&http.Client{Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}},token:token},nil
}
func (rd *reader) fetch(ctx context.Context,suffix string,out any)error{
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,apiRoot+suffix,nil)
 if err!=nil{return err}
 req.Header.Set("Authorization","Bearer "+rd.token)
 req.Header.Set("Accept","application/vnd.github+json")
 req.Header.Set("X-GitHub-Api-Version","2022-11-28")
 req.Header.Set("User-Agent","public-native-ghops-evidence-board/1")
 res,err:=rd.client.Do(req)
 if err!=nil{return errors.New("public provider request unavailable")}
 defer res.Body.Close()
 if res.StatusCode!=http.StatusOK{return fmt.Errorf("public provider refused read: HTTP %d",res.StatusCode)}
 bounded,err:=io.ReadAll(io.LimitReader(res.Body,1<<20+1))
 if err!=nil || len(bounded)>1<<20{return errors.New("provider response missing or oversized")}
 if err=json.Unmarshal(bounded,out);err!=nil{return errors.New("malformed public provider response")}
 return nil
}
func observe(ctx context.Context,token,source string)(report,error){
 rd,err:=newReader(token);if err!=nil{return report{},err}
 var root repository
 if err=rd.fetch(ctx,"",&root);err!=nil{return report{},err}
 if !root.valid(){return report{},errors.New("public repository identity or visibility mismatch")}
 result:=report{Schema:"public-ghops-actions-board/v1",SelectionNote:"Curated fixed selection of public validation runs, not a population-wide reliability metric or protected GHOPS release.",
 SourceSHA:source,Runtime:runtime.Version()+" "+runtime.GOOS+"/"+runtime.GOARCH,GeneratedUTC:time.Now().UTC().Format(time.RFC3339),
 PublicRepositoryID:repoID,Rows:[]row{}}
 for _,w:=range selection{
  var item run
  if err=rd.fetch(ctx,fmt.Sprintf("/actions/runs/%d",w.ID),&item);err!=nil{return report{},fmt.Errorf("run %d: %w",w.ID,err)}
  var jobs jobList
  if err=rd.fetch(ctx,fmt.Sprintf("/actions/runs/%d/jobs?per_page=100",w.ID),&jobs);err!=nil{return report{},fmt.Errorf("jobs %d: %w",w.ID,err)}
  var artifacts artifactList
  if err=rd.fetch(ctx,fmt.Sprintf("/actions/runs/%d/artifacts?per_page=100",w.ID),&artifacts);err!=nil{return report{},fmt.Errorf("artifacts %d: %w",w.ID,err)}
  row,err:=validateRun(w,item,jobs,artifacts)
  if err!=nil{return report{},fmt.Errorf("evidence run %d: %w",w.ID,err)}
  result.Rows=append(result.Rows,row)
  if row.Outcome=="QUALIFIED_PUBLIC_NATIVE_SUCCESS"{result.QualifiedNativeSuccesses++}
  if row.Outcome=="HISTORICAL_FAILURE_RETAINED"{result.PreservedHistoricalFailures++}
 }
 result.SelectedRuns=len(result.Rows)
 return result,nil
}
func write(path string,data []byte)error{return os.WriteFile(path,data,0600)}
func render(dir string,r report)error{
 if err:=os.MkdirAll(dir,0700);err!=nil{return err}
 content,err:=json.MarshalIndent(r,"","  ");if err!=nil{return err}
 if err=write(filepath.Join(dir,"board.json"),append(content,'\n'));err!=nil{return err}
 var csvBuf strings.Builder
 c:=csv.NewWriter(&csvBuf)
 if err=c.Write([]string{"label","run_id","head_sha","outcome","amd64_success","arm64_success","failed_jobs","artifacts","run_url"});err!=nil{return err}
 for _,v:=range r.Rows{
  if err=c.Write([]string{v.Label,strconv.FormatInt(v.RunID,10),v.SourceSHA,v.Outcome,
   strconv.FormatBool(v.NativeAMD64),strconv.FormatBool(v.NativeARM64),strconv.Itoa(v.FailedJobs),strconv.Itoa(v.ArtifactCount),v.URL});err!=nil{return err}
 }
 c.Flush();if err=c.Error();err!=nil{return err}
 if err=write(filepath.Join(dir,"board.csv"),[]byte(csvBuf.String()));err!=nil{return err}
 var h strings.Builder
 h.WriteString("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Public GHA qualification evidence</title><style>body{font-family:system-ui;background:#101b2b;color:#edf5ff;margin:3rem auto;max-width:1150px;padding:0 1rem}table{width:100%;border-collapse:collapse;font-size:.88rem}td,th{padding:.75rem;text-align:left;border-bottom:1px solid #415267}a{color:#8cdcff}.ok{color:#8bffbd}.fail{color:#ffb6a4}.muted{color:#b4bfd0}</style><h1>Public GitHub Actions qualification evidence</h1>")
 fmt.Fprintf(&h,"<p>%d source-bound native successes; %d historical failures retained. <strong>Selected evidence only—not an overall success rate.</strong></p>",r.QualifiedNativeSuccesses,r.PreservedHistoricalFailures)
 h.WriteString("<table><thead><tr><th>Experiment</th><th>Run</th><th>Observed outcome</th><th>Native x64/ARM64</th><th>Artifacts</th></tr></thead><tbody>")
 for _,v:=range r.Rows{
  class:="ok";if v.Outcome=="HISTORICAL_FAILURE_RETAINED"{class="fail"}
  fmt.Fprintf(&h,"<tr><td>%s</td><td><a href=\"%s\">%d</a></td><td class=\"%s\">%s</td><td>%t / %t</td><td>%d</td></tr>",
   html.EscapeString(v.Label),html.EscapeString(v.URL),v.RunID,class,html.EscapeString(v.Outcome),v.NativeAMD64,v.NativeARM64,v.ArtifactCount)
 }
 h.WriteString("</tbody></table>")
 fmt.Fprintf(&h,"<p class=\"muted\">Public repository immutable ID: %d. Head of this board: %s. Runtime: %s.</p>",r.PublicRepositoryID,html.EscapeString(r.SourceSHA),html.EscapeString(r.Runtime))
 h.WriteString("<p class=\"muted\">Source identity, job labels, event, terminal state and artifact metadata verified by native read-only GitHub API calls. No protected application or host is qualified by this board.</p></html>")
 if err=write(filepath.Join(dir,"index.html"),[]byte(h.String()));err!=nil{return err}
 var svg strings.Builder
 svg.WriteString("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1180\" height=\"800\" viewBox=\"0 0 1180 800\"><rect width=\"1180\" height=\"800\" fill=\"#101b2b\"/>")
 svg.WriteString("<text x=\"45\" y=\"60\" font-size=\"29\" fill=\"#e9f2ff\" font-family=\"sans-serif\">Public Actions qualification — selected evidence</text>")
 fmt.Fprintf(&svg,"<text x=\"45\" y=\"96\" font-size=\"17\" fill=\"#b4bfd0\" font-family=\"sans-serif\">Native successes %d   |   Historical failures %d   |   Not an overall success rate</text>",r.QualifiedNativeSuccesses,r.PreservedHistoricalFailures)
 for i,v:=range r.Rows{
  y:=145+i*78;color:="#4bd9a7";if v.Outcome=="HISTORICAL_FAILURE_RETAINED"{color="#f58b76"}
  fmt.Fprintf(&svg,"<rect x=\"43\" y=\"%d\" width=\"1085\" height=\"62\" rx=\"8\" fill=\"#21314a\"/><rect x=\"43\" y=\"%d\" width=\"12\" height=\"62\" fill=\"%s\"/><text x=\"70\" y=\"%d\" font-size=\"19\" fill=\"#edf5ff\" font-family=\"sans-serif\">%s</text><text x=\"70\" y=\"%d\" font-size=\"14\" fill=\"#b4bfd0\" font-family=\"sans-serif\">Run %d · %s · %d artifacts</text><text x=\"960\" y=\"%d\" font-size=\"17\" fill=\"%s\" font-family=\"sans-serif\">%s</text>",
   y,y,color,y+25,html.EscapeString(v.Label),y+46,v.RunID,html.EscapeString(v.Outcome),v.ArtifactCount,y+36,color,strings.ToUpper(strings.Split(v.Outcome,"_")[0]))
 }
 svg.WriteString("</svg>")
 if err=write(filepath.Join(dir,"board.svg"),[]byte(svg.String()));err!=nil{return err}
 img:=image.NewRGBA(image.Rect(0,0,1180,800))
 draw.Draw(img,img.Bounds(),&image.Uniform{C:color.RGBA{16,27,43,255}},image.Point{},draw.Src)
 for i,v:=range r.Rows{
  y:=145+i*78
  bar:=color.RGBA{75,217,167,255};if v.Outcome=="HISTORICAL_FAILURE_RETAINED"{bar=color.RGBA{245,139,118,255}}
  draw.Draw(img,image.Rect(43,y,1130,y+60),&image.Uniform{C:color.RGBA{33,49,74,255}},image.Point{},draw.Src)
  draw.Draw(img,image.Rect(43,y,80,y+60),&image.Uniform{C:bar},image.Point{},draw.Src)
  // Two explicit native job segments, where source/job labels prove success.
  if v.NativeAMD64{draw.Draw(img,image.Rect(850,y+12,930,y+29),&image.Uniform{C:bar},image.Point{},draw.Src)}
  if v.NativeARM64{draw.Draw(img,image.Rect(850,y+32,930,y+49),&image.Uniform{C:bar},image.Point{},draw.Src)}
 }
 pf,err:=os.OpenFile(filepath.Join(dir,"board.png"),os.O_CREATE|os.O_TRUNC|os.O_WRONLY,0600);if err!=nil{return err}
 if err=png.Encode(pf,img);err!=nil{pf.Close();return err}
 if err=pf.Close();err!=nil{return err}
 names:=[]string{"board.json","board.csv","index.html","board.svg","board.png"}
 sort.Strings(names)
 var sums strings.Builder
 for _,name:=range names{
  bytes,err:=os.ReadFile(filepath.Join(dir,name));if err!=nil{return err}
  sum:=sha256.Sum256(bytes)
  fmt.Fprintf(&sums,"%s  %s\n",hex.EncodeToString(sum[:]),name)
 }
 return write(filepath.Join(dir,"SHA256SUMS"),[]byte(sums.String()))
}
func main(){
 out:=flag.String("out","","output directory for public evidence")
 source:=flag.String("source","","exact public candidate commit SHA")
 flag.Parse()
 if *out=="" || len(*source)!=40 {fmt.Fprintln(os.Stderr,"invalid fixed output/source input");os.Exit(2)}
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Minute);defer cancel()
 r,err:=observe(ctx,os.Getenv("GITHUB_TOKEN"),*source)
 if err!=nil {fmt.Fprintln(os.Stderr,"PUBLIC_READBACK_FAILED:",err);os.Exit(1)}
 if err=render(*out,r);err!=nil {fmt.Fprintln(os.Stderr,"PUBLIC_RENDER_FAILED");os.Exit(1)}
 fmt.Printf("PUBLIC_BOARD_PASS source=%s native_success=%d retained_failure=%d selected=%d arch=%s\n",
  *source,r.QualifiedNativeSuccesses,r.PreservedHistoricalFailures,r.SelectedRuns,runtime.GOARCH)
}
