// Public synthetic repository observation, executed by a native xyOps Event Plugin.
// Fixed public input only. No account credentials, arbitrary URL, command, or file input.
package main

import (
 "crypto/sha1"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "os"
 "regexp"
 "strconv"
 "strings"
 "time"
)

const source = "e6c5a8587fb86c89661da66ac61c5a8f77d7c6da"
const base = "https://raw.githubusercontent.com/SemperSupra/mcp-projection/" + source + "/experiments/ephemeral-mcp/fixtures/"
var blobs = map[string]string{"v1":"339142f38928f8546cea45993c8100e5eb0998c5", "v2":"1bce28b43ad3893d6849008d2b6b763bdd9a66a8"}
var id = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{2,95}$")
type params struct { Revision string `json:"revision"`; LogicalID string `json:"logical_id"` }
type job struct {
 XY int `json:"xy"`
 Type string `json:"type"`
 Plugin string `json:"plugin"`
 ID string `json:"id"`
 Event string `json:"event"`
 Source string `json:"source"`
 Now json.Number `json:"now"`
 Params json.RawMessage `json:"params"`
}
type result struct { XY int `json:"xy"`; Complete bool `json:"complete"`; Code int `json:"code"`; Description string `json:"description"` }
func decode(data []byte, target any, strict bool) error {
 d:=json.NewDecoder(strings.NewReader(string(data))); d.UseNumber()
 if strict {d.DisallowUnknownFields()}
 if err:=d.Decode(target);err!=nil{return err}
 var trailing any
 if d.Decode(&trailing)!=io.EOF{return fmt.Errorf("trailing data")}
 return nil
}
// Method revision is an authority/readback precondition, not part of occurrence identity.
// This fixture uses a single trusted logical ID; it does not migrate any legacy event IDs.
func occurrence(logical string, epoch int64) string {
 h:=sha256.Sum256([]byte(fmt.Sprintf("public-repo-observation/v1\n%s\n%d",logical,epoch)))
 return fmt.Sprintf("%x",h)
}
func readFixture(p params)(string,error){
 expected,ok:=blobs[p.Revision]
 if !ok||p.LogicalID!="public-repo-observation-001" {return "",fmt.Errorf("unknown fixture")}
 client:=&http.Client{Timeout:12*time.Second,Transport:&http.Transport{Proxy:nil},CheckRedirect:func(*http.Request,[]*http.Request)error{return fmt.Errorf("redirect denied")}}
 req,err:=http.NewRequest(http.MethodGet,base+"skill-"+p.Revision+".txt",nil);if err!=nil{return "",fmt.Errorf("request build")}
 req.Header.Set("Accept","text/plain")
 resp,err:=client.Do(req);if err!=nil{return "",fmt.Errorf("public read failed")}
 defer resp.Body.Close()
 if resp.StatusCode!=200{return "",fmt.Errorf("public read HTTP %d",resp.StatusCode)}
 body,err:=io.ReadAll(io.LimitReader(resp.Body,4097));if err!=nil||len(body)>4096{return "",fmt.Errorf("public read size")}
 sum:=sha1.Sum(append([]byte(fmt.Sprintf("blob %d%c",len(body),0)),body...))
 actual:=fmt.Sprintf("%x",sum)
 if actual!=expected{return "",fmt.Errorf("public fixture digest mismatch")}
 return actual,nil
}
func observe(raw []byte, fetch func(params)(string,error))(string,error){
 var j job
 if len(raw)==0||len(raw)>65536||decode(raw,&j,false)!=nil{return "",fmt.Errorf("invalid job")}
 if j.XY!=1||j.Type!="event"||j.Plugin!="public_repo_observe"||j.Source!="scheduler"||!id.MatchString(j.ID)||!id.MatchString(j.Event){return "",fmt.Errorf("job identity denied")}
 epoch,err:=strconv.ParseInt(j.Now.String(),10,64);if err!=nil||epoch<1{return "",fmt.Errorf("invalid native timestamp")}
 var p params
 if decode(j.Params,&p,true)!=nil||p.LogicalID!="public-repo-observation-001"||blobs[p.Revision]==""{return "",fmt.Errorf("fixture policy denied")}
 digest,err:=fetch(p);if err!=nil{return "",err};if digest!=blobs[p.Revision]{return "",fmt.Errorf("fixture digest mismatch")}
 return fmt.Sprintf("PUBLIC_REPO_OBS %s %s %d %s",p.Revision,digest,epoch,occurrence(p.LogicalID,epoch)),nil
}
func main(){
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,65537));var desc string
 if err==nil{desc,err=observe(raw,readFixture)}
 if err!=nil{_ = json.NewEncoder(os.Stdout).Encode(result{1,true,1,"public observation denied or unavailable"});os.Exit(1)}
 _ = json.NewEncoder(os.Stdout).Encode(result{1,true,0,desc})
}
