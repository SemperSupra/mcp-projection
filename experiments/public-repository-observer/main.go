// Public, credential-free, read-only repository observation.
package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log"
 "net/http"
 "os"
 "strings"
 "time"

 "github.com/modelcontextprotocol/go-sdk/mcp"
)

var targets = []string{"golang/go", "podman-container-tools/podman", "modelcontextprotocol/go-sdk"}
// Stable public numeric identities, independently observed before admission.
var expectedIDs = map[string]int64{"golang/go":23096959, "podman-container-tools/podman":109145553, "modelcontextprotocol/go-sdk":971300888}

type Args struct {
 Repository string `json:"repository"`
}
type Observation struct {
 ID int64 `json:"id"`
 FullName string `json:"full_name"`
 Visibility string `json:"visibility"`
 Private *bool `json:"private"`
 DefaultBranch string `json:"default_branch"`
 Archived *bool `json:"archived"`
 Stars int `json:"stargazers_count"`
 Forks int `json:"forks_count"`
 ObservedUTC string `json:"observed_utc"`
}

func allowed(name string) bool {
 for _, target := range targets { if name == target { return true } }
 return false
}

func observe(ctx context.Context, client *http.Client, name string) (Observation,error) {
 var out Observation
 if !allowed(name) { return out,errors.New("repository outside public allowlist") }
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,"https://api.github.com/repos/"+name,nil)
 if err!=nil{return out,errors.New("request construction failed")}
 req.Header.Set("Accept","application/vnd.github+json")
 req.Header.Set("User-Agent","public-repository-observer/0.1")
 req.Header.Set("X-GitHub-Api-Version","2022-11-28")
 resp,err:=client.Do(req)
 if err!=nil{return out,errors.New("public provider request unavailable")}
 defer resp.Body.Close()
 if resp.StatusCode!=200{
  // Report only a bounded status, not response body, headers or credentials.
  return out,fmt.Errorf("public provider status %d",resp.StatusCode)
 }
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,262145))
 if err!=nil||len(raw)>262144{return out,errors.New("invalid provider response size")}
 if json.Unmarshal(raw,&out)!=nil||out.ID!=expectedIDs[name]||out.FullName!=name||out.Private==nil||*out.Private||out.Visibility!="public"||out.DefaultBranch==""||out.Archived==nil||out.Stars<0||out.Forks<0 {
  return Observation{},errors.New("invalid public repository identity")
 }
 out.ObservedUTC=time.Now().UTC().Format(time.RFC3339)
 log.Printf("PUBLIC_GET_OK %s",name)
 return out,nil
}

// Credential is attached only at the fixed provider GET effect boundary.
type nativeReadTransport struct { next http.RoundTripper; token string }
func (t nativeReadTransport) RoundTrip(r *http.Request)(*http.Response,error) {
 if r.Method!="GET"||r.URL.Scheme!="https"||r.URL.Host!="api.github.com"||r.URL.User!=nil||r.URL.RawQuery!=""||r.URL.RawPath!=""||!strings.HasPrefix(r.URL.Path,"/repos/")||!allowed(strings.TrimPrefix(r.URL.Path,"/repos/")){
  return nil,errors.New("provider transport outside allowlist")
 }
 r=r.Clone(r.Context())
 if t.token!="" {r.Header.Set("Authorization","Bearer "+t.token)} else {r.Header.Del("Authorization")}
 return t.next.RoundTrip(r)
}
func readJobToken() (string,error) {
 if os.Getenv("PUBLIC_OBSERVER_JOB_AUTH")!="1" {return "",nil}
 const path="/run/secrets/public_observer_api"
 info,err:=os.Lstat(path)
 if err!=nil||!info.Mode().IsRegular()||info.Mode().Perm()!=0400{return "",errors.New("job credential mount missing or invalid")}
 f,err:=os.Open(path)
 if err!=nil{return "",errors.New("job credential unreadable")}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!opened.Mode().IsRegular()||!os.SameFile(info,opened){return "",errors.New("job credential mount changed")}
 b,err:=io.ReadAll(io.LimitReader(f,1025))
 if err!=nil||len(b)<20||len(b)>1024{return "",errors.New("job credential size invalid")}
 token:=string(b)
 for _,c:=range token {if !((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.'){return "",errors.New("job credential syntax invalid")}}
 log.Print("NATIVE_JOB_CREDENTIAL_MOUNT=PASS")
 return token,nil
}
func publicClient(token string) *http.Client {
 t:=http.DefaultTransport.(*http.Transport).Clone()
 t.Proxy=nil
 return &http.Client{Transport:nativeReadTransport{next:t,token:token},Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
}

func serve() error {
 s:=mcp.NewServer(&mcp.Implementation{Name:"public-repository-observer",Version:"0.1.0"},nil)
 token,err:=readJobToken()
 if err!=nil{return err}
 c:=publicClient(token)
 mcp.AddTool(s,&mcp.Tool{Name:"observe_public_repository",Description:"Observe one allowlisted public upstream repository. Read only; no credentials or arbitrary URLs."},
  func(ctx context.Context,_ *mcp.CallToolRequest,a Args)(*mcp.CallToolResult,Observation,error){
   o,e:=observe(ctx,c,a.Repository)
   if e!=nil && allowed(a.Repository) {log.Printf("PUBLIC_GET_FAILED %s: %v",a.Repository,e)}
   return nil,o,e
  })
 h:=mcp.NewStreamableHTTPHandler(func(*http.Request)*mcp.Server{return s},&mcp.StreamableHTTPOptions{Stateless:true,JSONResponse:true})
 mux:=http.NewServeMux()
 mux.Handle("/mcp",http.MaxBytesHandler(h,65536))
 mux.HandleFunc("/healthz",func(w http.ResponseWriter,r *http.Request){if r.Method!="GET"{w.WriteHeader(405);return};_,_=w.Write([]byte("alive\n"))})
 srv:=&http.Server{Addr:":8080",Handler:mux,ReadHeaderTimeout:5*time.Second,ReadTimeout:20*time.Second,WriteTimeout:25*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192}
 return srv.ListenAndServe()
}

func collect() error {
 ctx,cancel:=context.WithTimeout(context.Background(),80*time.Second);defer cancel()
 client:=mcp.NewClient(&mcp.Implementation{Name:"public-report-client",Version:"0.1.0"},nil)
 sess,err:=client.Connect(ctx,&mcp.StreamableClientTransport{Endpoint:"http://127.0.0.1:18080/mcp"},nil)
 if err!=nil{return fmt.Errorf("MCP initialize: %w",err)}
 defer sess.Close()
 ts,err:=sess.ListTools(ctx,nil)
 if err!=nil||ts==nil||len(ts.Tools)!=1||ts.Tools[0].Name!="observe_public_repository"{return errors.New("unexpected catalog")}
 call:=func(name string)(*mcp.CallToolResult,error){return sess.CallTool(ctx,&mcp.CallToolParams{Name:"observe_public_repository",Arguments:map[string]any{"repository":name}})}
 denied,e:=call("outside/allowlist")
 if e==nil&&(denied==nil||!denied.IsError){return errors.New("nonallowlisted input accepted")}
 rows:=make([]Observation,0,len(targets))
 for _,name:=range targets {
  r,e:=call(name)
  if e!=nil{return fmt.Errorf("MCP call %s: %w",name,e)}
  if r==nil||r.IsError{return fmt.Errorf("public observation failed for %s",name)}
  raw,e:=json.Marshal(r.StructuredContent)
  var o Observation
  if e!=nil||json.Unmarshal(raw,&o)!=nil||o.ID!=expectedIDs[name]||o.FullName!=name||o.Visibility!="public"||o.Private==nil||*o.Private{return errors.New("invalid typed MCP observation")}
  rows=append(rows,o)
 }
 report:=struct{
  Schema string `json:"schema"`
  Transport string `json:"transport"`
  Denied bool `json:"nonallowlisted_denied"`
  Repositories []Observation `json:"repositories"`
 }{"public-repository-observation/v1","mcp-streamable-http",true,rows}
 enc:=json.NewEncoder(os.Stdout);enc.SetIndent("","  ")
 return enc.Encode(report)
}

func main(){
 if len(os.Args)!=2{log.Fatal("usage: repo-observer serve|collect")}
 var err error
 switch os.Args[1]{case "serve":err=serve();case "collect":err=collect();default:err=errors.New("unknown command")}
 if err!=nil{log.Fatal(err)}
}
