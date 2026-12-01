// Public qualification upstreams. Fixed public read-only operations only.
// No credentials, account access, inference, or arbitrary CLI/HTTP proxy.
package main

import (
 "context"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "os"
 "os/exec"
 "strings"
 "sync/atomic"
 "time"
)

const limit = 2 << 20
type service struct {
 role string
 calls atomic.Uint64
 rejects atomic.Uint64
 lastReject atomic.Value
}

func (s *service) github(ctx context.Context) map[string]any {
 t:=http.DefaultTransport.(*http.Transport).Clone(); t.Proxy=nil
 c:=http.Client{Transport:t, Timeout:12*time.Second,
 CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,err:=http.NewRequestWithContext(ctx,"GET","https://api.github.com/repos/octocat/Hello-World",nil)
 if err!=nil{return map[string]any{"status":"REQUEST_INVALID"}}
 req.Header.Set("Accept","application/vnd.github+json")
 req.Header.Set("User-Agent","public-mcp-read-qualification")
 resp,err:=c.Do(req)
 if err!=nil{return map[string]any{"status":"NETWORK_UNAVAILABLE"}}
 defer resp.Body.Close()
 if resp.StatusCode!=200{return map[string]any{"status":"HTTP_BOUNDARY","http_status":resp.StatusCode}}
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,limit+1))
 if err!=nil||len(raw)>limit{return map[string]any{"status":"BODY_BOUNDARY"}}
 var obj struct{ID int64 `json:"id"`; FullName string `json:"full_name"`; Private *bool `json:"private"`}
 if json.Unmarshal(raw,&obj)!=nil||obj.ID<=0||obj.FullName!="octocat/Hello-World"||obj.Private==nil||*obj.Private{
 return map[string]any{"status":"INVALID_RESPONSE"}}
 return map[string]any{"status":"OBSERVED_PUBLIC_REPOSITORY","id":obj.ID,"repository":obj.FullName,"http_status":200}
}
func (s *service) router(ctx context.Context) map[string]any {
 ctx,cancel:=context.WithTimeout(ctx,20*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"/provider-meta","public","openrouter.models")
 cmd.Env=[]string{"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt","HOME=/tmp","PATH=/usr/bin:/bin"}
 output,err:=cmd.Output()
 if len(output)>limit{return map[string]any{"status":"BODY_BOUNDARY"}}
 var obj struct {
 Status string `json:"status"`
 Count *int `json:"record_count"`
 HTTP int `json:"http_status"`
 Account *bool `json:"account_access"`
 Inference *bool `json:"inference_executed"`
 Spend *bool `json:"spend_authorized"`
 }
 if json.Unmarshal(output,&obj)!=nil{return map[string]any{"status":"ADAPTER_FAILURE"}}
 if obj.Account==nil||obj.Inference==nil||obj.Spend==nil||*obj.Account||*obj.Inference||*obj.Spend{
 return map[string]any{"status":"ADAPTER_BOUNDARY"}}
 if err!=nil||obj.Status!="OBSERVED_PAGE_ONLY"||obj.HTTP!=200||obj.Count==nil||*obj.Count<1{
 return map[string]any{"status":"CATALOG_NOT_OBSERVED","http_status":obj.HTTP}}
 return map[string]any{"status":"OBSERVED_PUBLIC_CATALOG_PAGE","record_count":*obj.Count,"http_status":200,"spend_authorized":false}
}
func write(w http.ResponseWriter,id json.RawMessage,r any,code int) {
 w.Header().Set("Content-Type","application/json")
 v:=map[string]any{"jsonrpc":"2.0","id":id}
 if code!=0{v["error"]=map[string]any{"code":code,"message":"invalid or unsupported request"}}else{v["result"]=r}
 _=json.NewEncoder(w).Encode(v)
}
func (s *service) reject(w http.ResponseWriter,id json.RawMessage,category string){
 s.rejects.Add(1); s.lastReject.Store(category); write(w,id,nil,-32602)
}
func (s *service) handle(w http.ResponseWriter,r *http.Request){
 if r.Method!="POST"{w.WriteHeader(405);return}
 var q struct{JSONRPC string `json:"jsonrpc"`; ID json.RawMessage `json:"id"`; Method string `json:"method"`; Params json.RawMessage `json:"params"`}
 d:=json.NewDecoder(http.MaxBytesReader(w,r.Body,65536))
 if d.Decode(&q)!=nil||q.JSONRPC!="2.0"{write(w,nil,nil,-32700);return}
 if q.Method=="notifications/initialized"{w.WriteHeader(202);return}
 switch q.Method{
 case "initialize":
 write(w,q.ID,map[string]any{"protocolVersion":"2025-06-18","serverInfo":map[string]string{"name":s.role,"version":"0.1.0"},"capabilities":map[string]any{"tools":map[string]bool{"listChanged":false}}},0)
 case "ping":write(w,q.ID,map[string]any{},0)
 case "tools/list":
 write(w,q.ID,map[string]any{"tools":[]any{map[string]any{"name":"read_metadata","description":"Read fixed public "+s.role+" metadata. No account data, inference or mutation.","inputSchema":map[string]any{"type":"object","properties":map[string]any{},"additionalProperties":false}}}},0)
 case "tools/call":
 var p struct{Name string `json:"name"`; Arguments json.RawMessage `json:"arguments"`; Meta json.RawMessage `json:"_meta"`}
 decoder:=json.NewDecoder(strings.NewReader(string(q.Params)));decoder.DisallowUnknownFields()
 if decoder.Decode(&p)!=nil{s.reject(w,q.ID,"INVALID_CALL_ENVELOPE");return}
 if p.Name!="read_metadata"{s.reject(w,q.ID,"UNRECOGNIZED_TOOL");return}
 // MCP metadata is protocol information only, never identity or authority.
 if len(p.Meta)>0 && !strings.HasPrefix(strings.TrimSpace(string(p.Meta)),"{") && string(p.Meta)!="null" {s.reject(w,q.ID,"INVALID_PROTOCOL_METADATA");return}
 if len(p.Arguments)>0 && strings.TrimSpace(string(p.Arguments))!="null" {
  var a map[string]json.RawMessage
  if !strings.HasPrefix(strings.TrimSpace(string(p.Arguments)),"{")||json.Unmarshal(p.Arguments,&a)!=nil||len(a)!=0{
   s.reject(w,q.ID,"INVALID_ARGUMENTS");return}
 }
 s.calls.Add(1)
 var result map[string]any
 if s.role=="github"{result=s.github(r.Context())}else{result=s.router(r.Context())}
 result["provider"]=s.role
 encoded,_:=json.Marshal(result)
 ok:=result["status"]=="OBSERVED_PUBLIC_REPOSITORY"||result["status"]=="OBSERVED_PUBLIC_CATALOG_PAGE"
 write(w,q.ID,map[string]any{"content":[]any{map[string]string{"type":"text","text":string(encoded)}},"isError":!ok},0)
 default:write(w,q.ID,nil,-32601)
 }
}
func main(){
 if len(os.Args)!=2||(os.Args[1]!="github"&&os.Args[1]!="openrouter"){os.Exit(2)}
 s:=&service{role:os.Args[1]}
 mux:=http.NewServeMux()
 mux.HandleFunc("/mcp",s.handle)
 mux.HandleFunc("/health",func(w http.ResponseWriter,r *http.Request){
  if r.Method!="GET"{w.WriteHeader(405);return}
  _=json.NewEncoder(w).Encode(map[string]any{"ready":true,"calls":s.calls.Load(),"role":s.role,"rejects":s.rejects.Load(),"last_reject":s.lastReject.Load()})
 })
 server:=http.Server{Addr:":8080",Handler:mux,ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:30*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:16384}
 if err:=server.ListenAndServe();err!=nil{fmt.Fprintln(os.Stderr,"upstream stopped");os.Exit(1)}
}
