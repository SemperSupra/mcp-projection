// Public synthetic SDK screen; no live endpoints or production authority.
package main

import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "sync/atomic"
 "time"

 "github.com/modelcontextprotocol/go-sdk/mcp"
)

const version = "2025-11-25"
const target = "svc12_t5"

type Row struct {
 Scenario string `json:"scenario"`
 Status string `json:"status"`
 Tools []*mcp.Tool `json:"tools"`
}
type Compact struct {
 Name string `json:"name"`
 Description string `json:"description"`
}
type Projection struct {
 Arm string `json:"arm"`
 Tools []*mcp.Tool `json:"tools"`
 Presented json.RawMessage `json:"presented"`
 Bytes int `json:"bytes"`
 Selected string `json:"selected"`
 Response string `json:"response"`
 Calls int64 `json:"calls"`
}
type Report struct {
 Protocol string `json:"protocol"`
 SDK string `json:"sdk"`
 Catalog []Row `json:"catalog"`
 Projection []Projection `json:"projection"`
}
func must(ok bool, message string) {
 if !ok { panic(message) }
}
func enc(v any) []byte {
 b,e:=json.Marshal(v); if e!=nil { panic(e) }; return b
}
func collect(ctx context.Context, cs *mcp.ClientSession) ([]*mcp.Tool,string) {
 out:=make([]*mcp.Tool,0,60)
 seen:=map[string]bool{}
 for t,e:=range cs.Tools(ctx,nil) {
  if e!=nil { return out,"HOLD_SDK_ERROR" }
  if t==nil || t.Name=="" { return out,"HOLD_SHAPE" }
  if seen[t.Name] { return out,"HOLD_DUPLICATE" }
  if len(out)>=60 { return out,"HOLD_COUNT" }
  seen[t.Name]=true
  out=append(out,t)
 }
 return out,"TRAVERSED"
}
func schemaType(t *mcp.Tool) string {
 var schema struct { Properties map[string]struct { Type string `json:"type"` } `json:"properties"` }
 if json.Unmarshal(enc(t.InputSchema),&schema)!=nil { return "" }
 return schema.Properties["query"].Type
}
func verifyNames(tools []*mcp.Tool, drift bool) {
 must(len(tools)==60,"expected 60 tools")
 for i,t:=range tools {
  name:=fmt.Sprintf("svc%02d_t%d",i/5+1,i%5+1)
  must(t.Name==name,"wrong tool name or order")
  want:="string"
  if drift && t.Name==target { want="integer" }
  must(schemaType(t)==want,"unexpected query schema")
 }
}
func stdio(fixture,scenario string) Row {
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second); defer cancel()
 cli:=mcp.NewClient(&mcp.Implementation{Name:"r40-fixture-client",Version:"1"},nil)
 cmd:=exec.CommandContext(ctx,"python3",fixture,"--server",scenario)
 cs,e:=cli.Connect(ctx,&mcp.CommandTransport{Command:cmd},&mcp.ClientSessionOptions{ProtocolVersion:version})
 if e!=nil { panic(e) }
 defer cs.Close()
 must(cs.InitializeResult().ProtocolVersion==version,"protocol mismatch")
 tools,status:=collect(ctx,cs)
 switch scenario {
 case "single","paged","empty-middle","silent-drift":
  must(status=="TRAVERSED","stable traversal unexpectedly held")
  verifyNames(tools,scenario=="silent-drift")
 case "rpc-error":
  must(status=="HOLD_SDK_ERROR" && len(tools)==20,"RPC failure not held")
 case "duplicate":
  must(status=="HOLD_DUPLICATE" && len(tools)==20,"duplicate not held")
 case "cycle":
  must(status=="HOLD_DUPLICATE" && len(tools)==40,"cycle's repeated names not held")
 default: panic("unknown case")
 }
 return Row{scenario,status,tools}
}
type args struct { Query string `json:"query" jsonschema:"fixed harmless fixture query"` }
func project(arm string) Projection {
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second); defer cancel()
 srv:=mcp.NewServer(&mcp.Implementation{Name:"r40-read-fixture",Version:"1"},&mcp.ServerOptions{PageSize:20})
 var calls atomic.Int64
 for i:=1;i<=12;i++ { for j:=1;j<=5;j++ {
  name:=fmt.Sprintf("svc%02d_t%d",i,j)
  mcp.AddTool(srv,&mcp.Tool{Name:name,Description:"Synthetic read operation "+name},
   func(_ context.Context,_ *mcp.CallToolRequest,a args)(*mcp.CallToolResult,any,error){
    calls.Add(1)
    return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:name+":"+a.Query}}},nil,nil
   })
 }}
 serverT,clientT:=mcp.NewInMemoryTransports()
 ss,e:=srv.Connect(ctx,serverT,nil); if e!=nil { panic(e) }; defer ss.Close()
 cli:=mcp.NewClient(&mcp.Implementation{Name:"r40-projection-client",Version:"1"},nil)
 cs,e:=cli.Connect(ctx,clientT,&mcp.ClientSessionOptions{ProtocolVersion:version}); if e!=nil { panic(e) }; defer cs.Close()
 must(cs.InitializeResult().ProtocolVersion==version,"protocol mismatch")
 first,e:=cs.ListTools(ctx,nil); if e!=nil { panic(e) }
 must(len(first.Tools)==20 && first.NextCursor!="","server pagination not observed")
 tools,status:=collect(ctx,cs); must(status=="TRAVERSED","native SDK enumeration failed"); verifyNames(tools,false)
 var chosen *mcp.Tool
 compact:=make([]Compact,0,len(tools))
 for _,t:=range tools { compact=append(compact,Compact{t.Name,t.Description}); if t.Name==target {chosen=t} }
 must(chosen!=nil,"missing target")
 var payload []byte
 switch arm {
 case "full": payload=enc(struct{Tools []*mcp.Tool `json:"tools"`}{tools})
 case "compact-selected": payload=enc(struct{Index []Compact `json:"index"`; Hydrated *mcp.Tool `json:"hydrated"`}{compact,chosen})
 default: panic("unknown arm")
 }
 result,e:=cs.CallTool(ctx,&mcp.CallToolParams{Name:chosen.Name,Arguments:map[string]any{"query":"fixture-read"}})
 if e!=nil {panic(e)}
 must(!result.IsError && len(result.Content)==1,"tool result error")
 t,ok:=result.Content[0].(*mcp.TextContent)
 must(ok && t.Text==target+":fixture-read" && calls.Load()==1,"unexpected read result")
 return Projection{arm,tools,json.RawMessage(payload),len(payload),chosen.Name,t.Text,calls.Load()}
}
func main(){
 if len(os.Args)!=3 { panic("usage: screen <R39 fixture path> <output>") }
 path,e:=filepath.Abs(os.Args[1]); if e!=nil {panic(e)}
 report:=Report{Protocol:version,SDK:"v1.9.1@028bb33f610e482a2effb03dc6e7cc5584638fc1"}
 for _,s:=range []string{"single","paged","empty-middle","rpc-error","duplicate","cycle","silent-drift"} {report.Catalog=append(report.Catalog,stdio(path,s))}
 for _,a:=range []string{"full","compact-selected"} {report.Projection=append(report.Projection,project(a))}
 must(report.Projection[1].Bytes<report.Projection[0].Bytes,"compact presentation did not reduce bytes")
 b:=append(enc(report),'\n')
 if e=os.WriteFile(os.Args[2],b,0600);e!=nil{panic(e)}
 fmt.Printf("R40_NATIVE catalog_cases=%d projection_arms=%d full_bytes=%d compact_bytes=%d read_calls=2\n",len(report.Catalog),len(report.Projection),report.Projection[0].Bytes,report.Projection[1].Bytes)
}
