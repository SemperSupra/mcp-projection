// Public synthetic composition of R40 compact presentation and R45 bounded recovery.
// No live service, credentials, actual actor, or authorization assertion.
package main

import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "strings"
 "sync/atomic"
 "time"

 "github.com/modelcontextprotocol/go-sdk/mcp"
)

const modern="2026-07-28"
const sdk="028bb33f610e482a2effb03dc6e7cc5584638fc1"
const target="svc12_t5"

type StringArgs struct{ Query string `json:"query"` }
type IntArgs struct{ Query int `json:"query"` }
type Page struct {
 Tools []*mcp.Tool `json:"tools"`
 More bool `json:"more"`
 ListCount int64 `json:"list_count"`
}
type Scan struct {
 Start int `json:"start"`
 End int `json:"end"`
 Ack bool `json:"ack"`
 Pages []Page `json:"pages"`
 Status string `json:"status"`
}
type Compact struct {
 Name string `json:"name"`
 Description string `json:"description"`
}
type Presentation struct {
 Index []Compact `json:"index"`
 Selected *mcp.Tool `json:"selected"`
}
type Projection struct {
 Presented Presentation `json:"presented"`
 FullBytes int `json:"full_bytes"`
 CompactBytes int `json:"compact_bytes"`
 QueryType string `json:"query_type"`
 Response string `json:"response"`
 IsError bool `json:"is_error"`
}
type Row struct {
 Case string `json:"case"`
 Scans []Scan `json:"scans"`
 Sessions int `json:"sessions"`
 Closes int `json:"closes"`
 Decision string `json:"decision"`
 Projection *Projection `json:"projection"`
 Calls int64 `json:"calls"`
}
type Report struct {
 SDK string `json:"sdk"`
 Protocol string `json:"protocol"`
 Rows []Row `json:"rows"`
}
type Fixture struct{ server *mcp.Server; lists,calls atomic.Int64 }
type Session struct{ client *mcp.ClientSession; close func(); changed atomic.Bool; ack,notice chan struct{} }

func check(ok bool,reason string){if !ok{panic(reason)}}
func enc(v any)[]byte{b,e:=json.Marshal(v);if e!=nil{panic(e)};return b}
func signal(c chan struct{}){select{case c<-struct{}{}:default:}}
func wait(ctx context.Context,c chan struct{},name string){select{case <-c:case <-ctx.Done():panic("missing "+name)}}
func flag(b bool)int{if b{return 1};return 0}
func fixture()*Fixture{
 f:=&Fixture{}
 f.server=mcp.NewServer(&mcp.Implementation{Name:"fixture",Version:"1"},&mcp.ServerOptions{
 PageSize:20,SetCacheable:func(_ context.Context,r mcp.Request,c *mcp.Cacheable){if _,ok:=r.(*mcp.ListToolsRequest);ok{f.lists.Add(1);c.TTLMs=60000;c.CacheScope="private"}},
 })
 return f
}
func nameAt(i int)string{return fmt.Sprintf("svc%02d_t%d",i/5+1,i%5+1)}
func(f *Fixture)set(rev string){
 for i:=0;i<60;i++{
  name:=nameAt(i)
  t:=&mcp.Tool{Name:name,Description:rev+": synthetic read "+name}
  if name==target&&rev=="r2"{
   mcp.AddTool(f.server,t,func(_ context.Context,_ *mcp.CallToolRequest,a IntArgs)(*mcp.CallToolResult,any,error){
    f.calls.Add(1);return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:fmt.Sprintf("%s:%s:%d",name,rev,a.Query)}}},nil,nil
   })
  }else{
   mcp.AddTool(f.server,t,func(_ context.Context,_ *mcp.CallToolRequest,a StringArgs)(*mcp.CallToolResult,any,error){
    f.calls.Add(1);return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:name+":"+rev+":"+a.Query}}},nil,nil
   })
  }
 }
}
func open(ctx context.Context,f *Fixture)*Session{
 s:=&Session{ack:make(chan struct{},1),notice:make(chan struct{},1)}
 // The marker is latched at the FIRST observed invalidation in a session;
 // it is not a notification-count or source revision counter.
 cli:=mcp.NewClient(&mcp.Implementation{Name:"client",Version:"1"},&mcp.ClientOptions{
 ToolListChangedHandler:func(context.Context,*mcp.ToolListChangedRequest){s.changed.Store(true);signal(s.notice)},
 })
 cli.AddReceivingMiddleware(func(next mcp.MethodHandler)mcp.MethodHandler{return func(ctx context.Context,method string,req mcp.Request)(mcp.Result,error){
  res,err:=next(ctx,method,req);if err==nil&&method=="notifications/subscriptions/acknowledged"{signal(s.ack)};return res,err
 }})
 st,ct:=mcp.NewInMemoryTransports();ss,e:=f.server.Connect(ctx,st,nil);if e!=nil{panic(e)}
 s.client,e=cli.Connect(ctx,ct,&mcp.ClientSessionOptions{ProtocolVersion:modern});if e!=nil{ss.Close();panic(e)}
 check(s.client.InitializeResult().ProtocolVersion==modern,"protocol")
 s.close=func(){s.client.Close();ss.Close()}
 wait(ctx,s.ack,"subscription ack")
 return s
}
func schemaType(t *mcp.Tool)string{
 var schema struct{ Properties map[string]struct{Type string `json:"type"`} `json:"properties"` }
 if json.Unmarshal(enc(t.InputSchema),&schema)!=nil{return ""}
 return schema.Properties["query"].Type
}
func collect(ctx context.Context,f *Fixture,s *Session,change string,control bool)Scan{
 out:=Scan{Start:flag(s.changed.Load()),Ack:true,Pages:[]Page{}}
 cursor:="";seenCursor:=map[string]bool{};seenName:=map[string]bool{};n:=0
 check(out.Start==0,"session already invalidated before scan")
 for p:=0;p<3;p++{
  r,e:=s.client.ListTools(ctx,&mcp.ListToolsParams{Cursor:cursor});if e!=nil{panic(e)}
  check(len(r.Tools)==20&&r.TTLMs==60000&&r.CacheScope=="private","list shape/cache hint")
  for _,t:=range r.Tools{
   check(t!=nil&&n<60&&t.Name==nameAt(n)&&!seenName[t.Name],"catalog name/count")
   seenName[t.Name]=true;n++
  }
  more:=r.NextCursor!=""
  check(more==(p<2),"continuation shape")
  if more{check(!seenCursor[r.NextCursor],"cursor cycle");seenCursor[r.NextCursor]=true}
  out.Pages=append(out.Pages,Page{r.Tools,more,f.lists.Load()})
  cursor=r.NextCursor
  if p==0&&change!=""{
   f.set(change);wait(ctx,s.notice,"interpage list-change")
  }
  if s.changed.Load()&&!control{out.End=1;out.Status="HOLD_CHANGE";return out}
 }
 check(n==60&&cursor=="","complete count")
 out.End=flag(s.changed.Load())
 if out.End!=out.Start{out.Status="CONTROL_MIXED"}else{out.Status="TRAVERSED"}
 return out
}
func project(ctx context.Context,f *Fixture,s *Session,scan Scan)*Projection{
 check(scan.Status=="TRAVERSED"&&scan.Start==0&&scan.End==0&&!s.changed.Load(),"advisory traversal")
 tools:=make([]*mcp.Tool,0,60);idx:=make([]Compact,0,60);var selected *mcp.Tool
 for _,p:=range scan.Pages{for _,t:=range p.Tools{tools=append(tools,t);idx=append(idx,Compact{t.Name,t.Description});if t.Name==target{selected=t}}}
 check(len(tools)==60&&selected!=nil,"full names and selected")
 pres:=Presentation{idx,selected}
 full:=enc(struct{Tools []*mcp.Tool `json:"tools"`}{tools})
 compact:=enc(pres)
 check(len(compact)<len(full),"compact bytes")
 typ:=schemaType(selected);var query any="fixture-read"
 if typ=="integer"{query=7}else{check(typ=="string","selected schema")}
 check(!s.changed.Load(),"observed change before synthetic read")
 result,e:=s.client.CallTool(ctx,&mcp.CallToolParams{Name:selected.Name,Arguments:map[string]any{"query":query}});if e!=nil{panic(e)}
 check(len(result.Content)==1,"read result")
 t,ok:=result.Content[0].(*mcp.TextContent);check(ok,"read type")
 return &Projection{pres,len(full),len(compact),typ,t.Text,result.IsError}
}
func run(kind string)Row{
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 f:=fixture();f.set("r1");s:=open(ctx,f);r:=Row{Case:kind,Sessions:1}
 retire:=func(){s.close();r.Closes++}
 change:="r2";if kind=="stable"{change=""}
 a:=collect(ctx,f,s,change,kind=="mixed-control");r.Scans=append(r.Scans,a)
 switch kind{
 case "stable":
  r.Projection=project(ctx,f,s,a);r.Decision="ADVISORY_USE"
 case "mixed-control":
  check(a.Status=="CONTROL_MIXED","mixed control");r.Decision="CONTROL_MIXED_NO_CALL"
 case "recover","second-crossing":
  check(a.Status=="HOLD_CHANGE","first crossing");retire();s=open(ctx,f);r.Sessions++
  second:="";if kind=="second-crossing"{second="r3"}
  b:=collect(ctx,f,s,second,false);r.Scans=append(r.Scans,b)
  if b.Status=="TRAVERSED"{r.Projection=project(ctx,f,s,b);r.Decision="ADVISORY_RECOVERED"}else{r.Decision="HOLD"}
 default: panic("unknown case")
 }
 retire();r.Calls=f.calls.Load()
 return r
}
func main(){
 check(len(os.Args)==2,"usage: screen <output>")
 r:=Report{SDK:sdk,Protocol:modern}
 for _,kind:=range strings.Fields("stable mixed-control recover second-crossing"){r.Rows=append(r.Rows,run(kind))}
 if e:=os.WriteFile(os.Args[1],append(enc(r),'\n'),0600);e!=nil{panic(e)}
 fmt.Println("R46_NATIVE=4 native composed discovery cases")
}
