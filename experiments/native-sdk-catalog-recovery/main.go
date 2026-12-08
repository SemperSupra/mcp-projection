// Public synthetic native discovery-only recovery fixture.
package main
import (
 "context"
 "encoding/json"
 "fmt"
 "os"
 "sync/atomic"
 "time"
 "github.com/modelcontextprotocol/go-sdk/mcp"
)
const modern="2026-07-28"
const sdk="028bb33f610e482a2effb03dc6e7cc5584638fc1"
type Args struct{ Query string `json:"query"` }
type Page struct{
 Revision string `json:"revision"`
 Count int64 `json:"count"`
 TTL int `json:"ttl"`
}
type Observation struct {
 Start int64 `json:"start"`
 End int64 `json:"end"`
 Held string `json:"held"`
 Page Page `json:"page"`
}
type Row struct {
 Case string `json:"case"`
 Observations []Observation `json:"observations"`
 Sessions int `json:"sessions"`
 Closes int `json:"closes"`
 Decision string `json:"decision"`
 Calls int64 `json:"calls"`
}
type Report struct { SDK string `json:"sdk"`; Protocol string `json:"protocol"`; Rows []Row `json:"rows"` }
type Fixture struct{ server *mcp.Server; lists,calls atomic.Int64 }
func check(ok bool,reason string){if !ok{panic(reason)}}
func signal(c chan struct{}){select{case c<-struct{}{}:default:}}
func wait(ctx context.Context,c chan struct{},name string){select{case <-c:case <-ctx.Done():panic("missing "+name)}}
func fixture(ttl int)*Fixture{
 f:=&Fixture{}
 f.server=mcp.NewServer(&mcp.Implementation{Name:"fixture",Version:"1"},&mcp.ServerOptions{
 PageSize:20,SetCacheable:func(_ context.Context,r mcp.Request,c *mcp.Cacheable){if _,ok:=r.(*mcp.ListToolsRequest);ok{f.lists.Add(1);c.TTLMs=ttl;c.CacheScope="private"}},
 })
 return f
}
func(f *Fixture)set(rev string){
 mcp.AddTool(f.server,&mcp.Tool{Name:"demo_read",Description:rev},func(_ context.Context,_ *mcp.CallToolRequest,_ Args)(*mcp.CallToolResult,any,error){
 f.calls.Add(1);return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:rev}}},nil,nil
 })
}
func(f *Fixture)connect(ctx context.Context,cli *mcp.Client)(*mcp.ClientSession,func()){
 st,ct:=mcp.NewInMemoryTransports();ss,e:=f.server.Connect(ctx,st,nil);if e!=nil{panic(e)}
 cs,e:=cli.Connect(ctx,ct,&mcp.ClientSessionOptions{ProtocolVersion:modern});if e!=nil{ss.Close();panic(e)}
 check(cs.InitializeResult().ProtocolVersion==modern,"protocol")
 return cs,func(){cs.Close();ss.Close()}
}
func(f *Fixture)list(ctx context.Context,cs *mcp.ClientSession)Page{
 r,e:=cs.ListTools(ctx,&mcp.ListToolsParams{});if e!=nil{panic(e)}
 check(len(r.Tools)==1&&r.Tools[0].Name=="demo_read"&&r.NextCursor==""&&r.CacheScope=="private","list shape")
 return Page{r.Tools[0].Description,f.lists.Load(),r.TTLMs}
}
type Session struct {
 client *mcp.ClientSession
 close func()
 epoch atomic.Int64
 intercepted atomic.Bool
 ack,changed,release chan struct{}
 held chan string
}
func open(ctx context.Context,f *Fixture)*Session{
 s:=&Session{ack:make(chan struct{},1),changed:make(chan struct{},1),release:make(chan struct{}),held:make(chan string,1)}
 cli:=mcp.NewClient(&mcp.Implementation{Name:"client",Version:"1"},&mcp.ClientOptions{
  ToolListChangedHandler:func(context.Context,*mcp.ToolListChangedRequest){s.epoch.Add(1);signal(s.changed)},
 })
 cli.AddReceivingMiddleware(func(next mcp.MethodHandler)mcp.MethodHandler{return func(ctx context.Context,method string,req mcp.Request)(mcp.Result,error){
  res,err:=next(ctx,method,req);if err==nil&&method=="notifications/subscriptions/acknowledged"{signal(s.ack)};return res,err
 }})
 cli.AddSendingMiddleware(func(next mcp.MethodHandler)mcp.MethodHandler{return func(ctx context.Context,method string,req mcp.Request)(mcp.Result,error){
  res,err:=next(ctx,method,req)
  if err==nil&&method=="tools/list"&&s.intercepted.CompareAndSwap(false,true){
   r,ok:=res.(*mcp.ListToolsResult);check(ok&&len(r.Tools)==1,"actual RPC result")
   s.held<-r.Tools[0].Description
   select{case <-s.release:case <-ctx.Done():return nil,ctx.Err()}
  }
  return res,err
 }})
 s.client,s.close=f.connect(ctx,cli);wait(ctx,s.ack,"subscription ack")
 return s
}
func first(ctx context.Context,f *Fixture,s *Session,change string)Observation{
 o:=Observation{Start:s.epoch.Load()}
 done:=make(chan Page,1)
 go func(){done<-f.list(ctx,s.client)}()
 select{case o.Held=<-s.held:case <-ctx.Done():panic("missing native result")}
 if change!=""{f.set(change);wait(ctx,s.changed,"post-mutation notification")}
 close(s.release)
 select{case o.Page=<-done:case <-ctx.Done():panic("missing list completion")}
 o.End=s.epoch.Load()
 return o
}
func run(kind string)Row{
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 f:=fixture(60000);f.set("r1")
 s:=open(ctx,f)
 r:=Row{Case:kind,Sessions:1}
 retire:=func(){s.close();r.Closes++}
 change:="r2";if kind=="stable"{change=""}
 a:=first(ctx,f,s,change)
 r.Observations=append(r.Observations,a)
 switch kind{
 case "stable":
  if a.Start==a.End{r.Decision="ADVISORY_USE"}else{r.Decision="HOLD"}
 case "same-session":
  b:=Observation{Start:s.epoch.Load()}
  b.Page=f.list(ctx,s.client);b.End=s.epoch.Load()
  r.Observations=append(r.Observations,b)
  if b.Start==b.End{r.Decision="CONTROL_ADVISORY_USE"}else{r.Decision="HOLD"}
 case "replace-stable","replace-crossing":
  check(a.Start!=a.End,"initial crossing required")
  retire();s=open(ctx,f);r.Sessions++
  secondChange:="";if kind=="replace-crossing"{secondChange="r3"}
  b:=first(ctx,f,s,secondChange)
  r.Observations=append(r.Observations,b)
  if b.Start==b.End{r.Decision="ADVISORY_RECOVERED"}else{r.Decision="HOLD"}
 default: panic("unknown case")
 }
 retire()
 r.Calls=f.calls.Load()
 return r
}
func main(){
 check(len(os.Args)==2,"usage: screen <output>")
 r:=Report{SDK:sdk,Protocol:modern}
 for _,kind:=range []string{"stable","same-session","replace-stable","replace-crossing"}{r.Rows=append(r.Rows,run(kind))}
 b,e:=json.Marshal(r);if e!=nil{panic(e)}
 if e=os.WriteFile(os.Args[1],append(b,'\n'),0600);e!=nil{panic(e)}
 fmt.Println("R45_NATIVE=4 native bounded recovery cases")
}
