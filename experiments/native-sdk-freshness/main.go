// Public synthetic catalog-freshness fixture. No external service or authority.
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

const legacy = "2025-11-25"
const modern = "2026-07-28"
const sdk = "028bb33f610e482a2effb03dc6e7cc5584638fc1"

type Args struct { Query string `json:"query"` }
type Page struct {
 Names []string `json:"names"`
 Descriptions []string `json:"descriptions"`
 TTL int `json:"ttl"`
 Scope string `json:"scope"`
 More bool `json:"more"`
 ListCount int64 `json:"list_count"`
}
type CacheRow struct {
 Version string `json:"version"`
 TTL int `json:"ttl"`
 Mutation bool `json:"mutation"`
 First Page `json:"first"`
 Second Page `json:"second"`
 Fresh Page `json:"fresh"`
 Call string `json:"call"`
 Calls int64 `json:"calls"`
}
type MixedRow struct {
 TTL int `json:"ttl"`
 First Page `json:"first"`
 Second Page `json:"second"`
 FreshFirst Page `json:"fresh_first"`
 FreshSecond Page `json:"fresh_second"`
}
type Report struct {
 SDK string `json:"sdk"`
 Cache []CacheRow `json:"cache"`
 Mixed []MixedRow `json:"mixed"`
}
func check(ok bool,reason string){if !ok{panic(reason)}}
type Fixture struct{ server *mcp.Server; lists atomic.Int64; calls atomic.Int64 }
func fixture(ttl,size int)*Fixture{
 f:=&Fixture{}
 f.server=mcp.NewServer(&mcp.Implementation{Name:"r41-fixture",Version:"1"}, &mcp.ServerOptions{
  PageSize:size,
  SetCacheable:func(_ context.Context,r mcp.Request,c *mcp.Cacheable){
   if _,ok:=r.(*mcp.ListToolsRequest);ok { f.lists.Add(1); c.TTLMs=ttl; c.CacheScope="private" }
  },
 })
 return f
}
func (f *Fixture) set(name,revision string){
 mcp.AddTool(f.server,&mcp.Tool{Name:name,Description:revision},func(_ context.Context,_ *mcp.CallToolRequest,a Args)(*mcp.CallToolResult,any,error){
  f.calls.Add(1)
  return &mcp.CallToolResult{Content:[]mcp.Content{&mcp.TextContent{Text:name+":"+revision+":"+a.Query}}},nil,nil
 })
}
func (f *Fixture) connect(ctx context.Context,version string)(*mcp.ClientSession,func()){
 st,ct:=mcp.NewInMemoryTransports()
 ss,e:=f.server.Connect(ctx,st,nil); if e!=nil {panic(e)}
 cli:=mcp.NewClient(&mcp.Implementation{Name:"r41-client",Version:"1"},nil)
 cs,e:=cli.Connect(ctx,ct,&mcp.ClientSessionOptions{ProtocolVersion:version}); if e!=nil {ss.Close();panic(e)}
 check(cs.InitializeResult().ProtocolVersion==version,"negotiated protocol mismatch")
 return cs,func(){cs.Close();ss.Close()}
}
func (f *Fixture) list(ctx context.Context,cs *mcp.ClientSession,cursor string)(Page,string){
 r,e:=cs.ListTools(ctx,&mcp.ListToolsParams{Cursor:cursor});if e!=nil{panic(e)}
 p:=Page{Names:[]string{},Descriptions:[]string{},TTL:r.TTLMs,Scope:r.CacheScope,More:r.NextCursor!="",ListCount:f.lists.Load()}
 for _,t:=range r.Tools {p.Names=append(p.Names,t.Name);p.Descriptions=append(p.Descriptions,t.Description)}
 return p,r.NextCursor
}
func (f *Fixture) read(ctx context.Context,cs *mcp.ClientSession,name string)string{
 r,e:=cs.CallTool(ctx,&mcp.CallToolParams{Name:name,Arguments:map[string]any{"query":"fixture-read"}});if e!=nil{panic(e)}
 check(!r.IsError&&len(r.Content)==1,"read result")
 t,ok:=r.Content[0].(*mcp.TextContent);check(ok,"read type");return t.Text
}
func cache(version string,ttl int,mutate bool)CacheRow{
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
 f:=fixture(ttl,20);f.set("demo_read","r1")
 cs,close1:=f.connect(ctx,version);defer close1()
 first,_:=f.list(ctx,cs,"")
 rev:="r1";if mutate { rev="r2"; f.set("demo_read",rev) }
 second,_:=f.list(ctx,cs,"")
 fresh,close2:=f.connect(ctx,version);defer close2()
 p,_:=f.list(ctx,fresh,"")
 result:=f.read(ctx,fresh,"demo_read")
 for _,page:=range []Page{first,second,p}{check(len(page.Names)==1&&page.Names[0]=="demo_read"&&!page.More,"catalog shape")}
 hit:=version==modern&&ttl>0
 secondRev:=rev;count:=int64(2)
 if hit {secondRev="r1";count=1}
 check(first.Descriptions[0]=="r1"&&first.ListCount==1,"first page")
 check(second.Descriptions[0]==secondRev&&second.ListCount==count,"cache observation")
 check(p.Descriptions[0]==rev&&p.ListCount==count+1,"fresh observation")
 check(result=="demo_read:"+rev+":fixture-read"&&f.calls.Load()==1,"actual read witness")
 if version==modern {for _,page:=range []Page{first,second,p}{check(page.TTL==ttl&&page.Scope=="private","modern cache hints")}}
 return CacheRow{version,ttl,mutate,first,second,p,result,f.calls.Load()}
}
func mixed(ttl int)MixedRow{
 ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
 f:=fixture(ttl,2)
 names:=[]string{"a_read","b_read","c_read","d_read"}
 for _,n:=range names{f.set(n,"r1")}
 cs,close1:=f.connect(ctx,modern);defer close1()
 first,cursor:=f.list(ctx,cs,"");check(first.More&&cursor!="","missing continuation")
 for _,n:=range names{f.set(n,"r2")}
 second,_:=f.list(ctx,cs,cursor)
 fresh,close2:=f.connect(ctx,modern);defer close2()
 p,c:=f.list(ctx,fresh,"");q,_:=f.list(ctx,fresh,c)
 check(first.More&&!second.More&&p.More&&!q.More,"page boundaries")
 check(fmt.Sprint(first.Names)=="[a_read b_read]"&&fmt.Sprint(second.Names)=="[c_read d_read]","mixed names")
 check(fmt.Sprint(first.Descriptions)=="[r1 r1]"&&fmt.Sprint(second.Descriptions)=="[r2 r2]","mixed revision control")
 check(fmt.Sprint(p.Descriptions)=="[r2 r2]"&&fmt.Sprint(q.Descriptions)=="[r2 r2]","fresh revision control")
 check(first.ListCount==1&&second.ListCount==2&&p.ListCount==3&&q.ListCount==4&&f.calls.Load()==0,"handler counts")
 return MixedRow{ttl,first,second,p,q}
}
func main(){
 check(len(os.Args)==2,"usage: screen <output>")
 r:=Report{SDK:sdk}
 for _,v:=range []string{legacy,modern}{for _,ttl:=range []int{0,60000}{for _,m:=range []bool{false,true}{r.Cache=append(r.Cache,cache(v,ttl,m))}}}
 for _,ttl:=range []int{0,60000}{r.Mixed=append(r.Mixed,mixed(ttl))}
 b,e:=json.Marshal(r);if e!=nil{panic(e)}
 if e=os.WriteFile(os.Args[1],append(b,'\n'),0600);e!=nil{panic(e)}
 fmt.Println("R41_NATIVE=8 cache cases, 2 mixed revision cases, 8 harmless read calls")
}
