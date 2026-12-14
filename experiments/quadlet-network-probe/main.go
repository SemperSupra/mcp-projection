// Public-only native Podman Quadlet generator dry-run evidence.
// This code never starts a container, binds ports, or reads provider secrets.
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
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "sort"
 "strings"
 "time"
)

const loopback = "127.0.0.1:19090:8765"
type probeCase struct { Name string; Addition string }
var cases = []probeCase{
 {"single_loopback", ""},
 {"extra_shorthand_port", "PublishPort=19091:8765\n"},
 {"ipv6_wildcard", "PublishPort=[::]:19093:8765\n"},
 {"host_network", "Network=host\n"},
 {"podman_args_publish", "PodmanArgs=--publish=19092:8765\n"},
 {"duplicate_loopback", "PublishPort=127.0.0.1:19090:8765\n"},
}
type observation struct {
 Case string `json:"case"`
 GeneratorStatus string `json:"generator_status"`
 ExitCode int `json:"exit_code"`
 PublishOptions []string `json:"publish_options"`
 HostNetwork bool `json:"host_network"`
 AppOriginNotify bool `json:"app_origin_notify"`
 LogSHA256 string `json:"log_sha256"`
}
type report struct {
 Schema string `json:"schema"`
 SourceSHA string `json:"source_sha"`
 Runtime string `json:"runtime"`
 Podman string `json:"podman_version"`
 Generator string `json:"generator_path"`
 GeneratedUTC string `json:"generated_utc"`
 Scope string `json:"scope"`
 Observations []observation `json:"observations"`
}
func source(p probeCase) string {
 return "# ORIGINAL neutral public fixture; only native generator --dryrun.\n"+
  "[Unit]\nDescription=Public-only Quadlet generator readback\n"+
  "[Container]\nContainerName=public-quadlet-"+strings.ReplaceAll(p.Name,"_","-")+"\n"+
  "Image=quay.io/libpod/alpine:latest\nPublishPort="+loopback+"\n"+
  p.Addition+"Notify=true\n[Service]\nMemoryMax=128M\n"
}
func generatorPath()(string,error){
 paths:=[]string{
  "/usr/lib/systemd/system-generators/podman-system-generator",
  "/usr/libexec/podman/quadlet",
  "/usr/lib/systemd/user-generators/podman-user-generator",
  "/usr/lib/systemd/user-generators/podman-system-generator",
  "/usr/libexec/podman/podman-system-generator",
 }
 for _,path:=range paths{
  st,e:=os.Stat(path)
  if e==nil && st.Mode().IsRegular() && st.Mode()&0111!=0 {return path,nil}
 }
 return "",errors.New("native Podman Quadlet generator not found")
}
func commandEnv(dir string) []string {
 env:=[]string{"PATH=/usr/bin:/bin","QUADLET_UNIT_DIRS="+dir}
 for _,key:=range []string{"HOME","XDG_RUNTIME_DIR","USER","LOGNAME"}{if v:=os.Getenv(key);v!=""{env=append(env,key+"="+v)}}
 return env
}
func parseGenerated(s string)([]string,bool,bool){
 tokens:=strings.Fields(s)
 publish:=[]string{}
 host:=false
 notify:=false
 for i:=0;i<len(tokens);i++{
  token:=tokens[i]
  if token=="--publish"{if i+1<len(tokens){i++;publish=append(publish,tokens[i])}else{publish=append(publish,"MISSING_VALUE")}}
  if strings.HasPrefix(token,"--publish="){publish=append(publish,strings.TrimPrefix(token,"--publish="))}
  if token=="-p"{if i+1<len(tokens){i++;publish=append(publish,"-p:"+tokens[i])}else{publish=append(publish,"-p:MISSING_VALUE")}}
  if strings.HasPrefix(token,"-p") && len(token)>2 && token!="--publish"{publish=append(publish,token)}
  if token=="--network"||token=="--net"{if i+1<len(tokens)&&strings.HasPrefix(tokens[i+1],"host"){host=true}}
  if strings.HasPrefix(token,"--network=host")||strings.HasPrefix(token,"--net=host"){host=true}
  if token=="--sdnotify=container"{notify=true}
 }
 return publish,host,notify
}
func execute(ctx context.Context,gen,outdir string,p probeCase)(observation,error){
 caseDir:=filepath.Join(outdir,"inputs",p.Name)
 if e:=os.MkdirAll(caseDir,0700);e!=nil{return observation{},e}
 input:=source(p)
 if e:=os.WriteFile(filepath.Join(caseDir,p.Name+".container"),[]byte(input),0600);e!=nil{return observation{},e}
 cctx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 cmd:=exec.CommandContext(cctx,gen,"--user","--dryrun")
 cmd.Env=commandEnv(caseDir)
 raw,err:=cmd.CombinedOutput()
 if len(raw)>1<<20{return observation{},errors.New("native generator output oversized")}
 logName:=filepath.Join(outdir,"generated-"+p.Name+".log")
 if e:=os.WriteFile(logName,raw,0600);e!=nil{return observation{},e}
 if cctx.Err()!=nil{return observation{},errors.New("native generator deadline exceeded")}
 publish,host,notify:=parseGenerated(string(raw))
 status:="GENERATOR_ACCEPTED"
 code:=0
 if err!=nil{status="GENERATOR_REJECTED";code=1;if exitErr,ok:=err.(*exec.ExitError);ok{code=exitErr.ExitCode()}}
 sum:=sha256.Sum256(raw)
 return observation{Case:p.Name,GeneratorStatus:status,ExitCode:code,PublishOptions:publish,HostNetwork:host,AppOriginNotify:notify,LogSHA256:hex.EncodeToString(sum[:])},nil
}
func render(out string,r report)error{
 data,e:=json.MarshalIndent(r,"","  ");if e!=nil{return e}
 if e=os.WriteFile(filepath.Join(out,"report.json"),append(data,'\n'),0600);e!=nil{return e}
 var csvText strings.Builder
 c:=csv.NewWriter(&csvText)
 if e=c.Write([]string{"case","generator_status","exit_code","publish_options","host_network","app_origin_notify","log_sha256"});e!=nil{return e}
 for _,v:=range r.Observations{
  if e=c.Write([]string{v.Case,v.GeneratorStatus,fmt.Sprint(v.ExitCode),strings.Join(v.PublishOptions,"|"),fmt.Sprint(v.HostNetwork),fmt.Sprint(v.AppOriginNotify),v.LogSHA256});e!=nil{return e}
 }
 c.Flush();if e=c.Error();e!=nil{return e}
 if e=os.WriteFile(filepath.Join(out,"report.csv"),[]byte(csvText.String()),0600);e!=nil{return e}
 var h strings.Builder
 h.WriteString("<!doctype html><meta charset=\"utf-8\"><title>Public Quadlet generator results</title><style>body{font-family:system-ui;background:#132033;color:#e8f4ff;max-width:1000px;margin:3rem auto}table{border-collapse:collapse;width:100%}td,th{padding:.75rem;border-bottom:1px solid #53667c;text-align:left}code{color:#8fdbff}</style><h1>Native Quadlet generator readback</h1><p>Original, public-only input files. Generator dry-run; <strong>no container started, no port bound</strong>. Accepted means generator parsed source, not a deployment approval.</p><table><tr><th>Case</th><th>Generator</th><th>Observed publishes</th><th>Host network</th></tr>")
 for _,v:=range r.Observations{fmt.Fprintf(&h,"<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%t</td></tr>",html.EscapeString(v.Case),html.EscapeString(v.GeneratorStatus),html.EscapeString(strings.Join(v.PublishOptions,", ")),v.HostNetwork)}
 fmt.Fprintf(&h,"</table><p>Source %s · %s · %s</p>",html.EscapeString(r.SourceSHA),html.EscapeString(r.Podman),html.EscapeString(r.Runtime))
 if e=os.WriteFile(filepath.Join(out,"index.html"),[]byte(h.String()),0600);e!=nil{return e}
 var svg strings.Builder
 svg.WriteString("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1180\" height=\"680\" viewBox=\"0 0 1180 680\"><rect width=\"1180\" height=\"680\" fill=\"#132033\"/><text x=\"40\" y=\"58\" font-family=\"sans-serif\" font-size=\"28\" fill=\"#eff7ff\">Public Quadlet generator: native option readback</text><text x=\"40\" y=\"90\" font-family=\"sans-serif\" font-size=\"17\" fill=\"#b1c2d5\">No container/network/service effects; options are observed, not endorsed</text>")
 for i,v:=range r.Observations{y:=130+i*82;color:="#5ed6ae";if v.HostNetwork||len(v.PublishOptions)>1{color="#f6a36f"};if v.GeneratorStatus!="GENERATOR_ACCEPTED"{color="#a4a9b5"};fmt.Fprintf(&svg,"<rect x=\"40\" y=\"%d\" width=\"1090\" height=\"67\" rx=\"8\" fill=\"#24374d\"/><rect x=\"40\" y=\"%d\" width=\"12\" height=\"67\" fill=\"%s\"/><text x=\"67\" y=\"%d\" font-family=\"sans-serif\" font-size=\"20\" fill=\"#eff7ff\">%s</text><text x=\"67\" y=\"%d\" font-family=\"sans-serif\" font-size=\"15\" fill=\"#b1c2d5\">%s · %d published flag(s)</text></svg>",y,y,color,y+27,html.EscapeString(v.Case),y+51,html.EscapeString(v.GeneratorStatus),len(v.PublishOptions))}
 // Replace only the unintended earlier close tags to keep a valid single SVG root.
 rendered:=strings.ReplaceAll(svg.String(),"</svg>","")+"</svg>"
 if e=os.WriteFile(filepath.Join(out,"report.svg"),[]byte(rendered),0600);e!=nil{return e}
 entries,e:=os.ReadDir(out);if e!=nil{return e}
 names:=[]string{}
 for _,v:=range entries{if !v.IsDir(){names=append(names,v.Name())}}
 sort.Strings(names)
 var hashes strings.Builder
 for _,name:=range names{b,e:=os.ReadFile(filepath.Join(out,name));if e!=nil{return e};sum:=sha256.Sum256(b);fmt.Fprintf(&hashes,"%s  %s\n",hex.EncodeToString(sum[:]),name)}
 return os.WriteFile(filepath.Join(out,"SHA256SUMS"),[]byte(hashes.String()),0600)
}
func run(out,sourceSHA string)error{
 if len(sourceSHA)!=40{return errors.New("exact public source SHA required")}
 gen,e:=generatorPath();if e!=nil{return e}
 cctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute);defer cancel()
 cmd:=exec.CommandContext(cctx,"podman","--version");cmd.Env=[]string{"PATH=/usr/bin:/bin"};v,e:=cmd.Output();if e!=nil{return errors.New("native Podman version unreadable")}
 if e=os.MkdirAll(out,0700);e!=nil{return e}
 r:=report{Schema:"public-quadlet-network-probe/v1",SourceSHA:sourceSHA,Runtime:runtime.Version()+" "+runtime.GOOS+"/"+runtime.GOARCH,Podman:strings.TrimSpace(string(v)),Generator:gen,GeneratedUTC:time.Now().UTC().Format(time.RFC3339),Scope:"generator-only; no service/container/network effects"}
 for _,caseEntry:=range cases{x,e:=execute(cctx,gen,out,caseEntry);if e!=nil{return e};r.Observations=append(r.Observations,x)}
 if e=render(out,r);e!=nil{return e}
 first:=r.Observations[0]
 if first.GeneratorStatus!="GENERATOR_ACCEPTED"||!first.AppOriginNotify||len(first.PublishOptions)!=1||first.PublishOptions[0]!=loopback{return errors.New("baseline single loopback/app notify generator failed")}
 fmt.Printf("PUBLIC_QUADLET_GENERATOR_READBACK_PASS arch=%s cases=%d generator=%s version=%s\n",runtime.GOARCH,len(r.Observations),gen,r.Podman)
 return nil
}
func main(){out:=flag.String("out","","synthetic evidence output directory");sha:=flag.String("sha","","exact public head");flag.Parse();if *out==""{os.Exit(2)};if e:=run(*out,*sha);e!=nil{fmt.Fprintln(os.Stderr,"GENERATOR_PROBE_FAILED:",e);os.Exit(1)}}
