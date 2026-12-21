// Public synthetic Tool Belt control-plane feasibility candidate.
// No MCP data-plane, issuer, credential, hosted tenant, or production admission.
package main

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "sort"
 "strconv"
 "strings"
 "syscall"
)
const schema = "g1-go-belt-controller/v1"
const maxStateBytes = 1 << 20
var simpleName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var qualifiedTool = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}\.[a-z][a-z0-9_-]{0,63}$`)

type Belt struct {
 Version uint64 `json:"version"`
 Tools []string `json:"tools"`
}
type Principal struct {
 Selected string `json:"selected"`
 Revoked bool `json:"revoked"`
 Grants []string `json:"grants"`
}
type State struct {
 Schema string `json:"schema"`
 Generation uint64 `json:"generation"`
 Belts map[string]Belt `json:"belts"`
 Principals map[string]Principal `json:"principals"`
}
type Outcome struct {
 Status string `json:"status"`
 Generation uint64 `json:"generation,omitempty"`
 SHA256 string `json:"sha256,omitempty"`
 Allowed *bool `json:"allowed,omitempty"`
 State interface{} `json:"state,omitempty"`
 ErrorCode string `json:"error_code,omitempty"`
}
func fail(code string) error {return errors.New(code)}
// rejectRepeatedKeys prevents two different readers from interpreting
// the same JSON state object with different authority. json.Decoder alone
// otherwise silently accepts duplicate map/struct keys.
func scanUniqueJSON(dec *json.Decoder) error {
 tok,err:=dec.Token()
 if err!=nil {return fail("INVALID_STATE_JSON")}
 delim,ok:=tok.(json.Delim)
 if !ok {return nil}
 switch delim {
 case '{':
  seen:=map[string]bool{}
  for dec.More() {
   token,err:=dec.Token()
   key,ok:=token.(string)
   if err!=nil||!ok {return fail("INVALID_STATE_JSON")}
   for i:=0;i<len(key);i++ {
    if key[i]>0x7f {return fail("NONCANONICAL_STATE_KEY")}
   }
   folded:=strings.ToLower(key)
   if seen[folded] {return fail("DUPLICATE_STATE_KEY")}
   if key!=folded {return fail("NONCANONICAL_STATE_KEY")}
   seen[folded]=true
   if err:=scanUniqueJSON(dec);err!=nil {return err}
  }
  end,err:=dec.Token()
  if err!=nil||end!=json.Delim('}') {return fail("INVALID_STATE_JSON")}
 case '[':
  for dec.More() {if err:=scanUniqueJSON(dec);err!=nil{return err}}
  end,err:=dec.Token()
  if err!=nil||end!=json.Delim(']') {return fail("INVALID_STATE_JSON")}
 default:
  return fail("INVALID_STATE_JSON")
 }
 return nil
}
func rejectRepeatedKeys(data []byte) error {
 dec:=json.NewDecoder(strings.NewReader(string(data)))
 if err:=scanUniqueJSON(dec);err!=nil {return err}
 var trailing interface{}
 if err:=dec.Decode(&trailing);!errors.Is(err,io.EOF) {
  return fail("INVALID_STATE_TRAILING_DATA")
 }
 return nil
}
func decode(data []byte) (State,error) {
 var s State
 if err:=rejectRepeatedKeys(data);err!=nil {return s,err}
 dec:=json.NewDecoder(strings.NewReader(string(data)))
 dec.DisallowUnknownFields()
 if err:=dec.Decode(&s);err!=nil {return s,fail("INVALID_STATE_JSON")}
 var extra interface{}
 if err:=dec.Decode(&extra);!errors.Is(err,io.EOF) {return s,fail("INVALID_STATE_TRAILING_DATA")}
 if err:=validate(s);err!=nil {return s,err}
 return s,nil
}
func validate(s State) error {
 if s.Schema!=schema || s.Generation==0 {return fail("INVALID_STATE_HEADER")}
 if len(s.Belts)!=3 || len(s.Principals)<2 || len(s.Principals)>8 {return fail("INVALID_STATE_CARDINALITY")}
 for name,belt:=range s.Belts {
  if !simpleName.MatchString(name)||belt.Version==0||len(belt.Tools)==0||len(belt.Tools)>60 {return fail("INVALID_BELT")}
  seen:=map[string]bool{}
  for _,tool:=range belt.Tools {
   if !qualifiedTool.MatchString(tool)||seen[tool] {return fail("INVALID_TOOL_IDENTITY")}
   seen[tool]=true
  }
 }
 for id,principal:=range s.Principals {
  if !simpleName.MatchString(id)||!simpleName.MatchString(principal.Selected) {return fail("INVALID_PRINCIPAL")}
  if _,ok:=s.Belts[principal.Selected];!ok {return fail("INVALID_SELECTION")}
  if len(principal.Grants)>60 {return fail("INVALID_GRANT_CARDINALITY")}
  seen:=map[string]bool{}
  for _,grant:=range principal.Grants {
   if !qualifiedTool.MatchString(grant)||seen[grant] {return fail("INVALID_GRANT")}
   seen[grant]=true
  }
 }
 return nil
}
func payload(s State) ([]byte,string,error) {
 if err:=validate(s);err!=nil {return nil,"",err}
 raw,err:=json.Marshal(s)
 if err!=nil {return nil,"",fail("STATE_MARSHAL_FAILED")}
 sum:=sha256.Sum256(raw)
 return append(raw,'\n'),hex.EncodeToString(sum[:]),nil
}
func safeFileStat(info os.FileInfo) bool {
 if !info.Mode().IsRegular()||info.Mode().Perm()!=0600{return false}
 stat,ok:=info.Sys().(*syscall.Stat_t)
 return ok&&int(stat.Uid)==os.Geteuid()
}
func safeStatePath(path string) error {
 info,err:=os.Lstat(path)
 if os.IsNotExist(err) {return nil}
 if err!=nil||!safeFileStat(info) {return fail("STATE_PATH_UNTRUSTED")}
 return nil
}
func readState(path string) (State,string,error) {
 var s State
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
 if err!=nil {return s,"",fail("STATE_PATH_UNAVAILABLE")}
 file:=os.NewFile(uintptr(fd),path)
 defer file.Close()
 info,err:=file.Stat()
 if err!=nil||!safeFileStat(info) {return s,"",fail("STATE_PATH_UNTRUSTED")}
 if info.Size()>maxStateBytes||info.Size()==0 {return s,"",fail("STATE_SIZE_INVALID")}
 raw,err:=io.ReadAll(io.LimitReader(file,maxStateBytes+1))
 if err!=nil||len(raw)>maxStateBytes {return s,"",fail("STATE_READ_FAILED")}
 s,err=decode(raw)
 if err!=nil {return s,"",err}
 _,digest,err:=payload(s)
 return s,digest,err
}
func fsyncDir(path string) error {
 dir,err:=os.Open(filepath.Dir(path))
 if err!=nil {return fail("DIRECTORY_OPEN_FAILED")}
 defer dir.Close()
 if err:=dir.Sync();err!=nil {return fail("DIRECTORY_SYNC_FAILED")}
 return nil
}
func stage(path string,data []byte) (string,error) {
 tmp,err:=os.CreateTemp(filepath.Dir(path),".beltstage-*")
 if err!=nil {return "",fail("TEMP_CREATE_FAILED")}
 cleanup:=true
 defer func(){tmp.Close();if cleanup {os.Remove(tmp.Name())}}()
 if err:=tmp.Chmod(0600);err!=nil {return "",fail("TEMP_PERMISSIONS_FAILED")}
 if _,err:=tmp.Write(data);err!=nil {return "",fail("TEMP_WRITE_FAILED")}
 if err:=tmp.Sync();err!=nil {return "",fail("TEMP_SYNC_FAILED")}
 if err:=tmp.Close();err!=nil {return "",fail("TEMP_CLOSE_FAILED")}
 cleanup=false
 return tmp.Name(),nil
}
func publish(path string,data []byte) error {
 tmp,err:=stage(path,data)
 if err!=nil {return err}
 defer os.Remove(tmp)
 if err:=os.Rename(tmp,path);err!=nil {return fail("ATOMIC_REPLACE_FAILED")}
 return fsyncDir(path)
}
func trustedStateDirectory(path string) error {
 dir:=filepath.Dir(path)
 if err:=os.MkdirAll(dir,0700);err!=nil {return fail("STATE_DIRECTORY_UNAVAILABLE")}
 info,err:=os.Lstat(dir)
 if err!=nil||!info.IsDir()||info.Mode().Perm()!=0700 {
  return fail("STATE_DIRECTORY_UNTRUSTED")
 }
 stat,ok:=info.Sys().(*syscall.Stat_t)
 if !ok||int(stat.Uid)!=os.Geteuid() {return fail("STATE_DIRECTORY_UNTRUSTED")}
 return nil
}
func withLock(path string,shared bool,fn func() error) error {
 if err:=trustedStateDirectory(path);err!=nil {return err}
 if err:=safeStatePath(path);err!=nil {return err}
 fd,err:=syscall.Open(path+".lock",
  syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0600)
 if err!=nil {return fail("LOCK_UNTRUSTED")}
 lock:=os.NewFile(uintptr(fd),path+".lock")
 defer lock.Close()
 info,err:=lock.Stat()
 if err!=nil||!safeFileStat(info) {return fail("LOCK_UNTRUSTED")}
 mode:=syscall.LOCK_EX
 if shared {mode=syscall.LOCK_SH}
 if err:=syscall.Flock(int(lock.Fd()),mode);err!=nil {return fail("LOCK_FAILED")}
 defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 return fn()
}
func decide(s State,id,tool string) bool {
 p,exists:=s.Principals[id]
 if !exists||p.Revoked||!qualifiedTool.MatchString(tool) {return false}
 b,exists:=s.Belts[p.Selected]
 if !exists {return false}
 grant,member:=false,false
 for _,entry:=range p.Grants {if entry==tool {grant=true}}
 for _,entry:=range b.Tools {if entry==tool {member=true}}
 return grant&&member
}
func output(out Outcome) {b,_:=json.Marshal(out);fmt.Println(string(b))}
func execute(args []string) int {
 if len(args)==0 {output(Outcome{Status:"DENY",ErrorCode:"COMMAND_REQUIRED"});return 2}
 cmd:=args[0]
 flags:=flag.NewFlagSet(cmd,flag.ContinueOnError)
 flags.SetOutput(io.Discard)
 path:=flags.String("state","","fixture-controlled state path")
 seed:=flags.String("seed","","public synthetic seed JSON path")
 principal:=flags.String("principal","","synthetic principal ID")
 belt:=flags.String("belt","","saved belt name")
 tool:=flags.String("tool","","qualified tool ID")
 expectedText:=flags.String("expected","0","generation CAS")
 if err:=flags.Parse(args[1:]);err!=nil||*path==""||!filepath.IsAbs(*path)||flags.NArg()!=0 {
  output(Outcome{Status:"DENY",ErrorCode:"INVALID_ARGUMENTS"});return 2
 }
 expected,err:=strconv.ParseUint(*expectedText,10,64)
 if err!=nil {output(Outcome{Status:"DENY",ErrorCode:"INVALID_GENERATION"});return 2}
 var result Outcome
 shared:=cmd=="read"||cmd=="allow"
 innerErr:=withLock(*path,shared,func() error {
  if cmd=="init" {
   if *seed=="" {return fail("SEED_REQUIRED")}
   if _,err:=os.Lstat(*path);err==nil {return fail("ALREADY_INITIALIZED")} else if !os.IsNotExist(err) {return fail("STATE_STAT_FAILED")}
   raw,err:=os.ReadFile(*seed)
   if err!=nil||len(raw)==0||len(raw)>maxStateBytes {return fail("SEED_READ_FAILED")}
   s,err:=decode(raw)
   if err!=nil {return err}
   if s.Generation!=1 {return fail("SEED_GENERATION_INVALID")}
   data,sha,err:=payload(s)
   if err!=nil {return err}
   if err:=publish(*path,data);err!=nil {return err}
   result=Outcome{Status:"INITIALIZED",Generation:s.Generation,SHA256:sha}
   return nil
  }
  s,_,err:=readState(*path)
  if err!=nil {return err}
  switch cmd {
  case "read":
   _,sha,_:=payload(s)
   result=Outcome{Status:"OK",Generation:s.Generation,SHA256:sha,State:s}
  case "allow":
   decision:=decide(s,*principal,*tool)
   result=Outcome{Status:"DECIDED",Generation:s.Generation,Allowed:&decision}
  case "catalog-sync":
   if expected==0||s.Generation!=expected {return fail("STALE_GENERATION")}
   next,err:=syncCatalogBelts(s,*seed)
   if err!=nil {return err}
   next.Generation++
   data,sha,err:=payload(next)
   if err!=nil {return err}
   if err:=publish(*path,data);err!=nil {return err}
   result=Outcome{Status:"COMMITTED",Generation:next.Generation,SHA256:sha}
  case "select","revoke","fault-before-rename":
   if expected==0||s.Generation!=expected {return fail("STALE_GENERATION")}
   p,ok:=s.Principals[*principal]
   if !ok||p.Revoked {return fail("PRINCIPAL_DENIED")}
   if cmd=="select"||cmd=="fault-before-rename" {
    if _,exists:=s.Belts[*belt];!exists {return fail("UNKNOWN_BELT")}
    if p.Selected==*belt {return fail("NO_CHANGE")}
    p.Selected=*belt
   } else {p.Revoked=true}
   s.Principals[*principal]=p
   s.Generation++
   data,sha,err:=payload(s)
   if err!=nil {return err}
   if cmd=="fault-before-rename" {
    if _,err:=stage(*path,data);err!=nil {return err}
    // Controlled interrupted writer; left-over temp ignored on recovery.
    return fail("SIMULATED_PRECOMMIT_ABORT")
   }
   if err:=publish(*path,data);err!=nil {return err}
   result=Outcome{Status:"COMMITTED",Generation:s.Generation,SHA256:sha}
  default:
   return fail("UNKNOWN_COMMAND")
  }
  return nil
 })
 if innerErr!=nil {output(Outcome{Status:"DENY",ErrorCode:innerErr.Error()});return 3}
 output(result);return 0
}
func main(){os.Exit(execute(os.Args[1:]))}
func sortedBelts(s State) []string {
 v:=make([]string,0,len(s.Belts))
 for n:=range s.Belts {v=append(v,n)}
 sort.Strings(v);return v
}
