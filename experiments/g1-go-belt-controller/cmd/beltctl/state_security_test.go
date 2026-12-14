package main
import (
 "os"
 "path/filepath"
 "strings"
 "testing"
)
func TestRejectDuplicateJSONKeysAtAllLevels(t *testing.T) {
 cases:=[]string{
  `{"a":1,"a":2}`,
  `{"a":{"b":1,"b":1}}`,
  `{"a":[{"b":true,"b":false}]}`,
 }
 for _,raw:=range cases {
  if err:=rejectRepeatedKeys([]byte(raw));err==nil||err.Error()!="DUPLICATE_STATE_KEY"{
   t.Fatalf("duplicate input accepted: %s (%v)",raw,err)
  }
 }
 path:=setup(t)
 original,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
 altered:=strings.Replace(string(original),`"generation":1`, `"generation":1,"generation":1`,1)
 if altered==string(original){t.Fatal("missing generation input")}
 if err:=os.WriteFile(path,[]byte(altered),0600);err!=nil{t.Fatal(err)}
 if _,_,err:=readState(path);err==nil||err.Error()!="DUPLICATE_STATE_KEY"{
  t.Fatalf("ambiguous state accepted: %v",err)
 }
}
func TestRejectSymlinkStateAndLock(t *testing.T) {
 path:=setup(t)
 alias:=filepath.Join(filepath.Dir(path),"alias.json")
 if err:=os.Symlink(path,alias);err!=nil{t.Fatal(err)}
 if err:=trustedStateDirectory(alias);err!=nil {t.Fatalf("fixture directory must be trusted: %v",err)}
 if err:=safeStatePath(alias);err==nil||err.Error()!="STATE_PATH_UNTRUSTED" {t.Fatalf("state symlink not precisely refused: %v",err)}
 if c:=execute([]string{"select","-state",alias,"-principal","alpha","-belt",
    "engineering","-expected","1"});c==0{t.Fatal("state symlink admitted")}
 s,_,err:=readState(path)
 if err!=nil||s.Generation!=1{t.Fatal("alias should never mutate original",err)}
 if info,err:=os.Lstat(alias);err!=nil||info.Mode()&os.ModeSymlink==0{
  t.Fatal("original alias was modified",err)
 }
 target:=filepath.Join(filepath.Dir(path),"untrusted-lock-target")
 if err:=os.WriteFile(target,[]byte("original"),0600);err!=nil{t.Fatal(err)}
 if err:=os.Symlink(target,path+".lock");err!=nil{t.Fatal(err)}
 if err:=withLock(path,true,func()error{return nil});err==nil||err.Error()!="LOCK_UNTRUSTED" {t.Fatalf("lock symlink not precisely refused: %v",err)}
 if c:=execute([]string{"read","-state",path});c==0{
  t.Fatal("symlink lock admitted")
 }
 data,_:=os.ReadFile(target)
 if string(data)!="original"{t.Fatal("lock target changed")}
}
func TestRejectPermissiveOrSymlinkedDirectory(t *testing.T) {
 dir:=t.TempDir()
 open:=filepath.Join(dir,"permissive")
 if err:=os.Mkdir(open,0700);err!=nil{t.Fatal(err)}
 if err:=os.Chmod(open,0777);err!=nil{t.Fatal(err)}
 seed:=filepath.Join(dir,"seed.json")
 data,_,err:=payload(seedFixture());if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(seed,data,0600);err!=nil{t.Fatal(err)}
 path:=filepath.Join(open,"state.json")
 if err:=trustedStateDirectory(path);err==nil||err.Error()!="STATE_DIRECTORY_UNTRUSTED" {t.Fatalf("unsafe directory not specifically refused: %v",err)}
 if c:=execute([]string{"init","-state",path,"-seed",seed});c==0{
  t.Fatal("world-writable directory admitted")
 }
 if _,err:=os.Stat(path);!os.IsNotExist(err){t.Fatal("state created under unsafe directory")}
 restricted:=filepath.Join(dir,"restricted")
 if err:=os.Mkdir(restricted,0700);err!=nil{t.Fatal(err)}
 alias:=filepath.Join(dir,"dir-alias")
 if err:=os.Symlink(restricted,alias);err!=nil{t.Fatal(err)}
 if c:=execute([]string{"init","-state",filepath.Join(alias,"state.json"),
   "-seed",seed});c==0{t.Fatal("symlinked immediate directory admitted")}
}
func TestRejectPermissiveStateFile(t *testing.T) {
 path:=setup(t)
 if err:=os.Chmod(path,0644);err!=nil{t.Fatal(err)}
 if _,_,err:=readState(path);err==nil||err.Error()!="STATE_PATH_UNTRUSTED"{
  t.Fatalf("permissive state mode accepted: %v",err)
 }
}
