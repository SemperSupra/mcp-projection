// Synthetic catalog synchronization for the public controller fixture.
// The caller owns the source snapshot. This command has no production identity
// or administration authority and only updates belt definitions.
package main

import (
 "os"
 "sort"
)

func sameTools(a, b []string) bool {
 if len(a)!=len(b) {return false}
 x:=append([]string(nil),a...)
 y:=append([]string(nil),b...)
 sort.Strings(x)
 sort.Strings(y)
 for i:=range x {if x[i]!=y[i] {return false}}
 return true
}

func syncCatalogBelts(current State, path string) (State,error) {
 if path=="" {return State{},fail("SEED_REQUIRED")}
 raw,err:=os.ReadFile(path)
 if err!=nil||len(raw)==0||len(raw)>maxStateBytes {return State{},fail("SEED_READ_FAILED")}
 candidate,err:=decode(raw)
 if err!=nil {return State{},err}
 if candidate.Generation!=1 {return State{},fail("SEED_GENERATION_INVALID")}
 if current.Generation==^uint64(0) {return State{},fail("GENERATION_EXHAUSTED")}
 changed:=false
 for name,old:=range current.Belts {
  next,ok:=candidate.Belts[name]
  if !ok {return State{},fail("BELT_SET_CHANGED")}
  equal:=sameTools(old.Tools,next.Tools)
  if next.Version==old.Version {
   if !equal {return State{},fail("IMMUTABLE_BELT_VERSION")}
  } else {
   if next.Version<old.Version||next.Version-old.Version!=1 {
    return State{},fail("BELT_VERSION_GAP")
   }
   changed=true
  }
 }
 if !changed {return State{},fail("NO_CHANGE")}
 // Copy only the catalog-owned definitions. Keep all principal grants,
 // selections and revocations from the controller's current state.
 current.Belts=candidate.Belts
 return current,nil
}
