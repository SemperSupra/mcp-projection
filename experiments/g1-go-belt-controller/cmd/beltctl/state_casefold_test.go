package main

import (
 "os"
 "strings"
 "testing"
)

// The strict state contract is lowercase-only. encoding/json otherwise binds
// mixed-case struct fields to the same authority value.
func TestRejectCaseVariantJSONFieldsAndSemanticDuplicates(t *testing.T) {
 sample,_,err:=payload(seedFixture())
 if err!=nil {t.Fatal(err)}
 original:=string(sample)
 cases:=[]struct{name,needle,replacement,want string}{
  {"top_dupe_generation",`"generation":1`,`"generation":1,"Generation":2`,"DUPLICATE_STATE_KEY"},
  {"nested_dupe_revoked",`"revoked":false`,`"revoked":false,"Revoked":true`,"DUPLICATE_STATE_KEY"},
  {"nested_dupe_selected",`"selected":"research"`,`"selected":"research","Selected":"operations"`,"DUPLICATE_STATE_KEY"},
  {"belt_version_dupe",`"version":1`,`"version":1,"Version":5`,"DUPLICATE_STATE_KEY"},
  {"single_top_alias",`"generation":1`,`"Generation":1`,"NONCANONICAL_STATE_KEY"},
  {"single_selected_alias",`"selected":"research"`,`"Selected":"research"`,"NONCANONICAL_STATE_KEY"},
  {"single_nested_revoked_alias",`"revoked":false`,`"Revoked":false`,"NONCANONICAL_STATE_KEY"},
  {"single_schema_long_s_alias",`"schema":"g1-go-belt-controller/v1"`,`"ſchema":"g1-go-belt-controller/v1"`,"NONCANONICAL_STATE_KEY"},
  {"single_selected_long_s_alias",`"selected":"research"`,`"ſelected":"operations"`,"NONCANONICAL_STATE_KEY"},
  {"nested_selected_long_s_semantic_duplicate",`"selected":"research"`,`"selected":"research","ſelected":"operations"`,"NONCANONICAL_STATE_KEY"},
 }
 for _,tc:=range cases {
  t.Run(tc.name,func(t *testing.T){
   changed:=strings.Replace(original,tc.needle,tc.replacement,1)
   if changed==original {t.Fatalf("missing test anchor %s",tc.needle)}
   if _,err:=decode([]byte(changed));err==nil||err.Error()!=tc.want {
    t.Fatalf("scanner admitted case variant or wrong refusal: want %s got %v",tc.want,err)
   }
   state:=setup(t)
   if err:=os.WriteFile(state,[]byte(changed),0600);err!=nil {t.Fatal(err)}
   if code:=execute([]string{"read","-state",state});code==0 {
    t.Fatal("native CLI admitted ambiguous field")
   }
  })
 }
}
