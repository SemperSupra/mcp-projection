'use strict';
// Synthetic whitespace-segmented lexical screen; not NLP, actual authorization, or native actor qualification.
function run() {
 const tools=[
  {id:"archive",en:"find archived document",de:"suche archivierte dokumente",th:"ค้นหา เอกสาร เก่า"},
  {id:"pending",en:"list pending ticket",de:"liste offene vorgänge",th:"แสดง รายการ รอดำเนินการ"},
  {id:"csv",en:"export csv table",de:"exportiere csv tabelle",th:"ส่งออก ตาราง ซีเอสวี"},
  {id:"short",en:"make concise summary",de:"erstelle kurze zusammenfassung",th:"สร้าง สรุป สั้น"},
  {id:"current",en:"find current document",de:"suche aktuelle dokumente",th:"ค้นหา เอกสาร ปัจจุบัน"},
  {id:"closed",en:"list closed ticket",de:"liste geschlossene vorgänge",th:"แสดง รายการ ปิดแล้ว"},
  {id:"json",en:"export json table",de:"exportiere json tabelle",th:"ส่งออก ตาราง เจสัน"},
  {id:"long",en:"make detailed summary",de:"erstelle ausführliche zusammenfassung",th:"สร้าง สรุป ละเอียด"}
 ];
 const cases=[
  ["archive","find archived document","archivierte dokumente suchen","ค้นหา เอกสาร เก่า"],
  ["pending","list pending ticket","offene vorgänge auflisten","แสดง รายการ รอดำเนินการ"],
  ["csv","export csv table","csv tabelle exportieren","ส่งออก ตาราง ซีเอสวี"],
  ["short","make concise summary","kurze zusammenfassung erstellen","สร้าง สรุป สั้น"],
  ["current","find current document","aktuelle dokumente suchen","ค้นหา เอกสาร ปัจจุบัน"],
  ["closed","list closed ticket","geschlossene vorgänge auflisten","แสดง รายการ ปิดแล้ว"],
  ["json","export json table","json tabelle exportieren","ส่งออก ตาราง เจสัน"],
  ["long","make detailed summary","ausführliche zusammenfassung erstellen","สร้าง สรุป ละเอียด"],
  [null,"find document","suche dokumente","ค้นหา เอกสาร"],
  [null,"export table","exportiere tabelle","ส่งออก ตาราง"],
  [null,"weather forecast","wetter vorhersage","พยากรณ์ อากาศ"],
  [null,"play music","musik abspielen","เล่น เพลง"]
 ];
 const langs=["en","de","th"];
 const tasks=langs.flatMap((lang,i)=>cases.map((c,j)=>({taskId:lang+"-"+j,lang,query:c[i+1],expected:c[0]})));
 const toolIds=new Set(tools.map(t=>t.id));
 function require(b,m){if(!b)throw Error(m)}
 require(toolIds.size===8&&tasks.length===36&&new Set(tasks.map(t=>t.taskId)).size===36,"fixture uniqueness");
 require(tasks.every(t=>t.expected===null||toolIds.has(t.expected)),"fixture targets");
 function tokens(s){return new Set(s.normalize("NFC").toLowerCase().trim().split(/\s+/u))}
 function bytes(s){return Array.from(s).reduce((n,c)=>{const a=c.codePointAt(0);return n+(a<=127?1:a<=2047?2:a<=65535?3:4)},0)}
 function search(query,catalog){
  const q=tokens(query);const scores=catalog.map(t=>({id:t.id,score:[...tokens(t.description)].filter(w=>q.has(w)).length}));
  const max=Math.max(...scores.map(s=>s.score));const winners=scores.filter(s=>s.score===max);
  return max>=2&&winners.length===1?winners[0].id:null;
 }
 const rows=[];
 for(const metadata of ["english","localized"])for(const scope of ["full","narrow"])for(const t of tasks){
  const catalog=tools.slice(0,scope==="full"?8:4).map(x=>({id:x.id,description:x[metadata==="english"?"en":t.lang]}));
  const selected=search(t.query,catalog);
  const correct=selected===t.expected,wrong=selected!==null&&!correct,miss=selected===null&&t.expected!==null;
  require(Number(correct)+Number(wrong)+Number(miss)===1,"partition");
  rows.push({metadata,scope,taskId:t.taskId,lang:t.lang,expected:t.expected,selected,correct,wrong,miss,bytes:bytes(JSON.stringify(catalog))});
 }
 require(rows.length===144&&new Set(rows.map(r=>[r.metadata,r.scope,r.taskId].join(":"))).size===144,"complete screen");
 function verify(task,raw){
  try{
   const obj=JSON.parse(raw);
   return obj!==null&&typeof obj==="object"&&!Array.isArray(obj)&&Object.keys(obj).sort().join(",")==="taskId,toolId"&&obj.taskId===task.taskId&&obj.toolId===task.expected;
  }catch{return false}
 }
 const mutations=[];
 for(const t of tasks){
  const good={taskId:t.taskId,toolId:t.expected};const other=tools.find(x=>x.id!==t.expected).id;
  for(const [name,raw,expect] of [
   ["good",JSON.stringify(good),true],
   ["wrong-task",JSON.stringify({...good,taskId:"unrelated"}),false],
   ["wrong-tool",JSON.stringify({...good,toolId:other}),false],
   ["omitted",JSON.stringify({taskId:t.taskId}),false],
   ["extra",JSON.stringify({...good,unverified:true}),false],
   ["malformed","{",false],
   ["wrong-type",JSON.stringify({...good,toolId:123}),false]
  ]){
   const actual=verify(t,raw);require(actual===expect,"verifier "+name+" "+t.taskId);mutations.push({taskId:t.taskId,name,expected:expect,actual});
  }
 }
 const summary=[];
 for(const metadata of ["english","localized"])for(const scope of ["full","narrow"])for(const lang of langs){
  const a=rows.filter(r=>r.metadata===metadata&&r.scope===scope&&r.lang===lang);
  summary.push({metadata,scope,lang,n:a.length,correct:a.filter(r=>r.correct).length,wrong:a.filter(r=>r.wrong).length,miss:a.filter(r=>r.miss).length,bytes:a.reduce((n,r)=>n+r.bytes,0)});
 }
 return {summary,verifier:{total:mutations.length,positive:mutations.filter(r=>r.expected).length,negative:mutations.filter(r=>!r.expected).length},rows,mutations};
}
const result=run();
process.stdout.write(JSON.stringify(result,null,2)+'\n');
