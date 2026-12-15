'use strict';
const {strictVerify}=require('./selection-verifier.js');
const actorPackage=require('./interview-task.json');
const oracle=require('./interview-expected.json');
// Pinned R34 predicate copied unchanged except function name.
function baseline(task,raw){
  try{
   const obj=JSON.parse(raw);
   return obj!==null&&typeof obj==="object"&&!Array.isArray(obj)&&Object.keys(obj).sort().join(",")==="taskId,toolId"&&obj.taskId===task.taskId&&obj.toolId===task.expected;
  }catch{return false}
 }
function screen(strictVerify,baseline,pkg,oracle){
 const check=(v,m)=>{if(!v)throw Error(m)};
 const tasks=pkg.tasks;
 const ids=new Set(pkg.catalog.map(x=>x.id));
 check(tasks.length===6&&new Set(tasks.map(x=>x.taskId)).size===6,"task ids");
 check(ids.size===pkg.catalog.length&&Object.keys(oracle).length===tasks.length,"fixture cardinality");
 check(tasks.every(t=>Object.keys(t).sort().join(",")==="language,request,taskId"&&Object.hasOwn(oracle,t.taskId)&&(oracle[t.taskId]===null||ids.has(oracle[t.taskId]))),"task / evaluator separation and references");
 check(pkg.catalog.every(t=>Object.keys(t).sort().join(",")==="de,en,id,th"),"catalog shape");
 const q=JSON.stringify;
 const escapeAll=s=>'"'+s.split("").map(c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0")).join("")+'"';
 const rows=[];
 for(const t of tasks){
  const task={taskId:t.taskId,expected:oracle[t.taskId]};
  const a=q(task.taskId),b=q(task.expected),other=q("not-the-target");
  const good='{"taskId":'+a+',"toolId":'+b+'}';
  const rest=4096-Array.from(good).reduce((n,c)=>{const a=c.codePointAt(0);return n+(a<=127?1:a<=2047?2:a<=65535?3:4)},0);
  const vectors=[
   ["canonical",good,true],
   ["reversed",'{"toolId":'+b+',"taskId":'+a+'}',true],
   ["whitespace",' \t{\r\n "taskId" : '+a+' , "toolId" : '+b+' }\n',true],
   ["escaped-keys",'{"\\u0074askId":'+a+',"tool\\u0049d":'+b+'}',true],
   ["escaped-values",'{"taskId":'+escapeAll(task.taskId)+',"toolId":'+(task.expected===null?"null":escapeAll(task.expected))+'}',true],
   ["exact-byte-limit",good+" ".repeat(rest),true],
   ["same-duplicate-task",'{"taskId":'+a+',"taskId":'+a+',"toolId":'+b+'}',false],
   ["same-duplicate-tool",'{"taskId":'+a+',"toolId":'+b+',"toolId":'+b+'}',false],
   ["conflicting-duplicate-last-good",'{"taskId":'+a+',"toolId":'+other+',"toolId":'+b+'}',false],
   ["conflicting-duplicate-last-wrong",'{"taskId":'+a+',"toolId":'+b+',"toolId":'+other+'}',false],
   ["escaped-duplicate-task",'{"taskId":'+a+',"\\u0074askId":'+a+',"toolId":'+b+'}',false],
   ["escaped-duplicate-tool",'{"taskId":'+a+',"tool\\u0049d":'+other+',"toolId":'+b+'}',false],
   ["missing-tool",'{"taskId":'+a+'}',false],
   ["missing-task",'{"toolId":'+b+'}',false],
   ["extra-field",'{"taskId":'+a+',"toolId":'+b+',"extra":true}',false],
   ["wrong-task",'{"taskId":"wrong","toolId":'+b+'}',false],
   ["wrong-tool",'{"taskId":'+a+',"toolId":'+other+'}',false],
   ["wrong-type",'{"taskId":'+a+',"toolId":7}',false],
   ["nested-object",'{"taskId":'+a+',"toolId":{"id":'+b+'}}',false],
   ["nested-array",'{"taskId":'+a+',"toolId":['+b+']}',false],
   ["top-level-array",'['+good+']',false],
   ["top-level-null","null",false],
   ["unterminated",good.slice(0,-1),false],
   ["trailing-document",good+"{}",false],
   ["non-json-whitespace",good+"\u00a0",false],
   ["bad-escape",'{"taskId":"\\q","toolId":'+b+'}',false],
   ["oversize",good+" ".repeat(rest+1),false],
   ["wrong-input-type",null,false]
  ];
  for(const [name,raw,expected] of vectors){
   const b=baseline(task,raw),s=strictVerify(task,raw);
   rows.push({taskId:task.taskId,name,expected,baseline:b,strict:s});
   check(s===expected,task.taskId+" "+name);
  }
 }
 check(rows.length===168&&new Set(rows.map(r=>r.taskId+":"+r.name)).size===168,"complete paired cases");
 const count=fn=>rows.filter(fn).length;
 return {summary:{cases:rows.length,positive:count(r=>r.expected),negative:count(r=>!r.expected),baselineFalseAccept:count(r=>!r.expected&&r.baseline),baselineFalseReject:count(r=>r.expected&&!r.baseline),strictFalseAccept:count(r=>!r.expected&&r.strict),strictFalseReject:count(r=>r.expected&&!r.strict),actorPackageTasks:tasks.length},baselineAcceptedNegatives:[...new Set(rows.filter(r=>!r.expected&&r.baseline).map(r=>r.name))],rows};
}
const result=screen(strictVerify,baseline,actorPackage,oracle);
process.stdout.write(JSON.stringify(result,null,2)+'\n');
