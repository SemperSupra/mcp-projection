'use strict';
// Strict public synthetic selection-result envelope only; not general JSON or effect verification.
function strictVerify(task,raw){
 if(!task||typeof task.taskId!=="string"||!task.taskId||!(task.expected===null||typeof task.expected==="string"))return false;
 if(typeof raw!=="string")return false;
 let size=0;
 for(const c of raw){const n=c.codePointAt(0);size+=n<=0x7f?1:n<=0x7ff?2:n<=0xffff?3:4;if(size>4096)return false;}
 // This is a deliberately flat two-field envelope, NOT a general JSON parser.
 const quoted=String.raw`"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"`;
 const ws=String.raw`[ \t\r\n]*`;
 const pair="("+quoted+")"+ws+":"+ws+"("+quoted+"|null)";
 const m=new RegExp("^"+ws+"\\{"+ws+pair+ws+","+ws+pair+ws+"\\}"+ws+"$","u").exec(raw);
 if(!m||m[0].length!==raw.length)return false;
 try{
  const k1=JSON.parse(m[1]),k2=JSON.parse(m[3]);
  if(k1===k2||!((k1==="taskId"&&k2==="toolId")||(k1==="toolId"&&k2==="taskId")))return false;
  const vals=new Map([[k1,JSON.parse(m[2])],[k2,JSON.parse(m[4])]]);
  return vals.get("taskId")===task.taskId&&vals.get("toolId")===task.expected;
 }catch{return false;}
}
module.exports={strictVerify};
