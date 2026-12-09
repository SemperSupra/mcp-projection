'use strict';
// Proposed narrow fixture-domain guard; not a new general parser or authority decision.
const {strictVerify}=require('./selection-verifier.js');
function scalar(s){return typeof s==='string'&&s.length>0&&s.isWellFormed();}
function verifyInteroperable(task,raw){
 return !!task&&scalar(task.taskId)&&(task.expected===null||scalar(task.expected))&&typeof raw==='string'&&raw.isWellFormed()&&strictVerify(task,raw);
}
module.exports={verifyInteroperable};
