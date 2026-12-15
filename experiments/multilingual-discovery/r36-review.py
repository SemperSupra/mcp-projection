import json, subprocess, hashlib, pathlib
ROOT=pathlib.Path(__file__).parent
rows=[]
def scalar(v):
    if not isinstance(v,str) or not v: return False
    try: v.encode('utf-8','strict'); return True
    except UnicodeError: return False
def oracle(task,raw):
    if not isinstance(task,dict) or not scalar(task.get('taskId')) or 'expected' not in task or not (task['expected'] is None or scalar(task['expected'])): return False
    if not isinstance(raw,str): return False
    try:
        if len(raw.encode('utf-8','strict'))>4096:return False
        def pairs(xs):
            if len(xs)!=2 or len(dict(xs))!=2:raise ValueError('shape or duplicate')
            return dict(xs)
        v=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        return isinstance(v,dict) and set(v)=={'taskId','toolId'} and scalar(v['taskId']) and (v['toolId'] is None or scalar(v['toolId'])) and v['taskId']==task['taskId'] and v['toolId']==task['expected']
    except (ValueError,TypeError,UnicodeError,RecursionError): return False
q=lambda x:json.dumps(x,ensure_ascii=True,separators=(',',':'))
def add(group,name,t,raw,want):
    got=oracle(t,raw)
    assert got==want,(group,name,got,want)
    rows.append(dict(group=group,name=name,task=t,raw=raw,expected=want))
for i,(tid,expected) in enumerate([('plain','tool'),('ภาษาไทย','ค้นหา'),('Größe','Übersicht'),('task-😀','𐐷'),('e\u0301','é'),('null-task',None),('quote"back\\','line\nfeed')]):
    t={'taskId':tid,'expected':expected};a,b=q(tid),q(expected)
    good='{"taskId":'+a+',"toolId":'+b+'}'
    def c(n,r,w):add('valid-domain',f'{i}-{n}',t,r,w)
    c('escaped',good,True);c('unicode',json.dumps({'taskId':tid,'toolId':expected},ensure_ascii=False),True)
    c('reverse','{"toolId":'+b+',"taskId":'+a+'}',True);c('whitespace',' \t\r\n'+good+'\r\n',True)
    c('escaped-key','{"\\u0074askId":'+a+',"tool\\u0049d":'+b+'}',True)
    c('duplicate','{"taskId":'+a+',"taskId":'+a+',"toolId":'+b+'}',False)
    c('escaped-duplicate','{"taskId":'+a+',"toolId":'+b+',"tool\\u0049d":'+b+'}',False)
    c('wrong-task','{"taskId":"other","toolId":'+b+'}',False)
    c('extra',good[:-1]+',"other":null}',False);c('trailing',good+'{}',False)
    c('lone-escaped-output','{"taskId":'+a+',"toolId":"\\ud800"}',False)
    c('lone-raw-output','{"taskId":'+a+',"toolId":"\ud800"}',False)
    pad=4096-len(good.encode('utf-8'));c('exact-limit',good+' '*pad,True);c('oversize',good+' '*(pad+1),False)
    c('non-json-whitespace',good+'\u00a0',False)
# Proposed fixture-domain strengthening, not regression of declared valid domain.
for name,tid,exp,raw in [('empty-tool','t','','{"taskId":"t","toolId":""}'),('escaped-lone-task','\ud800','x','{"taskId":"\\ud800","toolId":"x"}'),('escaped-lone-tool','t','\udfff','{"taskId":"t","toolId":"\\udfff"}'),('literal-lone-task','\ud800','x','{"taskId":"\ud800","toolId":"x"}'),('literal-lone-tool','t','\udfff','{"taskId":"t","toolId":"\udfff"}'),('reversed-surrogates','t','\udfff\ud800','{"taskId":"t","toolId":"\\udfff\\ud800"}'),('empty-task','','x','{"taskId":"","toolId":"x"}'),('missing-expected','t',None,'{"taskId":"t","toolId":null}')]:
    task={'taskId':tid,'expected':exp}
    if name=='missing-expected':del task['expected']
    add('proposed-stricter-fixture',name,task,raw,False)
add('valid-domain','canonical-equivalence-not-identity',{'taskId':'é','expected':'x'},'{"taskId":"e\\u0301","toolId":"x"}',False)
add('valid-domain','literal-surrogate-pair',{'taskId':'😀','expected':'x'},'{"taskId":"\\ud83d\\ude00","toolId":"x"}',True)
runner="const {strictVerify}=require('./selection-verifier.js');const {verifyInteroperable}=require('./interoperable-verifier.js');const fs=require('node:fs');const rows=JSON.parse(fs.readFileSync(0,'utf8'));process.stdout.write(JSON.stringify(rows.map(r=>[strictVerify(r.task,r.raw),verifyInteroperable(r.task,r.raw)])));"
proc=subprocess.run(['node','-e',runner],input=json.dumps(rows,ensure_ascii=True),text=True,cwd=ROOT,capture_output=True,check=True)
actual=json.loads(proc.stdout);assert len(actual)==len(rows)
for r,(v,w) in zip(rows,actual):
    r['node']=v;r['guarded']=w
    assert w==r['expected'],r['name']
out=json.dumps(rows,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode();(ROOT/'result.json').write_bytes(out)
for group in sorted(set(r['group'] for r in rows)):
    g=[r for r in rows if r['group']==group];print(group,len(g),sum(r['expected']==r['node'] for r in g),'matched',[(r['name'],r['expected'],r['node']) for r in g if r['expected']!=r['node']])
print('guarded',sum(r['expected']==r['guarded'] for r in rows),'/',len(rows));print('sha256',hashlib.sha256(out).hexdigest())
