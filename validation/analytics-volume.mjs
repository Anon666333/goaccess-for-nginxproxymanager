import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';

const [base,logs,amount='100000']=process.argv.slice(2);
const headers={Authorization:'Basic '+Buffer.from('fixture:synthetic').toString('base64')};
const load=async(path)=>{
  const start=performance.now(),res=await fetch(base+'/api/v1/'+path,{headers,signal:AbortSignal.timeout(10000)});
  assert.equal(res.status,200,path+' returned '+res.status);
  return {value:await res.json(),ms:Math.round(performance.now()-start)};
};
const before=(await load('health')).value.Indexed;
const started=performance.now();
execFileSync(process.execPath,['validation/fixtures.mjs',logs,amount,'bulk']);
for(;;){
  const h=(await load('health')).value;
  if(h.Indexed-before>=Number(amount))break;
  if(performance.now()-started>280000)throw Error('Large fixture did not finish indexing in 280 seconds');
  await new Promise(resolve=>setTimeout(resolve,500));
}
const ingestionMs=Math.round(performance.now()-started);
const health=(await load('health')).value;
const results=[];
for(const section of ['overview','traffic','audience','activity']){
  const {value,ms}=await load('analytics?section='+section);
  assert.ok(value.Totals.Requests>=Number(amount),section+' lost fixtures');
  const timeline=value.Groups.timeline;
  if(timeline)assert.equal(timeline.reduce((total,b)=>total+b.Requests,0),value.Totals.Requests);
  results.push({section,ms,requests:value.Totals.Requests});
}
const {value}=await load('analytics?section=activity&country=US&service=media.example.test&status=403');
const requested=value.Totals.Requests;
assert.ok(requested>0);
const individual=await load('requests?country=US&service=media.example.test&status=403');
assert.equal(individual.value.items.length,Math.min(requested,50));
assert.ok(individual.value.items.every(row=>row.Country==='US'&&row.Service==='media.example.test'&&row.Status===403));
console.log(JSON.stringify({inserted:Number(amount),ingestionMs,databaseBytes:health.DatabaseBytes,goHeapBytes:health.GoHeapBytes,
  drilldown:{matches:requested,firstPageMs:individual.ms},analytics:results},null,2));
