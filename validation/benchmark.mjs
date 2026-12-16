import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { hostname, cpus, arch, release } from 'node:os';

const [url,container,logs]=process.argv.slice(2);
const result={host:hostname(),os:release(),arch:arch(),cores:cpus().length,cpuModel:cpus()[0]?.model,readings:[]};
const headers={Authorization:'Basic '+Buffer.from('fixture:synthetic').toString('base64')};
const sleep=(ms)=>new Promise(resolve=>setTimeout(resolve,ms));
async function json(path){const r=await fetch(url+path,{headers,signal:AbortSignal.timeout(6000)});if(!r.ok)throw Error(r.status);return r.json();}
const stats=()=>JSON.parse(execFileSync('docker',['stats','--no-stream','--format','{{json .}}',container],{encoding:'utf8'}).trim());
for(const [name,volume,interval] of [['idle',0,1000],['normal',10,1000],['elevated',100,1000]]){
  const before=await json('/api/v1/health'), readings=[], search=[], start=performance.now();
  for(let sample=0;sample<8;sample++){
    if(volume>0)execFileSync(process.execPath,['validation/fixtures.mjs',logs,String(volume),'seed']);
    const requestStart=performance.now();
    await json('/api/v1/requests?category=2&limit=50');
    search.push(Math.round(performance.now()-requestStart));
    await sleep(interval);
    readings.push(stats());
  }
  const deadline=performance.now()+25000;
  let after=await json('/api/v1/health');
  while(after.Indexed-before.Indexed<volume*readings.length&&performance.now()<deadline){await sleep(300);after=await json('/api/v1/health');}
  result.readings.push({name,requestedRecords:volume*readings.length,indexed:after.Indexed-before.Indexed,elapsedMs:Math.round(performance.now()-start),
    queryLatencyMs:search,databaseBytes:after.DatabaseBytes,stats:readings.map(s=>({cpu:s.CPUPerc,memory:s.MemUsage,blockIO:s.BlockIO,pids:s.PIDs}))});
}
console.log(JSON.stringify(result,null,2));
