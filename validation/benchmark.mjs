import { execFile,execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';
import { cpus, arch, release } from 'node:os';

const [url,container,logs]=process.argv.slice(2);
const result={os:release(),arch:arch(),logicalCores:cpus().length,cpuModel:cpus()[0]?.model,readings:[]};
const headers={Authorization:'Basic '+Buffer.from('fixture:synthetic').toString('base64')};
const execute=promisify(execFile);
const sleep=(ms)=>new Promise(resolve=>setTimeout(resolve,Math.max(0,ms)));
const script='validation/fixtures.mjs';
async function json(path){
  const reply=await fetch(url+path,{headers,signal:AbortSignal.timeout(6000)});
  if(!reply.ok)throw Error(path+' returned '+reply.status);
  return reply.json();
}
const health=()=>json('/api/v1/health');
const stats=async()=>{
  const {stdout}=await execute('docker',['stats','--no-stream','--format','{{json .}}',container]);
  const raw=JSON.parse(stdout.trim());
  return {cpu:raw.CPUPerc,memory:raw.MemUsage,blockIO:raw.BlockIO,pids:raw.PIDs};
};
const eachSecond=async(seconds,job)=>{
  const start=performance.now();
  for(let second=0;second<seconds;second++){
    await sleep(start+second*1000-performance.now());
    await job(second);
  }
};
const findLatency=async(before,expected)=>{
  const start=performance.now();
  for(let retry=0;retry<100;retry++){
    const after=await health();
    if(after.Indexed-before>=expected)return {ms:Math.round(performance.now()-start),after};
    await sleep(200);
  }
  throw Error('Ingestion did not reach the expected checkpoint in 20 seconds');
};
for(const [name,rate] of [['idle',0],['normal',10],['elevated',100]]){
  const before=await health(), search=[], throughput=[], readings=[], start=performance.now();
  const samples=async()=>{
    for(let sample=0;sample<6;sample++)readings.push(await stats());
  };
  if(rate===0){
    await samples();
  }else{
    await Promise.all([samples(),eachSecond(12,async(second)=>{
      execFileSync(process.execPath,[script,logs,String(rate),'seed']);
      const queryStart=performance.now();
      await json('/api/v1/requests?category=2&limit=50');
      search.push(Math.round(performance.now()-queryStart));
      const after=await health();
      throughput.push({atMs:Math.round(performance.now()-start),indexed:after.Indexed-before.Indexed,expected:(second+1)*rate});
    })]);
  }
  const expected=rate*12;
  const {ms:drainMs,after}=await findLatency(before.Indexed,expected);
  result.readings.push({workload:name,appendRatePerSecond:rate,requested:expected,indexed:after.Indexed-before.Indexed,
    elapsedMs:Math.round(performance.now()-start),drainMs,queryLatencyMs:search,throughput,databaseBytes:after.DatabaseBytes,stats:readings});
}
const latency=[];
for(let sample=0;sample<5;sample++){
  const before=await health();
  const start=performance.now();
  execFileSync(process.execPath,[script,logs,'1','tail']);
  await findLatency(before.Indexed,1);
  latency.push(Math.round(performance.now()-start));
  await sleep(125);
}
result.appendToIndexedMs=latency;
console.log(JSON.stringify(result,null,2));
