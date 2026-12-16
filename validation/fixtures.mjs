import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [directory='fixtures', amount='24', mode='seed']=process.argv.slice(2);
const months=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
const timestamp=(d)=>String(d.getUTCDate()).padStart(2,'0')+'/'+months[d.getUTCMonth()]+'/'+d.getUTCFullYear()+':'+d.toISOString().slice(11,19)+' +0000';
mkdirSync(directory,{recursive:true});
const total=Number(amount);
if(!Number.isSafeInteger(total)||total<1||total>1000000)throw Error('Invalid fixture volume');
const tail=mode==='tail', bulk=mode==='bulk', now=Date.now();
let chunks=new Map();
for(let i=0;i<total;i++){
  const idx=tail?1:i%3+1;
  const host=['','media.example.test','docs.example.test','home.example.test'][idx];
  const ip=tail?'203.0.113.7':['8.8.8.8','2001:db8::d','192.168.56.2','203.0.113.30'][i%4];
  const uri=tail?'/stream-check?token=discard-me':i%9===0?'/.env':i%7===0?'/missing':'/page/'+i%20;
  const status=tail?200:i%9===0?403:i%7===0?404:200;
  const agent=i%2?'Mozilla/5.0 (Windows NT 10.0) Firefox/142.0':'Mozilla/5.0 (Linux) Chrome/140.0';
  const at=bulk?new Date(now-(total-i)*6*86400000/total):new Date();
  const line='['+timestamp(at)+'] - '+status+' '+status+' - GET https '+host+' "'+uri+'" [Client '+ip+'] [Length '+(200+i%4000)+'] [Gzip -] [Sent-to 192.0.2.12] "'+agent+'" "-"\n';
  const file=bulk?100+i%12:idx;
  chunks.set(file,(chunks.get(file)||'')+line);
  if((i+1)%1024===0) {for(const [key,body] of chunks)appendFileSync(join(directory,'proxy-host-'+key+'_access.log'),body,{mode:0o644});chunks=new Map();}
}
for(const [key,body] of chunks)appendFileSync(join(directory,'proxy-host-'+key+'_access.log'),body,{mode:0o644});
if(mode==='bad')writeFileSync(join(directory,'proxy-host-99_access.log'),'malformed fixture\n');
