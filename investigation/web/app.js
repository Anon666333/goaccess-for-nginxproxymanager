const base='/investigate/', api='/api/v1/';
const views={overview:'Overview',live:'Live Activity',visitors:'Visitors',services:'Services',requests:'Requests',security:'Security',watchlist:'Watchlist',firewall:'Firewall',settings:'Settings'};
const view=location.pathname.slice(base.length) || 'overview', state=Object.fromEntries(new URLSearchParams(location.search));
const main=document.querySelector('main'), theme=document.querySelector('#theme');
const n=new Intl.NumberFormat(), dt=new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'});
const time=(t)=>t?dt.format(t*1000):'—', count=(x)=>n.format(x);
const bytes=(v)=>v>=1048576?(v/1048576).toFixed(1)+' MiB':v>=1024?(v/1024).toFixed(1)+' KiB':v+' B';
const query=(values)=>new URLSearchParams(Object.entries(values).filter(([,v])=>v!==''&&v!=null)).toString();
const url=(page,values={})=>base+(page==='overview'?'':page)+(query(values)?'?'+query(values):'');
function node(tag, props={}, ...items) {
  const el=document.createElement(tag);
  for (const [k,v] of Object.entries(props)) if(v!=null) el.setAttribute(k,String(v));
  for (const item of items.flat(Infinity)) if(item!=null&&item!==false) el.append(item instanceof Node?item:document.createTextNode(String(item)));
  return el;
}
const div=(c,...items)=>node('div',{class:c},items), link=(text,href,klass)=>node('a',{href,class:klass},text);
const hint=(text)=>node('p',{class:'hint'},text), panel=(title,...items)=>node('section',{},node('h2',{},title),items);
const visitor=(ip)=>link(ip,url('visitors',{ip}),'num'), service=(name)=>link(name,url('services',{service:name}));
const go=(label,page,args,klass='button')=>link(label,url(page,args),klass);
const btn=(text,fn)=>{const el=node('button',{type:'button'},text);el.onclick=fn;return el;};
const submit=(text)=>node('button',{type:'submit',class:'primary'},text);
const title=views[view] || 'GoAccess';
document.querySelector('nav').append(...Object.entries(views).map(([key,label])=>node('a',{href:url(key),'aria-current':key===view?'page':null},label)));
document.querySelector('#current').textContent=title;
document.title=title+' | GoAccess';
theme.value=localStorage.getItem('goaccess-theme')||'';
document.documentElement.dataset.theme=theme.value;
theme.onchange=()=>{localStorage.setItem('goaccess-theme',theme.value);document.documentElement.dataset.theme=theme.value;};

async function data(route,args={},method='GET',value) {
  const suffix=query(args), options={method,cache:'no-store',headers:{},signal:AbortSignal.timeout(18000)};
  if(method!=='GET') options.headers['X-Investigation-Action']='1';
  if(value!=null){options.headers['Content-Type']='application/json';options.body=JSON.stringify(value);}
  const res=await fetch(api+route+(suffix?'?'+suffix:''),options);
  if(res.status===204)return null;
  const body=await res.json();
  if(!res.ok)throw Error(body.error||'Request failed');
  return body;
}
function heading(name,text,...actions){return div('heading',div('',node('h1',{},name),hint(text)),div('controls',actions));}
function cards(fields){return div('cards',Object.entries(fields).map(([k,v])=>div('card',node('span',{},k),node('strong',{},v))));}
function facts(fields){return node('dl',{},Object.entries(fields).flatMap(([k,v])=>[node('dt',{},k),node('dd',{},v??'—')]));}
function table(label,headers,rows){
  if(!rows.length)return div('empty','No retained records match.');
  return div('scroll',node('table',{'aria-label':label},node('thead',{},node('tr',{},headers.map(h=>node('th',{scope:'col'},h)))),
    node('tbody',{},rows.map(r=>node('tr',{},r.map(c=>node('td',{},c)))))));
}
function page(more){
  const offset=Number(state.offset||0);
  return div('controls',offset>0&&go('Previous',view,{...state,offset:Math.max(0,offset-50)}),
    node('span',{},'Page '+(offset/50+1)),more&&offset<100000&&go('Next',view,{...state,offset:offset+50}));
}
function requestContext(){
  const keep=['search','ip','cidr','service','endpoint','method','status','category','country','asn','provider','agent','browser','os','internal','indicator','watch','from','to'];
  return Object.fromEntries(keep.filter(k=>state[k]).map(k=>[k,state[k]]));
}
const req=(label,extra)=>link(label,url('requests',{...requestContext(),...extra}));
function requestTable(items){
  return table('Individual requests',['Time','Visitor','Service','Endpoint','Method','Status','Country','Details'],items.map(r=>[
    node('time',{datetime:new Date(r.Time*1000).toISOString()},time(r.Time)),visitor(r.IP),service(r.Service),
    req(r.Path||'/',{service:r.Service,endpoint:r.Path}),r.Method,node('span',{class:r.Status>=400?'bad':null},req(r.Status,{status:r.Status})),
    r.Country?req(r.Country,{country:r.Country}):'—',
    node('details',{},node('summary',{},'Details'),facts({'Request':req('#'+r.ID,{id:r.ID}),'Target':r.Target,'Upstream':r.Upstream||'—','Transfer':bytes(r.Size),
      'City':r.City||'—','Network':r.ASN?req('AS'+r.ASN+' '+r.Provider,{asn:r.ASN}):'—','User agent':r.Agent||'—',
      'Browser / OS':r.Browser+' / '+r.OS,'Traffic':r.Internal?'Internal':'External',
      'Signals':r.Indicators?.length?div('controls',r.Indicators.map(rule=>link(rule,url('security',{ip:r.IP,service:r.Service,rule})))):'None'}),firewallContext(r.IP))
  ]));
}
function events(items){
  return table('Potential security indicators',['Last seen','Rule','Severity','Visitor','Service','Occurrences','Status'],items.map(e=>[
    time(e.Last),link(e.Rule,url('security',{id:e.ID,ip:e.IP,service:e.Service,rule:e.Rule})),
    node('span',{class:e.Severity>1?'bad':null},['','Low','Medium','High'][e.Severity]),visitor(e.IP),service(e.Service),
    count(e.Occurrences),e.Acknowledged?'Acknowledged':'Open'
  ]));
}
function chart(title,groups,display){
  if(!groups.length)return panel(title,hint('No observations yet.'));
  const max=Math.max(...groups.map(g=>g.Count),1);
  return panel(title,node('ul',{class:'chart'},groups.map(g=>node('li',{},display(g.Key),node('meter',{value:g.Count,max,'aria-label':g.Key||'Unknown'}),count(g.Count)))));
}
const hour=(key,filters={})=>link(time(Number(key)),url('requests',{...filters,from:new Date(key*1000).toISOString(),to:new Date((Number(key)+3599)*1000).toISOString()}));
function field(key,label,value='',type='text',choices){
  const input=choices?node('select',{name:key},choices.map(([v,k])=>node('option',{value:v,selected:String(v)===String(value)?'selected':null},k))):
    node('input',{name:key,type,value,checked:type==='checkbox'&&value?'checked':null,maxlength:type==='text'?1024:null});
  return node('label',{},label,input);
}
function local(value){if(!value)return '';const d=new Date(value);return isNaN(d)?'':new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,16);}
function filters(fields,extra={}){
  const inputs=fields.map(([key,label,choices])=>{
    const isDate=key==='from'||key==='to';
    return field(key,label,isDate?local(state[key]):state[key],isDate?'datetime-local':'text',choices);
  });
  const controls=view==='live'&&inputs.length>6
    ? [div('fields',inputs.slice(0,6)),node('details',{},node('summary',{},'More filters'),div('fields',inputs.slice(6)))]
    : div('fields',inputs);
  const f=node('form',{},controls,div('controls filter-actions',submit('Apply filters'),go('Clear',view,{})));
  f.onsubmit=(event)=>{
    event.preventDefault();
    const next={...extra};
    for(const [key,value] of new FormData(f))if(value)next[key]=key==='from'||key==='to'?new Date(value).toISOString():value.trim();
    location.assign(url(view,next));
  };
  return f;
}
const requestFields=[['search','Target contains'],['ip','Source IP'],['cidr','CIDR range'],['service','Domain'],['endpoint','Endpoint'],
  ['method','Method'],['status','HTTP status'],['category','Status class',[['','Any'],...Array.from({length:5},(_,i)=>[i+1,(i+1)+'xx'])]],
  ['country','Country code'],['asn','ASN'],['provider','Network provider'],['agent','User agent contains'],['browser','Browser'],['os','Operating system'],
  ['internal','Traffic',[['','Any'],['true','Internal'],['false','External']]],['indicator','Security rule'],['watch','Watchlist ID'],['id','Request ID'],
  ['from','From (local time)'],['to','To (local time)'],['sort','Sort by',[['newest','Newest'],['oldest','Oldest'],['size','Largest transfer'],['status','HTTP status']]]];
async function overview(){
  const [s,h]=await Promise.all([data('summary'),data('health')]);
  main.replaceChildren(heading('Traffic overview','Retained HTTP traffic across monitored services.',go('Explore requests','requests',{},'button primary')),
    cards({'Requests':count(s.Requests),'Recently seen visitors':count(s.Active),'Monitored services':count(s.Services),'Transferred':bytes(s.Bytes)}),
    div('columns',chart('Requests by hour',[...s.Groups.timeline].reverse(),k=>hour(k)),chart('Top services',s.Groups.services,service)),
    panel('Recent security indicators',events(s.Events),go('Open Security','security',{})),
    panel('GoAccess analytics',hint(h.Files+' recognized log sources. Recently seen visitor counts are estimates based on observed requests.'),
      node('iframe',{src:'/analytics/',title:'GoAccess aggregate analytics',loading:'lazy'})));
}
async function requests(){
  const result=await data('requests',state),{offset,...exportFilters}=state;
  main.replaceChildren(heading('Requests','Search retained individual HTTP requests.',link('Export CSV',api+'export?'+query(exportFilters),'button')),
    panel('Request filters',filters(requestFields)),requestTable(result.items),page(result.more),hint('CSV exports include up to 10,000 rows.'));
}
async function live(){
  const h=await data('health'), status=node('span',{class:'state',role:'status'},'Connecting'), feed=div('','Loading requests…');
  let active=true,source,timer,loading=false,queued=false;
  const ms=Number(state.interval||0);
  const refresh=async()=>{
    if(!active)return;
    if(loading){queued=true;return;}
    loading=true;
    try{
      const {interval,...args}=state;
      const result=await data('recent',{...args,limit:h.LiveSize});
      if(active&&!feed.querySelector('details[open]')&&!feed.contains(document.activeElement))feed.replaceChildren(requestTable(result.items));
    }catch(e){status.textContent=e.message;}
    finally{loading=false;if(queued){queued=false;refresh();}}
  };
  const stop=()=>{source?.close();clearInterval(timer);};
  const start=()=>{
    refresh();
    if([2000,5000,10000].includes(ms)){status.textContent='Refreshing';timer=setInterval(refresh,ms);return;}
    source=new EventSource(api+'stream');
    source.onopen=()=>{status.textContent='Live';refresh();};
    source.onerror=()=>{status.textContent='Reconnecting';};
    source.addEventListener('requests',refresh);
    timer=setInterval(refresh,15000);
  };
  const pause=btn('Pause',()=>{
    active=!active;pause.textContent=active?'Pause':'Resume';
    if(active)start();else{stop();status.textContent='Paused';}
  });
  const mode=field('interval','Delivery',ms,'text',[[0,'Live stream'],[2000,'2-second refresh'],[5000,'5-second refresh'],[10000,'10-second refresh']]);
  mode.querySelector('select').onchange=(e)=>location.assign(url('live',{...state,interval:e.target.value}));
  main.replaceChildren(heading('Live Activity','Most recent '+h.LiveSize+' matching requests.',status,pause,mode),
    panel('Feed filters',filters(requestFields,{interval:state.interval})),feed);
  addEventListener('pagehide',stop,{once:true});start();
}
async function directory(kind){
  const isIP=kind==='visitors',key=isIP?'ip':'service',value=state[key];
  if(!value){
    const results=await data(kind,state);
    main.replaceChildren(heading(views[kind],isIP?'Investigate the source IP recorded by NPM.':'Investigate domains and virtual hosts.'),
      panel('Search',filters([['search',isIP?'IP address':'Domain'],['sort','Sort by',[['size','Request volume'],['newest','Last activity'],['oldest','Name']]]])),
      table(views[kind],[isIP?'Visitor':'Domain','Requests','History'],results.items.map(g=>[isIP?visitor(g.Key):service(g.Key),count(g.Count),go('Requests','requests',{[key]:g.Key})])),page(results.more));
    return;
  }
  const charts={statuses:['HTTP responses',k=>req(k,{status:k})],timeline:['Requests by hour',k=>hour(k,{[key]:value})],services:['Services',service],
    visitors:['Visitors',visitor],endpoints:['Endpoints',k=>req(k,{endpoint:k})],browsers:['Browsers',k=>req(k,{browser:k})],
    systems:['Operating systems',k=>req(k,{os:k})],agents:['User agents',k=>req(k,{agent:k})]};
  const groups=isIP?['services','endpoints','browsers','systems','agents']:['visitors','endpoints'];
  if(groups.includes(state.group)){
    const result=await data(isIP?'visitor-breakdown':'service-breakdown',{[key]:value,group:state.group,offset:state.offset});
    const [label,display]=charts[state.group];
    main.replaceChildren(link('‹ '+value,url(kind,{[key]:value})),heading(label,'Retained activity for '+value+'.'),
      table(label,[label,'Requests'],result.items.map(g=>[display(g.Key),count(g.Count)])),page(result.more));
    return;
  }
  const [p,recent]=await Promise.all([data(isIP?'visitor':'service',{[key]:value}),data('requests',{[key]:value,limit:12})]);
  main.replaceChildren(link('‹ '+views[kind],url(kind)),
    heading(p.Key,isIP?'NAT, proxies, and VPNs can share an address.':'Traffic observed for this virtual host.',
      go('All requests','requests',{[key]:value},'button primary'),go(count(p.WatchlistMatches)+' watchlist matches','watchlist',{[key]:value,matches:true})),
    cards({'Requests':count(p.Requests),'Successful / redirected':count(p.Success),'Failed':count(p.Failed),'Transferred':bytes(p.Bytes),
      [isIP?'Unique services':'Unique visitors']:count(isIP?p.Services:p.Visitors),[isIP?'Unique endpoints':'Recently seen visitors']:count(isIP?p.Endpoints:p.Active)}),
    isIP&&firewallContext(value,true),
    panel('Activity',facts({'First seen':time(p.First),'Last seen':time(p.Last),
      'Traffic':[req(count(p.Internal)+' internal',{internal:true}),' / ',req(count(p.Requests-p.Internal)+' external',{internal:false})],
      ...(isIP?{'Approximate geography':p.Location?.Country?req([p.Location.City,p.Location.Country].filter(Boolean).join(', '),{country:p.Location.Country}):'Unknown',
        'Network':p.Location?.ASN?req('AS'+p.Location.ASN+' '+p.Location.Provider,{asn:p.Location.ASN}):'Unknown'}:{'Recent visitors':'Estimate based on observed requests in the active window.'})})),
    div('columns',Object.entries(p.Groups).map(([k,items])=>{
      const graph=chart(charts[k][0],k==='timeline'?[...items].reverse():items,charts[k][1]);
      if(groups.includes(k)&&items.length)graph.append(link('View all '+charts[k][0].toLowerCase(),url(kind,{[key]:value,group:k})));
      return graph;
    })),
    panel('Security indicators',events(p.Events),go('Open Security','security',{[key]:value})),
    panel('Recent requests',requestTable(recent.items),req('Client errors',{category:4}),' · ',req('Server errors',{category:5})));
}


async function security(){
  if(state.id){
    const e=await data('event',{id:state.id}), evidence=await data('requests',{id:e.Evidence,limit:1}), status=node('p',{role:'status'});
    const ack=btn(e.Acknowledged?'Reopen':'Acknowledge',async()=>{
      ack.disabled=true;
      try{await data('ack',{},'POST',{ID:e.ID,Acknowledged:!e.Acknowledged});e.Acknowledged=!e.Acknowledged;ack.textContent=e.Acknowledged?'Reopen':'Acknowledge';status.textContent='Updated.';}
      catch(err){status.textContent=err.message;}finally{ack.disabled=false;}
    });
    main.replaceChildren(link('‹ Security',url('security',{ip:e.IP,service:e.Service})),heading(e.Rule,e.Explanation,ack),status,
      panel('Observation',facts({'Visitor':visitor(e.IP),'Service':service(e.Service),'Severity':['','Low','Medium','High'][e.Severity],
        'Detected':time(e.DetectedAt),'First seen':time(e.First),'Last seen':time(e.Last),'Occurrences':count(e.Occurrences)})),
      firewallContext(e.IP,true),
      panel('Supporting request',requestTable(evidence.items),go('Related requests','requests',{ip:e.IP,service:e.Service,indicator:e.Rule}),
        hint('Security signals are potential indicators. Older evidence may expire under retention.')));
    return;
  }
  const result=await data('events',state);
  main.replaceChildren(heading('Security','Potential indicators grouped by source, service, and rule.'),
    panel('Event filters',filters([['ip','Source IP'],['service','Service'],['rule','Rule'],['severity','Severity',[['','Any'],[1,'Low'],[2,'Medium'],[3,'High']]],
      ['ack','Acknowledgement',[['','Any'],['false','Open'],['true','Acknowledged']]]])),events(result.items),page(result.more));
}
function bind(form,action,message){
  const status=node('p',{role:'status',class:'hint'});form.append(status);
  form.onsubmit=async(e)=>{
    e.preventDefault();const button=form.querySelector('button[type=submit]');button.disabled=true;
    try{await action(new FormData(form));status.textContent=message;}catch(err){status.textContent=err.message;}finally{button.disabled=false;}
  };
}
async function watchlist(){
  if(state.watch||state.matches){
    const {matches,...args}=state,result=await data('matches',args);
    main.replaceChildren(link('‹ Watchlist',url('watchlist')),heading('Watchlist matches','Requests matched during ingestion.'),requestTable(result.items),page(result.more));return;
  }
  const entries=await data('watchlist'),current=entries.find(w=>w.ID===Number(state.edit)),status=node('p',{role:'status'});
  const f=node('form',{},div('fields',
    field('Kind','Match type',current?.Kind||'ip','text',[['ip','IP address'],['cidr','CIDR range'],['service','Domain pattern'],['path','URL path pattern'],['agent','User agent pattern']]),
    field('Pattern','Address or pattern',current?.Pattern),field('Label','Label',current?.Label),field('Notes','Notes',current?.Notes),
    field('Notify','Eligible for webhook',current?.Notify,'checkbox')),div('controls',submit(current?'Save entry':'Add entry'),current&&go('Cancel','watchlist',{})));
  bind(f,async(v)=>{await data('watchlist',{},'POST',{...Object.fromEntries(v),ID:current?.ID||0,Notify:v.has('Notify')});location.assign(url('watchlist'));},'Saved.');
  main.replaceChildren(heading('Watchlist','Track selected traffic as requests are indexed.',go('View all matches','watchlist',{matches:true})),
    panel(current?'Edit watch':'Add a watch',hint('Patterns support * for any span and ? for one character.'),f),status,
    table('Watchlist entries',['Type','Pattern','Label','Notes','Webhook','Actions'],entries.map(w=>[w.Kind,w.Pattern,w.Label||'—',w.Notes||'—',w.Notify?'Eligible':'Off',
      div('controls',go('Matches','watchlist',{watch:w.ID}),go('Edit','watchlist',{edit:w.ID}),btn('Remove',async()=>{
        if(!confirm('Remove this watch and its match associations?'))return;
        try{await data('watchlist',{id:w.ID},'DELETE');location.assign(url('watchlist'));}catch(e){status.textContent=e.message;}
      }))])));
}
const settingGroups={'Storage and activity':[['RetentionDays','Retention days'],['DatabaseMiB','Database budget (MiB)'],['LiveSize','Live feed rows'],['ActiveMinutes','Active window (minutes)']],
  'Security thresholds':[['WindowSeconds','Window seconds'],['CooldownSeconds','Cooldown seconds'],['Unauthorized','Repeated 401'],['Forbidden','Repeated 403'],['Missing','Excessive 404'],
    ['BruteForce','Brute-force indicator'],['Scan','Scanning indicator'],['Rate','Request rate'],['Endpoints','Unique endpoints'],['Services','Unique services']]};
const scopes=['summary','health','requests','live','export','visitors','services','security','watchlist','firewall:read','firewall:write'];
async function settingsView(){
  const [cfg,h,tokens]=await Promise.all([data('settings'),data('health'),data('tokens')]);
  const testStatus=node('p',{role:'status'});
  const test=btn('Send test webhook',async()=>{test.disabled=true;try{await data('test-webhook',{},'POST');testStatus.textContent='Test delivered.';}catch(e){testStatus.textContent=e.message;}finally{test.disabled=false;}});
  const f=node('form',{},Object.entries(settingGroups).map(([title,fields])=>node('fieldset',{},node('legend',{},title),div('fields',fields.map(([k,label])=>field(k,label,cfg[k],'number'))))),
    node('fieldset',{},node('legend',{},'Network and notifications'),div('fields',
      field('InternalCIDRs','Internal CIDRs, comma-separated',cfg.InternalCIDRs.join(', ')),field('QueryKeys','Query keys to retain',cfg.QueryKeys.join(', ')),
      field('WebhookSeverity','Minimum webhook severity',cfg.WebhookSeverity,'text',[[1,'Low'],[2,'Medium'],[3,'High']]),
      field('WebhookEvents','Webhook types',cfg.WebhookEvents.join(', ')),field('WebhookEnabled','Enable notifications',cfg.WebhookEnabled,'checkbox'))),
    hint('A zero threshold disables that rule. Query values are discarded by default. Webhook destination and log sourcing are deployment settings.'),link('Firewall webhook types','https://github.com/Anon666333/goaccess-for-nginxproxymanager/blob/main/docs/firewall.md#webhooks'),
    div('controls',submit('Save settings'),test),testStatus);
  bind(f,async(values)=>{
    const result={...cfg,WebhookEnabled:values.has('WebhookEnabled')};
    for(const [k,v] of values){
      if(Array.isArray(cfg[k]))result[k]=v.split(',').map(x=>x.trim()).filter(Boolean);
      else if(typeof cfg[k]==='number')result[k]=Number(v);
    }
    await data('settings',{},'POST',result);
  },'Settings saved.');
  const tokenOut=node('output',{class:'num'}), tokenStatus=node('p',{role:'status'});
  const token=node('form',{},div('fields',field('Label','Credential label'),scopes.map(s=>field(s,s,false,'checkbox'))),submit('Create credential'));
  bind(token,async(v)=>{const result=await data('tokens',{},'POST',{Label:v.get('Label'),Scopes:scopes.filter(s=>v.has(s))});tokenOut.textContent=result.token;},'Copy the credential now. Reload to refresh the list.');
  main.replaceChildren(heading('Settings','Manage the request index and integration access.'),
    cards({'Database size':bytes(h.DatabaseBytes),'Log files':h.Files,'Indexed since restart':h.Indexed,'Parsing errors':h.Malformed}),
    panel('Health and deployment',facts({Version:h.Version,'Request indexing':h.IngestionEnabled?'NPM proxy access logs':'Disabled for this legacy log format',
      'Archive import':h.Archives?'Enabled':'Disabled','Last scan':time(h.LastScan),'Last indexed':time(h.LastProgress),'Read since restart':bytes(h.ReadBytes),
      'Ingestion errors':h.IngestionErrors,'Storage pressure':h.StoragePressure?'Paused for storage maintenance':'Within budget','Go heap':bytes(h.GoHeapBytes),
      'Notification queue drops':h.DroppedNotifications,'Webhook destination':h.WebhookConfigured?'Configured':'Unset',
      'Authentication':h.AuthenticationEnabled?'Enabled':'Disabled by deployment','Visitor IP':'NPM records the Client field. Configure trusted proxies in NPM.'})),
    panel('Runtime settings',f),cloudflareSettings(),panel('API credentials',hint('Choose only the scopes the integration needs. Firewall write can change blocks and trusted addresses.'),token,tokenOut,tokenStatus,
      table('API credentials',['Label','Scopes','Created','Action'],tokens.map(t=>[t.Label,t.Scopes.join(', '),time(t.Created),btn('Revoke',async()=>{
        if(!confirm('Revoke this API credential?'))return;
        try{await data('tokens',{id:t.ID},'DELETE');location.reload();}catch(e){tokenStatus.textContent=e.message;}
      })]))));
}
const firewallStates={blocked:'Cloudflare block confirmed',no_matching_block:'No matching Cloudflare IP Access Rule',unknown:'Cloudflare status unavailable',unconfigured:'Cloudflare is not configured'};
const scopeLabel=s=>(s.Kind==='zones'?'Zone · ':'Account · ')+(s.Name||s.ID);
const scopeFields=scopes=>scopes.map(s=>[s.Kind+'/'+s.ID,scopeLabel(s)]);
const selectedScope=value=>{const [Kind,Scope]=String(value||'').split('/');return {Kind,Scope:Scope||''};};
const blockDurations=[[3600,'1 hour'],[86400,'24 hours'],[604800,'7 days'],[2592000,'30 days'],['custom','Custom'],[0,'Permanent']];
function firewallForm(scopes,ip=''){
  const f=node('form',{},div('fields',field('Target','IP or CIDR',ip),field('Scope','Cloudflare scope','', 'text',scopeFields(scopes)),
    field('Reason','Block reason'),field('Duration','Duration',3600,'text',blockDurations),field('Minutes','Custom duration in minutes','','number')),submit('Block'));
  const duration=f.elements.Duration, custom=f.elements.Minutes;
  const showCustom=()=>{custom.closest('label').hidden=duration.value!=='custom';custom.required=duration.value==='custom';};
  duration.onchange=showCustom;
  showCustom();
  bind(f,async v=>{
    await data('firewall/blocks',{},'POST',{...selectedScope(v.get('Scope')),Target:v.get('Target'),Reason:v.get('Reason'),
      Duration:v.get('Duration')==='custom'?Number(v.get('Minutes'))*60:Number(v.get('Duration'))});
    window.location.assign(url('firewall',{search:v.get('Target')}));
  },'Block accepted.');
  return f;
}
function reputationPanel(ip){
  const status=node('p',{role:'status'}), result=div('');
  const display=r=>result.replaceChildren(r.Checked?facts({'Abuse confidence':r.AbuseConfidenceScore+'%','Reports':r.TotalReports,
    'Last reported':r.LastReportedAt?dt.format(new Date(r.LastReportedAt)):'—','Checked':time(r.Checked),'Network':r.ISP||'—'}):hint('No cached lookup.'));
  const lookup=btn('Check AbuseIPDB',async()=>{
    lookup.disabled=true;
    try{display(await data('firewall/reputation',{},'POST',{Target:ip}));status.textContent='';}
    catch(e){status.textContent=e.message;}finally{lookup.disabled=false;}
  });
  data('firewall/reputation',{ip}).then(display).catch(e=>{status.textContent=e.message;});
  return panel('IP reputation',result,lookup,status);
}
function firewallContext(ip,eager=false){
  const body=div('',hint('Loading firewall status…'));
  const details=node('details',{open:eager?'':null},node('summary',{},'Cloudflare Firewall'),body);
  const load=async()=>{
    try{
      const r=await data('firewall/status',{ip}),status=node('p',{role:'status'});
      const trust=btn('Add to trusted IPs',async()=>{
        trust.disabled=true;
        try{await data('firewall/trusted',{},'POST',{Target:ip,Reason:'Added from visitor investigation'});status.textContent='Trusted IP added.';}
        catch(e){status.textContent=e.message;}finally{trust.disabled=false;}
      });
      body.replaceChildren(hint(firewallStates[r.State]),r.Configured&&div('controls',go('View firewall details','firewall',{ip}),trust),status,
        r.Items?.map(b=>div('controls',node('span',{},b.Target+' · '+scopeLabel(b.Scope)),b.Origin!=='external'&&unblockButton(b,status,load))),
        r.Configured&&r.State!=='blocked'&&firewallForm(r.Scopes,ip),eager&&r.ReputationConfigured&&reputationPanel(ip));
    }catch(e){body.replaceChildren(hint(e.message));}
  };
  details.addEventListener('toggle',()=>{if(details.open&&!details.dataset.loaded){details.dataset.loaded='1';load();}});
  if(eager){details.dataset.loaded='1';load();}
  return details;
}
function unblockButton(b,status,refresh){
  const button=btn('Unblock',async()=>{
    if(!confirm('Remove the Cloudflare block for '+b.Target+' from '+scopeLabel(b.Scope)+'?'))return;
    button.disabled=true;
    try{await data('firewall/blocks',{},'DELETE',{Kind:b.Scope.Kind,Scope:b.Scope.ID,ID:b.ID,Target:b.Target});await refresh();}
    catch(e){status.textContent=e.message;}finally{button.disabled=false;}
  });
  return button;
}
function trustedPanel(entries){
  const status=node('p',{role:'status'}),form=node('form',{},div('fields',field('Target','Trusted IP or CIDR'),field('Reason','Reason')),submit('Add trusted IP'));
  bind(form,async v=>{await data('firewall/trusted',{},'POST',Object.fromEntries(v));await firewallPage();},'Added.');
  return panel('Trusted IPs',form,status,table('Trusted IPs',['IP or CIDR','Reason','Action'],entries.map(e=>[e.Target,e.Reason,btn('Remove',async()=>{
    if(!confirm('Remove '+e.Target+' from the trusted IP allowlist?'))return;
    try{await data('firewall/trusted',{},'DELETE',{Target:e.Target});await firewallPage();}catch(err){status.textContent=err.message;}
  })])));
}
function cloudflareSettings(){
  const section=panel('Cloudflare Firewall',hint('Loading integration settings…'));
  data('firewall/settings').then(settings=>{
    const cfg=settings.Config, discovered=new Map((cfg.Scopes||[]).map(s=>[s.Kind+'/'+s.ID,s]));
    const scopesBox=div('fields'),status=node('p',{role:'status'});
    const showScopes=keys=>scopesBox.replaceChildren(...[...discovered].map(([key,s])=>field(key,scopeLabel(s),keys.has(key),'checkbox')));
    showScopes(new Set(discovered.keys()));
    const discover=btn('Discover accounts and zones',async()=>{
      discover.disabled=true;
      try{
        const selected=new Set([...new FormData(form)].map(([key])=>key));
        const inventory=await data('firewall/discover',{},'POST',{Cloudflare:form.elements.Cloudflare.value});
        for(const s of inventory)discovered.set(s.Kind+'/'+s.ID,s);
        showScopes(selected);
        status.textContent=inventory.length?inventory.length+' accessible accounts and zones found.':'No accessible accounts or zones returned.';
      }catch(e){status.textContent=e.message;}finally{discover.disabled=false;}
    });
    const form=node('form',{},hint(settings.Error||(!settings.EncryptionReady?'Set INVESTIGATION_FIREWALL_KEY at deployment to enable encrypted credential storage.':
      'Saving a new token or scope checks its IP Access Rules list permission. Write permission is checked by Cloudflare on the first requested change.')),
      div('fields',field('Cloudflare',settings.CloudflareConfigured?'Replace Cloudflare API token':'Cloudflare API token','','password'),
        field('AbuseIPDB',settings.AbuseIPDBConfigured?'Replace AbuseIPDB key':'AbuseIPDB API key','','password'),
        field('ClearCloudflare','Remove Cloudflare token',false,'checkbox'),field('ClearAbuseIPDB','Remove AbuseIPDB key',false,'checkbox')),
      div('controls',discover),status,node('fieldset',{},node('legend',{},'Managed accounts and zones'),scopesBox),
      div('fields',field('SyncSeconds','Sync interval in seconds',cfg.SyncSeconds,'number'),field('ReputationHours','Reputation cache hours',cfg.ReputationHours,'number'),
        field('ReputationDaily','Maximum AbuseIPDB lookups per day',cfg.ReputationDaily,'number'),
        field('AutoReputation','Look up suspicious visitor IPs',cfg.AutoReputation,'checkbox'),field('SecurityActivity','Enable Cloudflare Security Events',cfg.SecurityActivity,'checkbox'),
        field('Automation','Enable automation evaluation',cfg.Automation,'checkbox')),submit('Save firewall settings'));
    bind(form,async v=>{
      const Config={...cfg,Scopes:[...discovered].filter(([key])=>v.has(key)).map(([,s])=>s)};
      for(const key of ['SyncSeconds','ReputationHours','ReputationDaily'])Config[key]=Number(v.get(key));
      for(const key of ['AutoReputation','SecurityActivity','Automation'])Config[key]=v.has(key);
      await data('firewall/settings',{},'POST',{Config,Cloudflare:v.get('Cloudflare'),AbuseIPDB:v.get('AbuseIPDB'),ClearCloudflare:v.has('ClearCloudflare'),ClearAbuseIPDB:v.has('ClearAbuseIPDB')});
      await settingsView();
    },'Firewall settings saved.');
    section.replaceChildren(node('h2',{},'Cloudflare Firewall'),form);
  }).catch(e=>section.append(hint(e.message)));
  return section;
}
const conditionTypes={detection:'Detection rule',severity:'Severity',occurrences:'Signaled requests',request_rate:'Requests per minute',failed_auth:'Failed authentication POSTs',
  suspicious_endpoints:'Suspicious endpoint requests',targeted_services:'Targeted services',country:'Country',asn:'ASN',provider:'Network provider',
  ip:'IP address or CIDR',user_agent:'User-agent regular expression',watchlist:'Watchlist match',reputation:'Abuse confidence score'};
const numericConditions=['severity','occurrences','request_rate','failed_auth','suspicious_endpoints','targeted_services','reputation'];
function automationPanel(rules,scopes){
  if(!scopes.length)return null;
  const current=rules.find(a=>a.ID===Number(state.rule));
  const a=current||{Name:'',Duration:3600,Window:300,Cooldown:3600,Hourly:5,Daily:20,Logic:'AND',Conditions:[{Field:'severity',Minimum:2}],Enabled:false,DryRun:true,Notify:false};
  const conditions=div('');
  function appendCondition(c){
    const kind=field('Field','Condition',c.Field,'text',Object.entries(conditionTypes)),input=field('Value','Match value',c.Value),threshold=field('Minimum','Minimum',c.Minimum||2,'number');
    const row=div('fields',kind,input,threshold,btn('Remove condition',()=>row.remove()));
    kind.querySelector('select').onchange=()=>{
      const v=kind.querySelector('select').value;
      threshold.hidden=!numericConditions.includes(v);
      input.hidden=!threshold.hidden||v==='watchlist';
    };
    kind.querySelector('select').onchange();
    conditions.append(row);
  }
  for(const c of a.Conditions)appendCondition(c);
  const form=node('form',{},div('fields',field('Name','Rule name',a.Name),field('Scope','Cloudflare scope',a.Kind+'/'+a.Scope,'text',scopeFields(scopes)),
    field('Duration','Block duration in seconds',a.Duration,'number'),field('Window','Evaluation window in seconds',a.Window,'number'),
    field('Cooldown','Cooldown in seconds',a.Cooldown,'number'),field('Hourly','Maximum blocks per hour',a.Hourly,'number'),field('Daily','Maximum blocks per day',a.Daily,'number'),
    field('Enabled','Enabled',a.Enabled,'checkbox'),field('DryRun','Dry run',a.DryRun,'checkbox'),field('Notify','Notify on evaluation match',a.Notify,'checkbox'),
    field('Logic','Match conditions',a.Logic,'text',[['AND','All conditions'],['OR','Any condition']])),conditions,
    div('controls',btn('Add condition',()=>{if(conditions.children.length<12)appendCondition({Field:'occurrences',Minimum:2});}),
      submit(current?'Save rule':'Create rule'),current&&go('Cancel','firewall',{tab:'automation'})));
  bind(form,async v=>{
    const rule={...a,...selectedScope(v.get('Scope')),Name:v.get('Name'),Logic:v.get('Logic')};
    for(const key of ['Duration','Window','Cooldown','Hourly','Daily'])rule[key]=Number(v.get(key));
    for(const key of ['Enabled','DryRun','Notify'])rule[key]=v.has(key);
    rule.Conditions=[...conditions.children].map(row=>{
      const Field=row.querySelector('select').value;
      return {Field,Value:row.querySelector('[name=Value]').value,Minimum:Number(row.querySelector('[name=Minimum]').value)};
    });
    await data('firewall/rules',{},'POST',rule);location.assign(url('firewall',{tab:'automation'}));
  },'Rule saved.');
  const status=node('p',{role:'status'});
  return panel('Automation rules',hint('Rules require repeated local signals and at least medium severity. Start with a dry run to review matches.'),
    table('Automation rules',['Name','Mode','Scope','Actions'],rules.map(r=>[r.Name,!r.Enabled?'Disabled':r.DryRun?'Dry run':'Can block',
      scopeLabel(scopes.find(s=>s.ID===r.Scope)||{Kind:r.Kind,ID:r.Scope}),div('controls',go('Edit','firewall',{tab:'automation',rule:r.ID}),btn('Delete',async()=>{
        if(!confirm('Delete automation rule '+r.Name+'?'))return;
        try{await data('firewall/rules',{},'DELETE',{ID:r.ID});location.assign(url('firewall',{tab:'automation'}));}catch(e){status.textContent=e.message;}
      }))])),status,form);
}
function firewallPagination(more){
  const offset=Number(state.offset||0);
  return div('controls',offset>0&&go('Previous','firewall',{...state,offset:Math.max(0,offset-100)}),more&&go('Next','firewall',{...state,offset:offset+100}));
}
async function firewallPage(){
  const result=await data(state.ip?'firewall/status':'firewall/blocks',state),scopes=result.Scopes||[],status=node('p',{role:'status'});
  const act=(label,fn)=>{const b=btn(label,async()=>{b.disabled=true;try{await fn();}catch(e){status.textContent=e.message;}finally{b.disabled=false;}});return b;};
  const sync=act('Synchronize',async()=>{await data('firewall/sync',{},'POST',{});status.textContent='Synchronization requested. Refresh to check progress.';});
  const emergency=act('Disable automation',async()=>{await data('firewall/automation-disable',{},'POST',{});await firewallPage();});
  const cleanup=act('Remove automated blocks',async()=>{
    if(!confirm('Remove GoAccess-managed automated Cloudflare blocks?'))return;
    const result=await data('firewall/cleanup',{},'POST',{Confirm:true});
    status.textContent=result.Remaining?'Cleanup queued for '+result.Remaining+' managed automated blocks.':'No managed automated blocks remain.';
  });
  const tab=state.tab||'blocks';
  const tabs=[['blocks','Blocks'],['trusted','Trusted IPs'],['automation','Automation'],['audit','Audit history'],['executions','Execution history']];
  if(result.SecurityActivity)tabs.push(['activity','Upstream security activity']);
  const top=[heading('Firewall','Cloudflare IP Access Rules for managed accounts and zones.',result.Configured&&sync,go('Integration settings','settings',{})),
    div('controls',tabs.map(([key,label])=>go(label,'firewall',key==='blocks'?{}:{tab:key},tab===key?'button primary':'button'))),status,
    result.Health.length?panel('Synchronization',table('Cloudflare scope health',['Scope','Last verified','Status'],
      result.Health.map(h=>[scopeLabel(h.Scope),time(h.Checked),h.Error||'Healthy']))):hint('Select managed scopes in Settings to synchronize Cloudflare blocks.')];
  if(tab==='trusted'){main.replaceChildren(...top,trustedPanel(await data('firewall/trusted')));return;}
  if(tab==='automation'){
    main.replaceChildren(...top,panel('Automation controls',hint(result.Automation?'Automation evaluation is enabled.':'Automation evaluation is disabled.'),result.CleanupPending&&hint('Automated block cleanup is in progress. See the audit history and synchronization status for results.'),
      div('controls',result.Automation&&emergency,!result.Automation&&result.Configured&&cleanup)),automationPanel(await data('firewall/rules'),scopes));return;
  }
  if(tab==='audit'||tab==='executions'){
    const r=await data('firewall/'+tab,{offset:state.offset});
    main.replaceChildren(...top,panel(tab==='audit'?'Firewall audit history':'Automation execution history',
      table('Firewall history',['Time','Actor','Action','Target','Scope','Reason','Result'],
        r.Items.map(e=>[time(e.Time),e.Actor,e.Action,e.Target||'—',e.Scope||'—',e.Reason||'—',e.Result])),firewallPagination(r.More)));return;
  }
  if(tab==='activity'){
    const zones=scopes.filter(s=>s.Kind==='zones'), selector=field('Zone','Managed zone',state.scope,'text',zones.map(s=>[s.ID,scopeLabel(s)])),output=div('');
    const button=act('Load past hour',async()=>{
      const r=await data('firewall/activity',{scope:selector.querySelector('select').value});
      output.replaceChildren(r.CountError?hint(r.CountError):cards(Object.fromEntries((r.Counts||[]).map(c=>[c.dimensions.action,count(c.count)]))),
        table('Cloudflare upstream events',['Time','Action','Source','Visitor','Ray ID'],(r.Events||[]).map(e=>[e.datetime,e.action,e.source,visitor(e.clientIP),e.rayName])));
    });
    main.replaceChildren(...top,panel('Cloudflare upstream activity',hint('Sampled Cloudflare event counts and recent events. Nginx request counts are separate.'),zones.length?[selector,button,output]:hint('Select a managed zone in Settings.')));
    return;
  }
  const checked=new Set();
  const bulk=act('Unblock selected',async()=>{
    const items=result.Items.filter(b=>checked.has(b.ID));
    if(!items.length||!confirm('Unblock '+items.length+' selected Cloudflare rules?'))return;
    let done=0;const failures=[];
    for(const b of items){
      try{await data('firewall/blocks',{},'DELETE',{Kind:b.Scope.Kind,Scope:b.Scope.ID,ID:b.ID,Target:b.Target});done++;}
      catch(e){failures.push(b.Target+': '+e.message);}
    }
    await firewallPage();
    document.querySelector('#firewall-results').textContent='Unblocked '+done+' of '+items.length+'. '+failures.join(' · ');
  });
  const bulkForm=node('form',{},div('fields',field('Targets','IPs or CIDRs, comma-separated'),field('Scope','Cloudflare scope','', 'text',scopeFields(scopes)),
    field('Reason','Block reason'),field('Duration','Duration in seconds (0 = permanent)',3600,'number')),submit('Block targets'));
  bulkForm.onsubmit=async e=>{
    e.preventDefault();const v=new FormData(bulkForm),targets=[...new Set(String(v.get('Targets')).split(',').map(t=>t.trim()).filter(Boolean))];
    const message=document.querySelector('#firewall-results');
    if(!targets.length||targets.length>20){message.textContent='Enter 1 to 20 targets.';return;}
    if(!confirm('Block '+targets.length+' targets in the selected Cloudflare scope?'))return;
    const button=bulkForm.querySelector('button');button.disabled=true;
    let done=0;const failures=[];
    for(const Target of targets){
      try{await data('firewall/blocks',{},'POST',{...selectedScope(v.get('Scope')),Target,Reason:v.get('Reason'),Duration:Number(v.get('Duration'))});done++;}
      catch(err){failures.push(Target+': '+err.message);}
    }
    await firewallPage();
    document.querySelector('#firewall-results').textContent='Blocked '+done+' of '+targets.length+'. '+failures.join(' · ');
  };
  const columns=['Select','Target','Scope','Origin','Reason','Country','Network','Created','Expires','Action'];
  const rows=(items,active)=>items.map(b=>[
    active&&b.Origin!=='external'?(()=>{const box=node('input',{type:'checkbox','aria-label':'Select '+b.Target+' '+scopeLabel(b.Scope)});box.onchange=()=>{if(box.checked)checked.add(b.ID);else checked.delete(b.ID);};return box;})():'—',
    b.Target.includes('/')?b.Target:go(b.Target,'firewall',{ip:b.Target}),scopeLabel(b.Scope),b.Origin,b.Reason||'—',b.Country||'—',
    b.ASN?'AS'+b.ASN+' '+b.Provider:'—',b.Created||'—',b.Expires?time(b.Expires):'—',
    active&&b.Origin!=='external'?unblockButton(b,status,firewallPage):'—'
  ]);
  main.replaceChildren(...top,node('p',{id:'firewall-results',role:'status'}),state.ip&&hint(firewallStates[result.State]),
    panel('Active blocks',filters([['search','Search'],['origin','Origin',[['','Any'],['manual','Manual'],['automated','Automated'],['external','External']]],
      ['scope','Scope',[['','All scopes'],...scopes.map(s=>[s.ID,scopeLabel(s)])]],['sort','Sort by',[['created','Newest'],['target','IP or CIDR']]]],state.ip?{ip:state.ip}:{}),
      table('Active blocks',columns,rows(result.Items,true)),firewallPagination(result.More),result.Configured&&bulk),
    result.LastKnown.length&&panel('Last known rules',hint('Synchronization is pending or failed. These rules have unverified status.'),table('Unverified rules',columns,rows(result.LastKnown,false))),
    result.Configured&&panel('Block an IP or CIDR',firewallForm(scopes,state.ip),node('details',{},node('summary',{},'Bulk block'),bulkForm)),
    state.ip&&result.ReputationConfigured&&reputationPanel(state.ip));
}

const render={overview,requests,live,visitors:()=>directory('visitors'),services:()=>directory('services'),security,watchlist,firewall:firewallPage,settings:settingsView}[view];
(render?render():Promise.reject(Error('Unknown page.'))).catch(e=>main.replaceChildren(heading(title,'The page could not load.'),node('p',{class:'error',role:'alert'},e.message),link('Retry',location.href,'button')));
