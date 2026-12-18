const base='/investigate/', api='/api/v1/';
const views={overview:'Overview',analytics:'Analytics',live:'Live Activity',visitors:'Visitors',services:'Services',requests:'Requests',security:'Security',watchlist:'Watchlist',firewall:'Firewall',settings:'Settings'};
const view=location.pathname.slice(base.length) || 'overview', state=Object.fromEntries(new URLSearchParams(location.search));
const requestFilterKeys=['exclude','search','target_search','ip','cidr','service','endpoint','method','status','category','country','asn','provider','agent','browser','os','internal','indicator','watch','from','to','device','bot','resource','referrer','referrer_host','campaign','campaign_source','campaign_medium','hour','flagged','firewall','severity'];
const viewOptions={
  overview:{interval:'chart_interval'},analytics:{interval:'chart_interval'},
  requests:{sort:'request_sort'},live:{sort:'request_sort'},
  visitors:{sort:'visitor_sort'},services:{sort:'service_sort'},firewall:{sort:'block_sort'}
};
const sharedFilterKeys=[...requestFilterKeys,'id','rule','ack','visitor_search','service_search','block_search','origin','scope',
  ...new Set(Object.values(viewOptions).flatMap(options=>Object.values(options)))];
const filterSessionKey='goaccess-active-filters', savedFiltersKey='goaccess-saved-filters';
function readStorage(storage,key,fallback){
  try{return JSON.parse(storage.getItem(key))??fallback;}catch{return fallback;}
}
const active=readStorage(sessionStorage,filterSessionKey,{values:{}});
let filterDraft=null;
const pick=(values,keys)=>Object.fromEntries(keys.filter(key=>values[key]).map(key=>[key,values[key]]));
function sharedFilterName(key,page){
  if(key==='target_search')return 'search';
  if(key==='directory_search')return page==='visitors'?'visitor_search':'service_search';
  if(key==='search'&&page==='firewall')return 'block_search';
  return viewOptions[page]?.[key]||key;
}
function sharedValues(values,page){
  return pick(Object.fromEntries(Object.entries(values).map(([key,value])=>[sharedFilterName(key,page),value])),sharedFilterKeys);
}
function viewFilters(page,values){
  const options=Object.fromEntries(Object.entries(viewOptions[page]||{}).filter(([,key])=>values[key]).map(([name,key])=>[name,values[key]]));
  const traffic={...pick(values,[...requestFilterKeys,'id']),...options};
  switch(page){
  case 'settings': return pick(values,['exclude']);
  case 'firewall': return {...pick(values,['exclude','ip','origin','scope']),search:values.block_search,...options};
  case 'security': delete traffic.id;return {...traffic,...pick(values,['rule','ack'])};
  case 'visitors': return {...traffic,list:traffic.ip?'1':null,directory_search:values.visitor_search};
  case 'services': return {...traffic,list:traffic.service?'1':null,directory_search:values.service_search};
  default: return traffic;
  }
}
function navigationFilters(page){
  return page==='watchlist'?pick(active.values,['exclude']):viewFilters(page,active.values);
}
function rememberFilters(values,preset){
  active.values=values;
  active.preset=preset;
  try{sessionStorage.setItem(filterSessionKey,JSON.stringify(active));}catch{}
}
function applyDashboardFilters(values,preset){
  rememberFilters(values,preset);
  let extra={};
  if(view==='analytics')extra=analyticsContext();
  if(view==='live')extra={interval:state.interval};
  if(view==='firewall')extra={tab:state.tab};
  if(view==='watchlist'&&(state.watch||state.matches))extra={...viewFilters(view,values),matches:true};
  location.assign(url(view,{exclude:null,...navigationFilters(view),...extra})+(view==='settings'?location.hash:''));
}
const main=document.querySelector('main'), theme=document.querySelector('#theme');
const mount=(...items)=>main.replaceChildren(...items.filter(item=>item!=null&&item!==false&&item!==''));
const n=new Intl.NumberFormat(), dt=new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'});
const time=(t)=>t?dt.format(t*1000):'—', count=(x)=>n.format(x);
const bytes=(v)=>v>=1048576?(v/1048576).toFixed(1)+' MiB':v>=1024?(v/1024).toFixed(1)+' KiB':v+' B';
const query=(values)=>new URLSearchParams(Object.entries(values).filter(([,v])=>v!==''&&v!=null)).toString();
function url(page,values={}){
  values={exclude:state.exclude,...values};
  if(['visitors','services'].includes(page)&&values.search){
    values={...values,target_search:values.search,search:null};
  }
  const suffix=query(values);
  return base+(page==='overview'?'':page)+(suffix?'?'+suffix:'');
}
function node(tag, props={}, ...items) {
  const el=document.createElement(tag);
  for (const [k,v] of Object.entries(props)) if(v!=null) el.setAttribute(k,String(v));
  for (const item of items.flat(Infinity)) if(item!=null&&item!==false) el.append(item instanceof Node?item:document.createTextNode(String(item)));
  return el;
}
const div=(c,...items)=>node('div',{class:c},items), link=(text,href,klass)=>node('a',{href,class:klass},text);
const hint=(text)=>node('p',{class:'hint'},text), panel=(title,...items)=>node('section',{},node('h2',{},title),items);
const visitor=(ip)=>link(ip,url('visitors',{...requestContext(),ip}),'num'), service=(name)=>link(name,url('services',{...requestContext(),service:name}));
const go=(label,page,args,klass='button')=>link(label,url(page,args),klass);
const btn=(text,fn)=>{const el=node('button',{type:'button'},text);el.onclick=fn;return el;};
const submit=(text)=>node('button',{type:'submit',class:'primary'},text);
const plainClick=event=>!event.altKey&&!event.ctrlKey&&!event.metaKey&&!event.shiftKey;
const title=views[view] || 'GoAccess';
const navigation=document.querySelector('#main-navigation'), navToggle=document.querySelector('.nav-toggle');
const navGroups=[
  ['Monitor',['overview','live','analytics']],
  ['Investigate',['requests','visitors','services']],
  ['Response',['security','watchlist','firewall']],
  ['Administration',['settings']]
];
function navIcon(key){
  const paths={
    overview:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
    live:'M2 12h5l3-9 4 18 3-9h5',analytics:'M4 20V10m8 10V4m8 16v-7',
    requests:'M4 7h16l-4-4m4 14H4l4 4',
    visitors:'M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM4 21a8 7 0 0 1 16 0',
    services:'M3 4h18v6H3zM3 14h18v6H3zM7 7h1m-1 10h1',
    security:'M12 2 3 6v5q0 7 9 11 9-4 9-11V6zM8 12l3 3 5-6',
    watchlist:'M2 12Q12-3 22 12 12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
    firewall:'M2 4h20v16H2zM2 9h20M2 15h20M12 4v5m-5 0v6m10-6v6m-5 0v5',
    settings:'M3 7h4m6 0h8M3 17h8m6 0h4M13 7a3 3 0 1 1-6 0 3 3 0 0 1 6 0ZM17 17a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z'
  };
  const icon=svgNode('svg',{viewBox:'0 0 24 24',width:18,height:18,fill:'none',stroke:'currentColor','stroke-width':1.7,'stroke-linejoin':'round','stroke-linecap':'round','aria-hidden':true});
  icon.append(svgNode('path',{d:paths[key]}));
  return icon;
}
navigation.append(...navGroups.map(([label,keys])=>node('div',{class:'nav-group'},
  node('span',{class:'nav-label'},label),keys.map(key=>node('a',{
    href:url(key,navigationFilters(key)),
    'aria-current':key===view?'page':null
  },navIcon(key),views[key])))));
document.querySelector('.brand').href=url('overview',navigationFilters('overview'));
navToggle.onclick=()=>navToggle.setAttribute('aria-expanded',String(navToggle.getAttribute('aria-expanded')==='false'));
document.querySelector('.sidebar').addEventListener('keydown',event=>{
  if(event.key==='Escape'&&navToggle.getAttribute('aria-expanded')==='true'){
    navToggle.setAttribute('aria-expanded','false');
    navToggle.focus();
  }
});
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
  if(res.status===401)throw Error('Sign in again to continue.');
  const body=await res.json().catch(()=>null);
  if(!res.ok||body==null)throw Error(body?.error||'The server could not complete this request. Try again.');
  return body;
}
function heading(name,text,...actions){return div('heading',div('',node('h1',{},name),hint(text)),div('controls',actions));}
function subnav(label,items,current){
  return node('nav',{class:'subnav','aria-label':label},items.map(([key,text,href])=>
    node('a',{href,'aria-current':key===current?'page':null},text)));
}
function cards(fields){return div('cards',Object.entries(fields).map(([k,v])=>div('card',node('span',{},k),node('strong',{},v))));}
function facts(fields){return node('dl',{},Object.entries(fields).flatMap(([k,v])=>[node('dt',{},k),node('dd',{},v??'—')]));}
function table(label,headers,rows,layout){
  if(!rows.length)return div('empty','No retained records match.');
  return node('div',{class:'scroll',tabindex:'0',role:'region','aria-label':label},
    node('table',{class:layout,role:'table','aria-label':label},
      node('thead',{role:'rowgroup'},node('tr',{role:'row'},headers.map(h=>node('th',{scope:'col',role:'columnheader'},h)))),
      node('tbody',{role:'rowgroup'},rows.map(row=>node('tr',{role:'row'},row.map((cell,i)=>node('td',{role:'cell'},
        layout&&i!==row.length-1&&node('span',{class:'mobile-label','aria-hidden':'true'},headers[i]),cell)))))));
}
function page(more){
  const offset=Number(state.offset||0);
  if(!offset&&!more)return null;
  return div('controls',offset>0&&go('Previous',view,{...state,offset:Math.max(0,offset-50)}),
    node('span',{},'Page '+(offset/50+1)),more&&offset<100000&&go('Next',view,{...state,offset:offset+50}));
}
function requestContext(){
  return pick(state,view==='firewall'?['exclude','ip']:requestFilterKeys);
}
const req=(label,extra)=>link(label,url('requests',{...requestContext(),...extra}));
const transfer=r=>r.SizeKnown===false||(r.SizeKnown==null&&r.Size===0)?'Unavailable':bytes(r.Size);
function requestTable(items){
  return table('Individual requests',['Time','Visitor','Service','Endpoint','Method','Status','Country','Transferred','Details'],items.map(r=>[
    node('time',{datetime:new Date(r.Time*1000).toISOString()},time(r.Time)),visitorCell(r.IP),service(r.Service),
    req(r.Path||'/',{service:r.Service,endpoint:r.Path}),r.Method,node('span',{class:r.Status>=400?'bad':null},req(r.Status,{status:r.Status})),
    r.Country?req(r.Country,{country:r.Country}):'—',transfer(r),
    node('details',{},node('summary',{},'Details'),facts({'Request':req('#'+r.ID,{id:r.ID}),'Target':r.Target,'Upstream':r.Upstream||'—','Transfer':transfer(r),
      'City':r.City||'—','Network':r.ASN?req('AS'+r.ASN+' '+r.Provider,{asn:r.ASN}):'—','User agent':r.Agent||'—',
      'Browser / OS':r.Browser+' / '+r.OS,'Traffic':r.Internal?'Internal':'External',
      'Signals':r.Indicators?.length?div('controls',r.Indicators.map(rule=>link(rule,url('security',{...requestContext(),ip:r.IP,service:r.Service,rule})))):'None'}),firewallContext(r.IP,false,false))
  ]),'request-table');
}
function events(items){
  return table('Potential security indicators',['Last seen','Rule','Severity','Visitor','Service','Occurrences','Status'],items.map(e=>[
    time(e.Last),link(e.Rule,url('security',{...securityContext(),id:e.ID})),
    severityBadge(e.Severity),visitorCell(e.IP),service(e.Service),
    count(e.Occurrences),e.Acknowledged?'Acknowledged':'Open'
  ]));
}
const severityName=level=>['','Low','Medium','High'][level]||'Unknown';
const severityBadge=level=>node('span',{class:'severity','data-level':level},severityName(level));
function securityContext(){
  return {...requestContext(),...(view==='security'?{rule:state.rule,ack:state.ack,offset:state.offset,sort:state.sort}:{})};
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
let suggestionID=0;
function filterInput([key,label,choices],values){
  if(key==='exclude')return node('label',{},label,node('input',{name:key,value:values.exclude,maxlength:2048}));
  if(['indicator','rule','method','status','country'].includes(key)){
    const list=node('datalist',{id:'choices-'+key+'-'+(++suggestionID)});
    const options=key==='country'?countryOptions():key==='status'?[[200,'OK'],[301,'Moved permanently'],[302,'Found'],[304,'Not modified'],[400,'Bad request'],[401,'Unauthorized'],[403,'Forbidden'],[404,'Not found'],[429,'Too many requests'],[500,'Server error'],[502,'Bad gateway'],[503,'Unavailable'],[504,'Gateway timeout']]:
      key==='method'?['GET','POST','HEAD','PUT','PATCH','DELETE','OPTIONS','CONNECT','TRACE'].map(v=>[v,v]):detectionOptions;
    list.append(...options.map(([value,label])=>node('option',{value,label})));
    const wrapper=field(key,label,values[key]);
    wrapper.lastChild.setAttribute('list',list.id);
    wrapper.append(list);
    return wrapper;
  }
  if(key==='from'||key==='to')return field(key,label,local(values[key]),'datetime-local');
  return field(key,label,values[key],'text',choices);
}
function filterValues(form,values){
  const next={...values};
  for(const [key,raw] of new FormData(form)){
    const value=raw.trim();
    delete next[key];
    if(key==='search')delete next.target_search;
    if(!value||key==='saved_filter_name')continue;
    if(key==='exclude')next[key]=exclusionValues(value).join(',');
    else if(key==='from'||key==='to')next[key]=local(values[key])===value?values[key]:new Date(value).toISOString();
    else next[key]=value;
  }
  return next;
}
function savedFilters(){
  let items=[];
  const fields=[['exclude','Exclude IPs and CIDRs (comma-separated)'],...requestFields.filter(([key])=>key!=='sort'),
    ...sharedFilterKeys.filter(key=>!['exclude','target_search'].includes(key)&&!requestFields.some(([name])=>name===key))
      .map(key=>[key,filterLabel(key),key==='ack'?[['','Any'],['false','Open'],['true','Acknowledged']]:undefined])];
  const select=node('select',{'aria-label':'Saved filters'});
  const status=node('p',{role:'status',class:'hint'});
  const apply=btn('Apply saved filter',()=>{
    const saved=items.find(item=>item.id===select.value);
    if(saved)applyDashboardFilters(saved.values,saved.id);
  });
  const edit=btn('Edit saved filter',()=>{
    const saved=items.find(item=>item.id===select.value);
    if(saved)open(saved,saved.values);
  });
  function update(id){
    select.replaceChildren(node('option',{value:''},'Saved filters'),...items.map(item=>node('option',{value:item.id},item.name)));
    select.value=id||'';
    select.onchange();
  }
  select.onchange=()=>{apply.disabled=edit.disabled=!select.value;};
  const refresh=async id=>{
    items=await data('saved-filters');
    update(id);
  };
  async function load(){
    try{
      const legacyKeys=Object.keys(views).map(page=>savedFiltersKey+':'+page);
      const legacy=readStorage(localStorage,savedFiltersKey,null)??Object.keys(views).flatMap(page=>
        readStorage(localStorage,savedFiltersKey+':'+page,[]).map(item=>({...item,values:sharedValues(item.values,page)})));
      await refresh(active.preset);
      if(!legacy.length)return;
      const existing=new Set(items.map(item=>item.id));
      let pending=false;
      for(const item of legacy){
        if(existing.has(item.id))continue;
        try{await data('saved-filters',{},'POST',item);}
        catch{pending=true;}
      }
      if(!pending){
        for(const key of [savedFiltersKey,...legacyKeys])localStorage.removeItem(key);
      }
      await refresh(active.preset);
      status.textContent=pending?'Some filters could not be imported. Their browser copies were kept.':'Browser filters imported.';
    }catch(e){status.textContent=e.message;}
  }
  function open(saved,values){
    const name=field('name','Filter name',saved?.name);
    name.querySelector('input').required=true;
    name.querySelector('input').maxLength=80;
    const quick=['search','ip','service','status'];
    const visible=new Set([...quick,...Object.keys(values)]);
    const criteria=node('form',{},div('fields',fields.filter(([key])=>visible.has(key)).map(field=>filterInput(field,values))),
      node('details',{},node('summary',{},'More criteria'),
        div('fields',fields.filter(([key])=>!visible.has(key)).map(field=>filterInput(field,values)))));
    const dialogTitle=saved?'Edit saved filter':'Save filter';
    const feedback=node('p',{role:'status',class:'hint'});
    const dialog=node('dialog',{class:'filter-dialog','aria-label':dialogTitle},node('h2',{},dialogTitle));
    const cancel=btn('Cancel',()=>dialog.close());
    const save=submit(saved?'Save changes':'Save filter');
    const removeButton=saved&&btn('Delete saved filter',()=>{
      if(confirm('Delete the saved filter “'+saved.name+'”?'))commit(true);
    });
    const id=saved?.id||String(Date.now())+'-'+Math.random().toString(36).slice(2);
    const commit=async(remove=false)=>{
      save.disabled=true;
      if(removeButton)removeButton.disabled=true;
      try{
        if(remove){
          await data('saved-filters',{id},'DELETE');
          if(active.preset===id)rememberFilters(active.values);
        }else{
          const filterName=name.querySelector('input').value.trim();
          if(!filterName){feedback.textContent='Enter a filter name.';return;}
          const updated={id,name:filterName,values:filterValues(criteria,values)};
          await data('saved-filters',{},saved?'PUT':'POST',updated);
        }
        await refresh(remove?'':id);
        dialog.close();
        status.textContent=remove?'Saved filter deleted.':'Filter saved.';
      }catch(e){feedback.textContent=e.message;}
      finally{save.disabled=false;if(removeButton)removeButton.disabled=false;}
    };
    criteria.prepend(name);
    name.querySelector('input').name='saved_filter_name';
    criteria.append(div('controls',save,cancel,removeButton),feedback);
    criteria.onsubmit=event=>{event.preventDefault();commit();};
    dialog.append(criteria);
    dialog.addEventListener('close',()=>dialog.remove());
    document.body.append(dialog);
    dialog.showModal();
  }
  update();
  load();
  return div('saved-filters',div('controls',select,apply,edit,btn('Save filter',()=>{
    const context=requestContext();
    if(state.list!=='1'&&view==='visitors')delete context.ip;
    if(state.list!=='1'&&view==='services')delete context.service;
    const values={...active.values,...sharedValues(context,view)};
    open(null,filterDraft?filterDraft(values):values);
  }),Object.keys(active.values).length>0&&btn('Clear dashboard filters',()=>applyDashboardFilters({}))),status);
}
function updateSharedFilterFields(form,values){
  const next={...values};
  for(const key of new FormData(form).keys())delete next[sharedFilterName(key,view)];
  return {...next,...sharedValues(filterValues(form,pick(state,['from','to'])),view)};
}
function filters(fields,extra={},visibleKeys=null){
  const editsCriteria=fields.length>0;
  fields=[['exclude','Exclude IPs and CIDRs (comma-separated)'],...fields];
  const current={...state,search:state.search||state.target_search};
  const inputs=fields.map(spec=>[spec[0],filterInput(spec,current)]);
  const primary=inputs.filter(([key])=>!visibleKeys||visibleKeys.includes(key));
  const advanced=inputs.filter(([key])=>visibleKeys&&!visibleKeys.includes(key));
  const selected=advanced.filter(([key])=>state[key]&&!(key==='sort'&&state[key]==='newest')).length;
  const controls=[div('fields',primary.map(([,input])=>input)),advanced.length>0&&
    node('details',{class:'more-filters'},node('summary',{},'More filters',selected?' ('+selected+' applied)':''),div('fields',advanced.map(([,input])=>input)))];
  const clear=go('Clear',view,{...extra,exclude:null});
  clear.onclick=event=>{
    if(plainClick(event))rememberFilters({});
  };
  const f=node('form',{},controls,div('controls filter-actions',submit('Apply filters'),clear));
  if(editsCriteria)filterDraft=values=>updateSharedFilterFields(f,values);
  f.onsubmit=(event)=>{
    event.preventDefault();
    rememberFilters(updateSharedFilterFields(f,active.values));
    location.assign(url(view,{exclude:null,...filterValues(f,{...requestContext(),...extra})}));
  };
  return f;
}
const requestFields=[['search','Target contains'],['ip','Source IP'],['cidr','CIDR range'],['service','Domain'],['endpoint','Endpoint'],
  ['method','Method'],['status','HTTP status'],['category','Status class',[['','Any'],...Array.from({length:5},(_,i)=>[i+1,(i+1)+'xx'])]],
  ['country','Country code'],['asn','ASN'],['provider','Network provider'],['agent','User agent contains'],['browser','Browser'],['os','Operating system'],
  ['bot','Bot classification',[['','Any'],['Likely bot','Likely bot'],['Browser-like','Browser-like'],['Unknown','Unknown']]],
  ['device','Device',[['','Any'],['Likely phone','Likely phone'],['Likely tablet','Likely tablet'],['Likely desktop','Likely desktop'],['Unknown','Unknown']]],
  ['resource','Resources',[['','All types'],['Static','Likely static'],['Other','Other']]],
  ['severity','Security severity',[['','Any'],[1,'Low'],[2,'Medium'],[3,'High']]],
  ['firewall','Cloudflare IP Access Rules',[['','Any'],['blocked','Block confirmed'],['no_matching_block','No matching block'],['unknown','Status unavailable'],['unconfigured','Unconfigured']]],
  ['internal','Traffic',[['','Any'],['true','Internal'],['false','External']]],['indicator','Security rule'],['watch','Watchlist ID'],['id','Request ID'],
  ['from','From (local time)'],['to','To (local time)'],['sort','Sort by',[['newest','Newest'],['oldest','Oldest'],['size','Largest transfer'],['status','HTTP status']]]];
const exclusionValues=value=>String(value||'').split(',').map(v=>v.trim()).filter(Boolean);
const quickRequestFilters=['search','ip','service','status'];
const filterLabel=key=>({target_search:'Target contains',directory_search:'Search',rule:'Security rule',ack:'Acknowledgement',
  visitor_search:'Visitor search',service_search:'Service search',block_search:'Firewall search',origin:'Block origin',scope:'Cloudflare scope',
  chart_interval:'Chart interval',request_sort:'Request sort',visitor_sort:'Visitor sort',service_sort:'Service sort',block_sort:'Firewall sort'})[key]||
  requestFields.find(([name])=>name===key)?.[1]||labels[key]||key;
function activeFilters(clear={}){
  const context=view==='firewall'?{exclude:state.exclude,search:state.search,ip:state.ip,origin:state.origin}:
    {...requestContext(),...(view==='security'&&!state.id?{rule:state.rule,ack:state.ack}:{}),
      ...(view==='requests'?{id:state.id}:{}),...(view==='visitors'||view==='services'?{directory_search:state.directory_search}:{})};
  for(const key of Object.keys(context))if(!context[key]||clear[key]===context[key])delete context[key];
  if(!Object.keys(context).length)return null;
  const clearAll=go('Clear all',view,{...clear,exclude:null});
  clearAll.onclick=event=>{if(plainClick(event))rememberFilters({});};
  return node('nav',{'aria-label':'Investigation filters',class:'filter-context'},
    Object.entries(context).flatMap(([key,value])=>{
      if(key==='exclude')return exclusionValues(value).map((entry,i,list)=>{
        const exclude=list.filter((_,j)=>j!==i).join(',');
        const chip=link('Exclude · '+entry+' ×',url(view,{...state,offset:null,exclude}),'filter-chip');
        chip.onclick=event=>{
          if(!plainClick(event))return;
          const values={...active.values};
          if(exclude)values.exclude=exclude;
          else delete values.exclude;
          rememberFilters(values);
        };
        return chip;
      });
      const next={...state,offset:null};delete next[key];
      const label=filterLabel(key);
      const date=new Date(value);
      const display=(key==='from'||key==='to')&&!isNaN(date)?dt.format(date):
        key==='ack'?(value==='true'?'Acknowledged':'Open'):key==='severity'?severityName(value):value;
      const chip=link(label+' · '+display+' ×',url(view,next),'filter-chip');
      chip.onclick=event=>{
        if(!plainClick(event))return;
        const values={...active.values};
        for(const [name,criterion] of Object.entries(sharedValues({[key]:value},view))){
          if(criterion===values[name])delete values[name];
        }
        rememberFilters(values);
      };
      return chip;
    }),clearAll);
}
const labels={timeline:'Traffic history',hour:'Hour of day (UTC)',service:'Services',status:'HTTP status',
  country:'Countries',method:'Methods',endpoint:'Endpoints',ip:'Visitors',asn:'ASN',provider:'Network providers',
  device:'Device estimates',bot:'User-agent classification',browser:'Browsers',os:'Operating systems',resource:'Resource types',
  campaign:'Campaign labels',referrer:'Referrer URLs',referrer_host:'Referring websites',campaign_source:'Campaign sources',campaign_medium:'Campaign media',flagged:'Security signals'};
const dimensionValue=(key,value)=>value===''||(key==='asn'&&value==='0')?'_unknown':value;
function dimensionLabel(key,value){
  if(key==='country'&&value){try{return new Intl.DisplayNames([navigator.language],{type:'region'}).of(value);}catch{return value;}}
  if(key==='asn'&&value!=='0')return 'AS'+value;
  if(key==='hour')return value+':00 UTC';
  return dimensionValue(key,value)==='_unknown'?'Unknown':value;
}
const reportContext=r=>({...requestContext(),from:new Date(r.From*1000).toISOString(),to:new Date(r.To*1000).toISOString()});
function drill(r,dimension,value){
  const ctx=reportContext(r);
  if(dimension==='timeline'){
    const start=Number(value);
    ctx.from=new Date(Math.max(start,r.From)*1000).toISOString();
    ctx.to=new Date(Math.min(start+r.Interval-1,r.To)*1000).toISOString();
  }else if(dimension){
    ctx[dimension]=dimensionValue(dimension,value);
  }
  return ctx;
}
function population(r,dimension,group){
  const ctx=drill(r,dimension,group.Key);
  if(dimension==='ip')return url('visitors',ctx);
  if(dimension==='service')return url('services',ctx);
  return url(state.section==='activity'?'requests':'analytics',{...ctx,section:'activity'});
}
function trafficTrend(r){
  if(!r.Groups.timeline?.length)return null;
  const buckets=new Map(r.Groups.timeline.map(g=>[Number(g.Key),g]));
  const rows=[];
  for(let start=Math.floor(r.From/r.Interval)*r.Interval;start<=r.To;start+=r.Interval){
    rows.push(buckets.get(start)||{Key:String(start),Requests:0,Visitors:0,Bytes:0});
  }
  const metrics=[['Requests','Requests'],['Visitors','Unique IPs'],['Bytes','Transferred']];
  const selector=field('trend_metric','Metric','Requests','text',metrics);
  const select=selector.querySelector('select');
  const readout=node('p',{class:'trend-readout'}), output=div('');
  const interval=({900:'15-minute intervals',3600:'Hourly',86400:'Daily',604800:'Weekly'})[r.Interval];
  const tickDate=new Intl.DateTimeFormat(undefined,r.To-r.From<172800?
    {weekday:'short',hour:'numeric',minute:'2-digit'}:{month:'short',day:'numeric'});
  function draw(){
    const metric=select.value,label=select.selectedOptions[0].textContent;
    const format=metric==='Bytes'?bytes:count;
    const peak=Math.max(...rows.map(g=>g[metric]));
    const unit=metric==='Bytes'?(peak>=1048576?1048576:peak>=1024?1024:1):1;
    const roughStep=Math.max(1,peak/(4*unit));
    const order=10**Math.floor(Math.log10(roughStep));
    const step=unit*order*[1,2,5,10].find(v=>v*order>=roughStep);
    const ticks=Math.ceil(Math.max(peak,1)/step);
    const max=ticks*step;
    const x=i=>1000*(i+.5)/rows.length,y=g=>100*(1-g[metric]/max);
    const points=rows.length===1?'0,'+y(rows[0])+' 1000,'+y(rows[0]):rows.map((g,i)=>x(i)+','+y(g)).join(' ');
    const graph=svgNode('svg',{viewBox:'0 0 1000 100',preserveAspectRatio:'none','aria-hidden':'true',class:'trend-graph'});
    graph.append(svgNode('polygon',{points:x(0)+',100 '+points+' '+x(rows.length-1)+',100',class:'trend-fill'}),
      svgNode('polyline',{points,class:'trend-line'}));
    const marker=svgNode('line',{y1:'0',y2:'100',class:'trend-marker',visibility:'hidden'});
    graph.append(marker);
    const unitLabel=metric==='Visitors'?'unique IPs':label.toLowerCase();
    const describe=g=>time(Math.max(r.From,Number(g.Key)))+' · '+format(g[metric])+' '+unitLabel;
    function inspect(i){
      marker.setAttribute('visibility','visible');
      marker.setAttribute('x1',x(i));
      marker.setAttribute('x2',x(i));
      readout.textContent=describe(rows[i]);
    }
    const reset=()=>{
      marker.setAttribute('visibility','hidden');
      readout.textContent=[interval,'Peak '+format(peak)].filter(Boolean).join(' · ');
    };
    const focusPoints=[];
    const hits=node('ul',{class:'trend-hits','aria-label':label+' over time'},rows.map((g,i)=>{
      const point=g.Requests?node('a',{href:population(r,'timeline',g),'aria-label':describe(g),tabindex:focusPoints.length?-1:0}):null;
      if(point){
        point.onfocus=()=>{
          for(const other of focusPoints)other.tabIndex=other===point?0:-1;
          inspect(i);
        };
        point.onblur=reset;
        point.onkeydown=e=>{
          const offset=e.key==='ArrowLeft'?-1:e.key==='ArrowRight'?1:0;
          if(!offset)return;
          e.preventDefault();
          focusPoints[focusPoints.indexOf(point)+offset]?.focus();
        };
        focusPoints.push(point);
      }
      const hit=node('li',{'aria-hidden':point?null:'true'},point);
      hit.onpointerenter=()=>inspect(i);
      return hit;
    }));
    hits.onpointerleave=()=>{if(!hits.contains(document.activeElement))reset();};
    const grid=Array.from({length:ticks+1},(_,i)=>div('trend-gridline',node('span',{},format(step*(ticks-i)))));
    const plot=div('trend-plot',div('trend-grid',grid),graph,hits);
    const dateAt=t=>tickDate.format(new Date(t*1000));
    output.replaceChildren(plot,div('trend-range',node('span',{},dateAt(r.From)),
      node('span',{},dateAt((r.From+r.To)/2)),node('span',{},dateAt(r.To))));
    reset();
  }
  select.onchange=draw;
  draw();
  return node('section',{class:'traffic-trend'},
    div('chart-header',div('',node('h2',{},'Traffic over time'),readout),selector),output);
}
function breakdown(r,key,items){
  if(!items?.length)return null;
  const detail=state.dimension===key;
  const headers=[labels[key],...Object.entries({requests:'Requests',visitors:'Visitors',bytes:'Transferred',flagged:'Flagged requests'}).map(([metric,label])=>
    detail?go(label,'analytics',{...state,metric,offset:null},''):label),...(key==='country'?['Security groups']:[])];
  return panel(labels[key],table(labels[key],headers,items.map(g=>{
    const scoped=drill(r,key,g.Key);
    return [link(dimensionLabel(key,g.Key),population(r,key,g)),go(count(g.Requests),'requests',scoped,''),
      go(count(g.Visitors),'visitors',scoped,''),go(bytes(g.Bytes),'requests',{...scoped,sort:'size'},''),
      g.Flagged?go(count(g.Flagged),'requests',{...scoped,flagged:true},''):'0',
      ...(key==='country'?[g.EventGroups?go(count(g.EventGroups),'security',scoped,''):'0']:[])];
  })),!detail&&go('Full breakdown','analytics',{...reportContext(r),dimension:key}));
}
function svgNode(tag, attributes={}){
  const el=document.createElementNS('http://www.w3.org/2000/svg',tag);
  for(const [name,value] of Object.entries(attributes))el.setAttribute(name,value);
  return el;
}
async function worldMap(r){
  const groups=r.Groups.country;
  if(!groups?.length)return null;
  const available=new Map(groups.map(g=>[g.Key,g]));
  const chart=svgNode('svg',{viewBox:'0 0 720 288',role:'group','aria-label':'Traffic by country',tabindex:'0'});
  const selector=field('map_metric','Color by','Requests','text',[['Requests','Requests'],['Visitors','Unique IPs'],['Bytes','Transferred'],['EventGroups','Security event groups'],['Flagged','Flagged requests']]);
  const select=selector.querySelector('select');
  const detail=node('p',{class:'map-detail'},'Select a country to explore its traffic.');
  const legend=div('map-legend');
  const frame=div('map-frame',chart);
  const zoomIn=btn('Zoom in',()=>zoomBy(2)), zoomOut=btn('Zoom out',()=>zoomBy(.5));
  const reset=btn('Reset map',()=>{x=0;y=0;zoom=1;display();});
  const controls=div('controls',zoomIn,zoomOut,reset);
  let x=0,y=0,zoom=1;
  function display(){
    const w=720/zoom,h=288/zoom;
    x=Math.min(720-w,Math.max(0,x));y=Math.min(288-h,Math.max(0,y));
    chart.setAttribute('viewBox',[x,y,w,h].join(' '));
    frame.dataset.zoomed=String(zoom>1);
    zoomIn.disabled=zoom===8;
    zoomOut.disabled=reset.disabled=zoom===1;
  }
  function zoomBy(scale){
    const next=Math.max(1,Math.min(8,zoom*scale));
    x+=(720/zoom-720/next)/2;y+=(288/zoom-288/next)/2;zoom=next;display();
  }
  const map=node('section',{class:'traffic-map'},div('chart-header',
    div('',node('h2',{},'Traffic by country'),detail),selector),frame,div('map-footer',legend,controls),
    node('p',{class:'hint map-credit'},'Approximate IP geolocation · Natural Earth'));
  try{
    const response=await fetch(base+'world.json');
    if(!response.ok)throw Error('Map data unavailable');
    const features=await response.json(), visible=[];
    for(const [code,,shape] of features){
      const g=available.get(code), shapeEl=svgNode('path',{d:shape,class:'map-country'});
      if(!g){chart.append(shapeEl);continue;}
      const a=svgNode('a',{href:population(r,'country',g)});
      const title=svgNode('title');
      shapeEl.append(title);a.append(shapeEl);chart.append(a);visible.push({g,shapeEl,a,title});
      for(const event of ['focus','pointerenter'])a.addEventListener(event,()=>{detail.textContent=title.textContent;});
    }
    const color=()=>{
      const key=select.value,label=key==='Visitors'?'unique IPs':select.selectedOptions[0].textContent.toLowerCase();
      const format=key==='Bytes'?bytes:count;
      const max=Math.max(0,...visible.map(({g})=>g[key]));
      for(const {g,shapeEl,a,title} of visible){
        shapeEl.dataset.level=g[key]?Math.ceil(g[key]/max*4):0;
        title.textContent=dimensionLabel('country',g.Key)+' · '+format(g[key])+' '+label;
        a.setAttribute('aria-label',title.textContent);
      }
      detail.textContent='Select a country to explore its traffic.';
      const swatch=level=>node('span',{class:'map-swatch','data-level':level,'aria-hidden':'true'});
      legend.replaceChildren(swatch(0),node('span',{},'0'),
        max>0?div('map-ramp',[1,2,3,4].map(swatch)):node('span',{},'No mapped '+label),
        max>0?node('span',{},format(max)):node('span'));
    };
    select.onchange=color;color();
    let drag;
    chart.onpointerdown=e=>{
      if(zoom>1&&e.isPrimary&&e.button===0)drag={id:e.pointerId,x:e.clientX,y:e.clientY,left:x,top:y,moved:false};
    };
    chart.onpointermove=e=>{
      if(drag?.id!==e.pointerId)return;
      const dx=e.clientX-drag.x,dy=e.clientY-drag.y;
      if(!drag.moved&&Math.hypot(dx,dy)<5)return;
      if(!drag.moved)chart.setPointerCapture(e.pointerId);
      drag.moved=true;
      const scale=720/(zoom*chart.clientWidth);
      x=drag.left-dx*scale;y=drag.top-dy*scale;display();
    };
    chart.onpointercancel=()=>{drag=null;};
    chart.onpointerleave=()=>{if(!drag?.moved)drag=null;};
    chart.onclick=e=>{if(drag?.moved&&e.detail){e.preventDefault();drag=null;}};
    chart.onkeydown=e=>{
      const move={ArrowLeft:[-90,0],ArrowRight:[90,0],ArrowUp:[0,-50],ArrowDown:[0,50]}[e.key];
      if(!move||zoom===1)return;
      e.preventDefault();
      x+=move[0]/zoom;y+=move[1]/zoom;display();
    };
    display();
  }catch(e){
    frame.replaceWith(hint('The local map is unavailable. Use the country table to investigate.'));
    selector.remove();controls.remove();detail.remove();legend.remove();
  }
  return map;
}
function analyticsFilters(){
  const advanced=requestFields.filter(([key])=>!['from','to','sort','id'].includes(key));
  return node('details',{},node('summary',{},'Filter traffic'),
    filters([...requestFields.filter(([key])=>key==='from'||key==='to'),...advanced,
      ['interval','Chart interval',[['','Automatic'],['15m','15 minutes'],['1h','Hour'],['1d','Day'],['1w','Week']]]],
      analyticsContext(),['from','to','search','service']));
}
const analyticsContext=()=>({section:state.section,dimension:state.dimension,metric:state.metric});
const dateRange=r=>node('p',{class:'report-period'},'Reporting period ',node('strong',{},time(r.From)+' – '+time(r.To)));
function bandwidthCoverage(r){return r.Totals.UnknownSize>0&&hint('Transfer totals sum recorded bytes. '+count(r.Totals.UnknownSize)+' requests have an unavailable or ambiguous length.');}
function reportStats(r){
  const ctx=reportContext(r), t=r.Totals;
  const elapsed=Math.max(1,Math.min(r.To,Math.floor(Date.now()/1000))-r.From+1);
  const stat=(value,page,extra={})=>go(value,page,{...ctx,...extra},'');
  return cards({'Requests':stat(count(t.Requests),'requests'),'Unique IPs':stat(count(t.Visitors),'visitors'),
    'Recently observed IPs':t.Active?stat(count(t.Active),'visitors',{from:new Date(Math.max(r.From,Math.floor(Date.now()/1000)-r.ActiveMinutes*60)*1000).toISOString()}):'0',
    'Transferred':stat(bytes(t.Bytes),'requests',{sort:'size'}),'Average requests / sec':stat(new Intl.NumberFormat(undefined,{maximumSignificantDigits:3}).format(t.Requests/elapsed),'requests')});
}
async function overview(){
  const health=data('health').catch(()=>null), firewallHealth=data('firewall/health').catch(()=>null);
  const r=await data('analytics',state);
  const ctx=reportContext(r);
  const securitySlot=div('',panel('Recent security indicators',hint('Loading indicators…')));
  const firewallSlot=div('',panel('Cloudflare firewall',hint('Loading firewall status…')));
  const mapSlot=div('');
  const ingestionSlot=div('');
  const comparison=r.Previous?'Previous equal period · '+count(r.Previous.Requests)+' requests · '+bytes(r.Previous.Bytes)+
    ' transferred. Request change '+n.format(r.Totals.Requests-r.Previous.Requests)+' · transfer change '+(r.Totals.Bytes<r.Previous.Bytes?'−':'+')+bytes(Math.abs(r.Totals.Bytes-r.Previous.Bytes))+'.':'';
  mount(heading('Traffic overview','Retained Nginx Proxy Manager traffic. Visitors are distinct recorded IP addresses.',
    go('Live Activity','live',requestContext()),go('Explore requests','requests',ctx,'button primary')),
    dateRange(r),activeFilters(analyticsContext()),analyticsFilters(),reportStats(r),
    bandwidthCoverage(r),comparison&&hint(comparison),hint('Recently observed IPs used the last '+r.ActiveMinutes+' minutes. This is an activity estimate.'),
    r.Totals.Requests===0&&panel('Traffic history',hint('No retained requests in this period. Choose another date range or check ingestion in Settings.')),
    trafficTrend(r),
    div('monitor-grid',securitySlot,firewallSlot),
    div('columns',breakdown(r,'service',r.Groups.service),breakdown(r,'status',r.Groups.status)),
    mapSlot,breakdown(r,'country',r.Groups.country),ingestionSlot);
  await Promise.all([
    data('events',{...ctx,limit:8}).catch(()=>null).then(security=>securitySlot.replaceChildren(
      panel('Recent security indicators',security?.items.length?events(security.items):hint(security?'No security indicators in this period.':'Security indicators are unavailable.'),
        go('Open Security','security',ctx)))),
    firewallHealth.then(firewall=>firewallSlot.replaceChildren(panel('Cloudflare firewall',
      firewall?.Health?.length?table('Managed scopes',['Scope','Last verified','Status'],firewall.Health.map(h=>
        [go(scopeLabel(h.Scope),'firewall',{scope:h.Scope.ID},''),time(h.Checked),h.Error||'Healthy'])):hint(firewall?'No managed scopes configured.':'Cloudflare health is unavailable.'),
      div('controls',go('Open Firewall','firewall',{}),firewall?.SecurityActivity&&go('Upstream security activity','firewall',{tab:'activity'}))))),
    worldMap(r).then(map=>{if(map)mapSlot.replaceChildren(map);}),
    health.then(h=>ingestionSlot.replaceChildren(panel('Log processing',
      h?facts({'Indexed since restart':count(h.Indexed),'Malformed since restart':count(h.Malformed),'Log sources':count(h.Files),'Read since restart':bytes(h.ReadBytes)}):
        hint('Ingestion health is unavailable.'),link('Ingestion health',url('settings')+'#health','button'))))
  ]);
}
async function analytics(){
  const section=state.section||'traffic';
  const r=await data('analytics',{...state,section}), ctx=reportContext(r);
  const observations=section==='activity'?data('events',{...ctx,limit:8}).catch(()=>null):null;
  const evidenceSlot=div(''), mapSlot=div('');
  const groups=Object.entries(r.Groups).filter(([key,items])=>key!=='timeline'&&items.length);
  mount(heading(state.dimension?labels[state.dimension]:'Analytics','Explore retained Nginx requests and their supporting evidence.',
    go('Matching requests','requests',ctx,'button primary')),
    subnav('Analytics views',[['traffic','Traffic'],['audience','Audience'],['acquisition','Acquisition'],['activity','Investigation']]
      .map(([key,label])=>[key,label,url('analytics',{...ctx,section:key})]),section),
    dateRange(r),activeFilters(analyticsContext()),
    analyticsFilters(),reportStats(r),
    section==='activity'&&div('controls',go('Visitors','visitors',ctx),go('Services','services',ctx),go('Security evidence','security',ctx),go('Blocked visitors','visitors',{...ctx,firewall:'blocked'}),go('Firewall','firewall',{})),
    trafficTrend(r),
    mapSlot,evidenceSlot,
    bandwidthCoverage(r),div('columns',groups.map(([key,items])=>breakdown(r,key,items))),state.dimension&&state.dimension!=='timeline'&&page(r.More),
    !groups.length&&!r.Groups.timeline?.length&&panel('No observations',hint(section==='acquisition'?
      'Referrer origins are opt-in. Campaign labels require an allowlisted utm_campaign parameter. Only observations collected after enabling capture are shown. Add exact public referrer URLs in Settings to report their paths.':
      'No retained requests match this investigation.')),
    section==='traffic'&&hint('Response times are unavailable in the supported NPM access log format.'));
  if(section==='audience'&&!state.dimension){
    const map=await worldMap(r);
    if(map)mapSlot.replaceChildren(map);
  }
  if(observations){
    const result=await observations;
    if(result?.items.length)evidenceSlot.replaceChildren(panel('Security evidence in this selection',events(result.items),go('All security evidence','security',ctx)));
  }
}

async function requests(){
  const result=await data('requests',state),{offset,...exportFilters}=state;
  mount(heading('Requests','Search retained individual HTTP requests.',
    go('Investigate this selection','analytics',{...requestContext(),section:'activity'}),link('Export CSV',api+'export?'+query(exportFilters),'button')),
    activeFilters(),panel('Request filters',filters(requestFields,{},quickRequestFilters)),
    requestTable(result.items),page(result.more),hint('CSV exports include up to 10,000 rows.'));
}
async function live(){
  const h=await data('health'), status=node('span',{class:'state',role:'status'},'Connecting'), feed=div('','Loading requests…');
  let active=true,visible=true,source,timer,loading=false,queued=false;
  const ms=Number(state.interval||0);
  const refresh=async()=>{
    if(!active||!visible)return;
    if(loading){queued=true;return;}
    loading=true;
    try{
      const {interval,...args}=state;
      const result=await data('recent',{...args,limit:h.LiveSize});
      if(active&&visible){
        if(!feed.querySelector('details[open]')&&!feed.contains(document.activeElement))feed.replaceChildren(requestTable(result.items));
        if(ms)status.textContent='Refreshing';
        else if(source?.readyState===EventSource.OPEN)status.textContent='Live';
      }
    }catch(e){if(active&&visible)status.textContent='Refresh failed. Retrying…';}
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
  mount(heading('Live Activity','Most recent '+h.LiveSize+' matching requests.',status,pause,mode),
    activeFilters({interval:state.interval}),panel('Feed filters',filters(requestFields,{interval:state.interval},quickRequestFilters)),feed);
  addEventListener('pagehide',()=>{visible=false;stop();});
  addEventListener('pageshow',event=>{if(event.persisted){visible=true;if(active)start();}});
  start();
}
async function directory(kind){
  const isIP=kind==='visitors',key=isIP?'ip':'service',value=state.list==='1'?null:state[key];
  if(!value){
    const results=await data(kind,state);
    mount(heading(views[kind],isIP?'Investigate the source IP recorded by NPM.':'Investigate domains and virtual hosts.'),
      activeFilters(),panel('Search',filters([['directory_search',isIP?'IP address':'Domain'],['sort','Sort by',[['size','Request volume'],['newest','Last activity'],['oldest','Name']]]],{list:state.list})),
      table(views[kind],[isIP?'Visitor':'Domain','Requests','History'],results.items.map(g=>[isIP?visitorCell(g.Key):service(g.Key),count(g.Count),go('Requests','requests',{...requestContext(),[key]:g.Key})])),page(results.more));
    return;
  }
  const charts={statuses:['HTTP responses',k=>req(k,{status:k})],timeline:['Requests by hour',k=>hour(k,{...requestContext(),[key]:value})],services:['Services',service],
    visitors:['Visitors',visitor],endpoints:['Endpoints',k=>req(k,{endpoint:k})],browsers:['Browsers',k=>req(k,{browser:k})],
    systems:['Operating systems',k=>req(k,{os:k})],agents:['User agents',k=>req(k,{agent:k})]};
  const groups=isIP?['services','endpoints','browsers','systems','agents']:['visitors','endpoints'];
  if(groups.includes(state.group)){
    const result=await data(isIP?'visitor-breakdown':'service-breakdown',{...requestContext(),[key]:value,group:state.group,offset:state.offset});
    const [label,display]=charts[state.group];
    mount(link('‹ '+value,url(kind,{...requestContext(),[key]:value}),'back-link'),heading(label,'Retained activity for '+value+'.'),
      activeFilters({[key]:value,group:state.group}),filters([],{[key]:value,group:state.group}),
      table(label,[label,'Requests'],result.items.map(g=>[display(g.Key),count(g.Count)])),page(result.more));
    return;
  }
  const [p,recent]=await Promise.all([data(isIP?'visitor':'service',{...requestContext(),[key]:value}),data('requests',{...requestContext(),[key]:value,limit:12})]);
  mount(link('‹ '+views[kind],url(kind,navigationFilters(kind)),'back-link'),
    heading(p.Key,isIP?'NAT, proxies, and VPNs can share an address.':'Traffic observed for this virtual host.',
      go('All requests','requests',{...requestContext(),[key]:value},'button primary'),go(count(p.WatchlistMatches)+' watchlist matches','watchlist',{...requestContext(),[key]:value,matches:true})),
    cards({'Requests':count(p.Requests),'Successful / redirected':count(p.Success),'Failed':count(p.Failed),'Transferred':bytes(p.Bytes),
      [isIP?'Unique services':'Unique visitors']:count(isIP?p.Services:p.Visitors),[isIP?'Unique endpoints':'Recently seen visitors']:count(isIP?p.Endpoints:p.Active)}),
    activeFilters({[key]:value}),node('details',{},node('summary',{},'IP exclusions'),filters([],{[key]:value})),isIP&&firewallContext(value,true),
    isIP&&div('controls',go('Preview automation','firewall',{tab:'automation',preview:value})),
    !isIP&&div('controls',go('Service analytics','analytics',{...requestContext(),section:'activity'}),
      go('Observed visitors with Cloudflare blocks','visitors',{...requestContext(),firewall:'blocked'})),
    panel('Activity',facts({'First seen':time(p.First),'Last seen':time(p.Last),
      'Traffic':[req(count(p.Internal)+' internal',{internal:true}),' / ',req(count(p.Requests-p.Internal)+' external',{internal:false})],
      ...(isIP?{'Approximate geography':p.Location?.Country?req([p.Location.City,p.Location.Country].filter(Boolean).join(', '),{country:p.Location.Country}):'Unknown',
        'Browser':p.Location?.Browser?req(p.Location.Browser,{browser:p.Location.Browser}):'Unknown',
        'Operating system':p.Location?.OS?req(p.Location.OS,{os:p.Location.OS}):'Unknown',
        'Network':p.Location?.ASN?req('AS'+p.Location.ASN+' '+p.Location.Provider,{asn:p.Location.ASN}):'Unknown'}:{'Recent visitors':'Estimate based on observed requests in the active window.'})})),
    div('columns',Object.entries(p.Groups).map(([k,items])=>{
      const graph=chart(charts[k][0],k==='timeline'?[...items].reverse():items,charts[k][1]);
      if(groups.includes(k)&&items.length)graph.append(link('View all '+charts[k][0].toLowerCase(),url(kind,{...requestContext(),[key]:value,group:k})));
      return graph;
    })),
    panel('Security indicators',events(p.Events),go('Open Security','security',{...requestContext(),[key]:value})),
    panel('Recent requests',requestTable(recent.items),req('Client errors',{category:4}),' · ',req('Server errors',{category:5})));
}


async function security(){
  if(state.id){
    const e=await data('event',{id:state.id,exclude:state.exclude}), evidence=await data('requests',{id:e.Evidence,exclude:state.exclude,limit:1}), status=node('p',{role:'status'});
    const eventState=node('span',{class:'state'},e.Acknowledged?'Acknowledged':'Open');
    const ack=btn(e.Acknowledged?'Reopen':'Acknowledge',async()=>{
      ack.disabled=true;
      try{
        await data('ack',{},'POST',{ID:e.ID,Acknowledged:!e.Acknowledged});
        e.Acknowledged=!e.Acknowledged;
        ack.textContent=e.Acknowledged?'Reopen':'Acknowledge';
        eventState.textContent=e.Acknowledged?'Acknowledged':'Open';
        status.textContent=e.Acknowledged?'Indicator acknowledged.':'Indicator reopened.';
      }
      catch(err){status.textContent=err.message;}finally{ack.disabled=false;}
    });
    mount(link('‹ Security',url('security',securityContext()),'back-link'),heading(e.Rule,e.Explanation,eventState,ack),status,
      panel('Observation',facts({'Visitor':visitor(e.IP),'Service':service(e.Service),'Severity':severityBadge(e.Severity),
        'Detected':time(e.DetectedAt),'First seen':time(e.First),'Last seen':time(e.Last),'Occurrences':count(e.Occurrences)})),
      panel('Supporting request',requestTable(evidence.items),go('Related requests','requests',{...requestContext(),ip:e.IP,service:e.Service,indicator:e.Rule}),
        hint('Security signals are potential indicators. Older evidence may expire under retention.')),
      firewallContext(e.IP,true));
    return;
  }
  const result=await data('events',state);
  mount(heading('Security','Potential indicators grouped by source, service, and rule.'),
    activeFilters(),panel('Event filters',filters([['ip','Source IP'],['service','Service'],['rule','Rule'],['severity','Severity',[['','Any'],[1,'Low'],[2,'Medium'],[3,'High']]],
      ['ack','Acknowledgement',[['','Any'],['false','Open'],['true','Acknowledged']]]])),events(result.items),page(result.more));
}
function bind(form,action,message){
  const status=node('p',{role:'status',class:'hint'});form.append(status);
  form.onsubmit=async(e)=>{
    e.preventDefault();const button=form.querySelector('button[type=submit]');
    const hadFocus=form.contains(document.activeElement);
    button.disabled=true;
    try{await action(new FormData(form),hadFocus);status.textContent=message;}catch(err){status.textContent=err.message;}finally{button.disabled=false;}
  };
}
async function watchlist(){
  if(state.watch||state.matches){
    const {matches,...args}=state,result=await data('matches',args);
    mount(link('‹ Watchlist',url('watchlist')),heading('Watchlist matches','Requests matched during ingestion.'),activeFilters(),filters([],{watch:state.watch,matches:state.matches}),requestTable(result.items),page(result.more));return;
  }
  const entries=await data('watchlist'),current=entries.find(w=>w.ID===Number(state.edit)),status=node('p',{role:'status'});
  const f=node('form',{},div('fields',
    field('Kind','Match type',current?.Kind||'ip','text',[['ip','IP address'],['cidr','CIDR range'],['service','Domain pattern'],['path','URL path pattern'],['agent','User agent pattern']]),
    field('Pattern','Address or pattern',current?.Pattern),field('Label','Label',current?.Label),field('Notes','Notes',current?.Notes),
    field('Notify','Eligible for webhook',current?.Notify,'checkbox')),div('controls',submit(current?'Save entry':'Add entry'),current&&go('Cancel','watchlist',{})));
  bind(f,async(v)=>{await data('watchlist',{},'POST',{...Object.fromEntries(v),ID:current?.ID||0,Notify:v.has('Notify')});location.assign(url('watchlist'));},'Saved.');
  const patternHelp=hint('');
  const examples={ip:'Enter one IP address, such as 192.0.2.15.',cidr:'Enter a network, such as 192.0.2.0/24.',service:'Example domain pattern: *.example.com',path:'Example URL path: /admin/*',agent:'Example user agent: *scanner*'};
  f.elements.Kind.onchange=()=>{patternHelp.textContent=examples[f.elements.Kind.value];};
  f.elements.Kind.onchange();
  f.firstChild.after(patternHelp);
  mount(heading('Watchlist','Track selected traffic as requests are indexed.',go('View all matches','watchlist',{...viewFilters('watchlist',active.values),matches:true})),
    panel(current?'Edit watch':'Add a watch',hint('Patterns support * for any span and ? for one character.'),f),status,
    table('Watchlist entries',['Type','Pattern','Label','Notes','Webhook','Actions'],entries.map(w=>[w.Kind,w.Pattern,w.Label||'—',w.Notes||'—',w.Notify?'Eligible':'Off',
    div('controls',go('Matches','watchlist',{...viewFilters('watchlist',active.values),watch:w.ID}),go('Edit','watchlist',{edit:w.ID}),btn('Remove',async()=>{
        if(!confirm('Remove this watch and its match associations?'))return;
        try{await data('watchlist',{id:w.ID},'DELETE');location.assign(url('watchlist'));}catch(e){status.textContent=e.message;}
      }))])));
}
const settingGroups={'Storage and activity':[['RetentionDays','Retention days'],['DatabaseMiB','Database budget (MiB)'],['LiveSize','Live feed rows'],['ActiveMinutes','Active window (minutes)']],
  'Security thresholds':[['WindowSeconds','Window seconds'],['CooldownSeconds','Cooldown seconds'],['Unauthorized','Repeated 401'],['Forbidden','Repeated 403'],['Missing','Excessive 404'],
    ['BruteForce','Brute-force indicator'],['Scan','Scanning indicator'],['Rate','Request rate'],['Endpoints','Unique endpoints'],['Services','Unique services']]};
const scopes=['analytics','webhooks:read','summary','health','requests','live','export','visitors','services','security','watchlist','firewall:read','firewall:write'];
const webhookEvents={
  security:'Security events',watchlist:'Watchlist matches','firewall.blocked':'IP blocked','firewall.unblocked':'IP unblocked',
  'firewall.expired':'Block expired','firewall.automation_triggered':'Automated blocking triggered','firewall.dry_run':'Automation dry-run match',
  'firewall.sync_failed':'Firewall synchronization failed','firewall.reputation_threshold':'Reputation threshold exceeded'
};
function webhookForm(current=null){
  const fields=Object.entries(webhookEvents).map(([key,label])=>field('event.'+key,label,current?.Events?.includes(key)??['security','watchlist'].includes(key),'checkbox'));
  const form=node('form',{},div('fields',
    field('Name','Destination name',current?.Name),field('URL',current?'Replace URL (optional)':'Destination URL','','password'),
    field('Severity','Minimum security severity',current?.Severity??2,'text',[[1,'Low'],[2,'Medium'],[3,'High']]),
    field('Attempts','Maximum attempts',current?.Attempts??3,'number'),
    field('BackoffSeconds','Initial retry delay (seconds)',current?.BackoffSeconds??5,'number'),
    field('Enabled','Enabled',current?.Enabled??true,'checkbox')),
    node('fieldset',{},node('legend',{},'Private network approval'),div('fields',
      field('ApprovedHost','Approved hostname or IP',current?.ApprovedHost==='*legacy*'?'':current?.ApprovedHost),
      field('PrivateCIDR','Restrict to private CIDR (optional)',current?.PrivateCIDR),
      field('AllowHTTP','Allow HTTP for this private destination',current?.AllowHTTP,'checkbox'))),
    node('fieldset',{},node('legend',{},'Authentication'),div('fields',
      node('label',{},'Replace custom headers (one Name: value per line)',node('textarea',{name:'Headers',rows:2,autocomplete:'off',placeholder:'Authorization: Bearer …'})),
      field('Signing','Replace signing secret','','password'),
      current?.HeadersSet&&field('ClearHeaders','Remove stored headers',false,'checkbox'),
      current?.Signed&&field('ClearSigning','Remove signing secret',false,'checkbox'))),
    node('fieldset',{},node('legend',{},'Notify on'),div('fields',fields)),
    submit(current?'Save destination':'Add destination'));
  bind(form,async(v)=>{
    let headers;
    if(v.get('Headers').trim()){
      headers={};
      for(const line of v.get('Headers').trim().split(/\r?\n/)){
        const delimiter=line.indexOf(':');
        if(delimiter<1)throw Error('Enter one header per line using Name: value.');
        Object.defineProperty(headers,line.slice(0,delimiter).trim(),{value:line.slice(delimiter+1).trim(),enumerable:true,configurable:true});
      }
    }
    await data('webhooks/destinations',{},'POST',{ID:current?.ID,Name:v.get('Name'),URL:v.get('URL'),Headers:headers,Signing:v.get('Signing'),
      Enabled:v.has('Enabled'),Severity:Number(v.get('Severity')),Attempts:Number(v.get('Attempts')),BackoffSeconds:Number(v.get('BackoffSeconds')),
      Events:Object.keys(webhookEvents).filter(k=>v.has('event.'+k)),ClearHeaders:v.has('ClearHeaders'),ClearSigning:v.has('ClearSigning'),
      ApprovedHost:v.get('ApprovedHost'),PrivateCIDR:v.get('PrivateCIDR'),AllowHTTP:v.has('AllowHTTP')});
    await updateWebhooks();
  },'Destination saved.');
  return form;
}
const webhookRoot=div('','Loading webhook configuration…');
async function updateWebhooks(){
  try{
    const args={destination:state.destination,state:state.delivery_state,offset:state.delivery_offset,limit:25};
    const [health,history]=await Promise.all([data('webhooks/health'),data('webhooks/deliveries',args)]);
    const {destinations,limits}=health;
    const notice=node('p',{role:'status'}), names=new Map(destinations.map(d=>[d.ID,d.Name]));
    function action(label,route,id,method='POST',confirmText=''){
      const control=btn(label,async()=>{
        if(confirmText&&!confirm(confirmText))return;
        control.disabled=true;
        try{await data(route,{id},method);await updateWebhooks();
          const updated=webhookRoot.querySelector('[data-webhook-notice]');
          if(updated)updated.textContent=label==='Send test'?'Test queued. Refresh history to see its result.':label==='Retry'?'Delivery requeued.':'Destination deleted.';
        }catch(e){notice.textContent=e.message;}finally{control.disabled=false;}
      });
      return control;
    }
    notice.setAttribute('data-webhook-notice','');
    const queue=node('form',{},div('fields',field('Concurrency','Concurrent deliveries',limits.Concurrency,'number'),
      field('RetentionDays','Delivery retention (days)',limits.RetentionDays,'number'),field('Capacity','Maximum queued deliveries',limits.Capacity,'number')),submit('Save queue settings'));
    bind(queue,async(v)=>{await data('webhooks/limits',{},'POST',Object.fromEntries([...v].map(([k,value])=>[k,Number(value)])));},'Queue settings saved.');
    const filter=node('form',{},div('fields',field('destination','Filter by destination',args.destination,'text',[['','All destinations'],...destinations.map(d=>[d.ID,d.Name])]),
      field('delivery_state','Delivery state',args.state,'text',[['','All states'],...['queued','delivered','failed','cancelled'].map(k=>[k,k])])),submit('Filter history'));
    filter.onsubmit=e=>{e.preventDefault();location.assign(url('settings',{...Object.fromEntries(new FormData(filter))})+'#webhooks');};
    const pagination=Number(state.delivery_offset||0);
    const deliveryPage=(label,offset)=>link(label,url('settings',{...state,delivery_offset:offset})+'#webhooks','button');
    webhookRoot.replaceChildren(panel('Webhooks',hint('Each destination selects its own events. HTTP is available for explicitly approved private hosts.'),
      !health.ready&&hint('The encryption key is unavailable. Restore webhook.key from the application backup.'),
      notice,cards({'Queued':health.queued,'Failed':health.failed,'Destinations':destinations.length}),
      destinations.map(d=>node('details',{},node('summary',{},d.Name+' · '+(!d.Enabled?'Disabled':d.LastFailure>=d.LastSuccess&&d.LastFailure?'Delivery issue':d.LastSuccess?'Healthy':'Awaiting delivery')),
        facts({'Destination':d.Origin,'Last successful delivery':time(d.LastSuccess),'Last failed attempt':time(d.LastFailure),'Credentials':d.HeadersSet?'Stored':'None','Signing':d.Signed?'Enabled':'Off'}),
        div('controls',action('Send test','webhooks/test',d.ID),action('Delete','webhooks/destinations',d.ID,'DELETE','Delete this destination and its queued deliveries and history?')),
        webhookForm(d))),
      node('details',{},node('summary',{},'Add webhook destination'),webhookForm()),
      node('details',{},node('summary',{},'Queue settings'),queue),
      node('details',{},node('summary',{},'Configuration audit log'),btn('Load audit log',async(e)=>{
        try{
          const entries=await data('webhooks/audit');
          webhookRoot.querySelector('[data-audit]').replaceChildren(table('Webhook audit',['Time','Administrator','Action','Destination'],entries.map(a=>[time(a.Time),a.Actor,a.Action,a.Name||a.Destination||'—'])));
        }catch(err){notice.textContent=err.message;}
      }),node('div',{'data-audit':''})),
      node('h3',{},'Delivery history'),filter,btn('Refresh history',updateWebhooks),
      table('Webhook deliveries',['Updated','Destination','Event','Event ID','State','Attempts','Result','Actions'],history.items.map(d=>[
        time(d.Updated),names.get(d.Destination)||d.Destination,webhookEvents[d.Kind]||d.Kind,d.EventID,d.State,d.Attempts,d.Result||'—',
        d.State==='failed'?action('Retry','webhooks/retry',d.ID):'—'])),
      div('controls',pagination>0&&deliveryPage('Previous deliveries',Math.max(0,pagination-25)),history.more&&deliveryPage('Next deliveries',pagination+25))));
  }catch(e){webhookRoot.replaceChildren(panel('Webhooks',node('p',{class:'error',role:'alert'},e.message),btn('Retry',updateWebhooks)));}
}
webhookRoot.id='webhooks';

async function settingsView(){
  const [cfg,h,tokens]=await Promise.all([data('settings'),data('health'),data('tokens')]);
  const f=node('form',{},Object.entries(settingGroups).map(([title,fields])=>node('fieldset',{},node('legend',{},title),div('fields',fields.map(([k,label])=>field(k,label,cfg[k],'number'))))),
    node('fieldset',{},node('legend',{},'Network and data collection'),div('fields',
      field('InternalCIDRs','Internal CIDRs, comma-separated',cfg.InternalCIDRs.join(', ')),field('QueryKeys','Query keys to retain (comma-separated)',cfg.QueryKeys.join(', ')),
      field('ReferrerAnalytics','Collect referrer origins',cfg.ReferrerAnalytics,'checkbox'),
      field('ReferrerURLs','Exact public referrer URLs (comma-separated)',cfg.ReferrerURLs.join(', ')))),
    hint('A zero threshold disables that rule. Query values are discarded by default. Add utm_campaign only if your campaign labels are safe to retain.'),
    div('controls',submit('Save settings')));
  bind(f,async(values)=>{
    const result={...cfg,ReferrerAnalytics:values.has('ReferrerAnalytics')};
    for(const [k,v] of values){
      if(Array.isArray(cfg[k]))result[k]=v.split(',').map(x=>x.trim()).filter(Boolean);
      else if(typeof cfg[k]==='number')result[k]=Number(v);
    }
    await data('settings',{},'POST',result);
  },'Settings saved.');
  const tokenOut=node('output',{class:'num'}), tokenStatus=node('p',{role:'status'});
  const token=node('form',{},div('fields',field('Label','Credential label'),scopes.map(s=>field(s,s,false,'checkbox'))),submit('Create credential'));
  bind(token,async(v)=>{const result=await data('tokens',{},'POST',{Label:v.get('Label'),Scopes:scopes.filter(s=>v.has(s))});tokenOut.textContent=result.token;},'Copy the credential now. Reload to refresh the list.');
  const sections=[['health','Health'],['runtime','Runtime settings'],['webhooks','Webhooks'],['cloudflare','Cloudflare'],['credentials','API credentials']];
  const settingPanel=(id,...items)=>{const area=panel(...items);area.id=id;return area;};
  const firewall=cloudflareSettings();
  firewall.id='cloudflare';
  const examples={InternalCIDRs:'e.g. 192.168.0.0/16',QueryKeys:'e.g. utm_campaign, utm_source',ReferrerURLs:'e.g. https://example.org/news'};
  for(const [key,example] of Object.entries(examples))f.elements[key].placeholder=example;
  const sectionNav=subnav('Settings sections',sections.map(([key,label])=>[key,label,'#'+key]));
  sectionNav.classList.add('settings-nav');
  mount(heading('Settings','Manage the request index and integration access.'),sectionNav,
    cards({'Database size':bytes(h.DatabaseBytes),'Log files':h.Files,'Indexed since restart':h.Indexed,'Parsing errors':h.Malformed}),
    settingPanel('health','Health and deployment',facts({Version:h.Version,'Request indexing':h.IngestionEnabled?'NPM proxy access logs':'Disabled for this legacy log format',
      'Archive import':h.Archives?'Enabled':'Disabled','Last scan':time(h.LastScan),'Last indexed':time(h.LastProgress),'Read since restart':bytes(h.ReadBytes),
      'Ingestion errors':h.IngestionErrors,'Storage pressure':h.StoragePressure?'Paused for storage maintenance':'Within budget','Go heap':bytes(h.GoHeapBytes),
      'Notification queue drops':h.DroppedNotifications,'Webhook destination':h.WebhookConfigured?'Configured':'Unset',
      'Authentication':h.AuthenticationEnabled?'Enabled':'Disabled by deployment','Visitor IP':'NPM records the Client field. Configure trusted proxies in NPM.'})),
    settingPanel('runtime','Runtime settings',f),webhookRoot,firewall,settingPanel('credentials','API credentials',hint('Choose only the scopes the integration needs. Firewall write can change blocks and trusted addresses.'),token,tokenOut,tokenStatus,
      table('API credentials',['Label','Scopes','Created','Action'],tokens.map(t=>[t.Label,t.Scopes.join(', '),time(t.Created),btn('Revoke',async()=>{
        if(!confirm('Revoke this API credential?'))return;
        try{await data('tokens',{id:t.ID},'DELETE');location.reload();}catch(e){tokenStatus.textContent=e.message;}
      })]))));
  const target=document.getElementById(location.hash.slice(1));
  if(target!==webhookRoot)target?.scrollIntoView();
  await updateWebhooks();
  if(target===webhookRoot)target.scrollIntoView();
}
const firewallStates={excluded:'This visitor is excluded by the current filters.',blocked:'Cloudflare block confirmed',no_matching_block:'No matching Cloudflare IP Access Rule',unknown:'Cloudflare status unavailable',unconfigured:'Cloudflare is not configured'};
const scopeLabel=s=>(s.Kind==='zones'?'Zone · ':'Account · ')+(s.Name||s.ID);
const scopeFields=scopes=>scopes.map(s=>[s.Kind+'/'+s.ID,scopeLabel(s)]);
const selectedScope=value=>{const [Kind,Scope]=String(value||'').split('/');return {Kind,Scope:Scope||''};};
const blockDurations=[[0,'Permanent'],[3600,'1 hour'],[86400,'24 hours'],[604800,'7 days'],[2592000,'30 days'],['custom','Custom']];
function blockOptions(config){
  const scopes=config.Scopes||[];
  const scope=scopes.length>1?field('Scope','Cloudflare scope',config.DefaultBlockScope,'text',
    [...(config.DefaultBlockScope?[]:[['','Choose a scope']]),...scopeFields(scopes)]):null;
  const duration=field('Duration','Duration',0,'text',blockDurations);
  const minutes=field('Minutes','Custom duration in minutes','','number');
  const custom=minutes.querySelector('input');
  custom.min=1;custom.max=525600;
  function toggle(){
    minutes.hidden=duration.querySelector('select').value!=='custom';
    custom.required=!minutes.hidden;
  }
  duration.querySelector('select').onchange=toggle;toggle();
  return node('details',{class:'block-options'},node('summary',{},'Block options'),
    div('fields',scope,duration,minutes,field('Reason','Reason (optional)')));
}
function firewallForm(config,ip='',refresh=null,fixedTarget=false){
  const button=submit('Block');
  if(fixedTarget)button.setAttribute('aria-label','Block '+ip);
  const options=blockOptions(config);
  const target=field('Target','IP or CIDR',ip);
  target.querySelector('input').required=true;
  const f=node('form',{class:'block-form'},!fixedTarget&&target,div('block-tools',button,options));
  const defaultScope=config.Scopes?.find(scope=>scope.Kind+'/'+scope.ID===config.DefaultBlockScope);
  button.title=defaultScope?'Default: permanent block in '+scopeLabel(defaultScope):'Choose a Cloudflare scope in Block options';
  if(refresh)f.append(hint(button.title));
  bind(f,async (values,hadFocus)=>{
    const chosen=values.get('Scope')??config.DefaultBlockScope;
    if(!chosen){
      options.open=true;
      f.elements.Scope?.focus();
      throw Error('Choose a managed scope for this block.');
    }
    const Target=fixedTarget?ip:values.get('Target').trim();
    const Duration=values.get('Duration')==='custom'?Number(values.get('Minutes'))*60:Number(values.get('Duration'));
    await data('firewall/blocks',{},'POST',{...selectedScope(chosen),Target,Duration,Reason:values.get('Reason').trim()});
    showBlockedRows(Target,hadFocus?f.closest('[data-block-ip]'):null);
    if(refresh)await refresh(Target);
  },'Cloudflare block accepted.');
  return f;
}
const pendingVisitors=new Set();
let loadingVisitors=false;
function blockedBadge(){return node('span',{class:'block-badge',role:'status',tabindex:'-1'},'Blocked');}
function showBlockedRows(ip,focusedSlot){
  for(const slot of document.querySelectorAll('[data-block-ip="'+CSS.escape(ip)+'"]')){
    const restoreFocus=slot===focusedSlot&&(document.activeElement===document.body||slot.contains(document.activeElement));
    const badge=blockedBadge();
    slot.replaceChildren(badge);
    if(restoreFocus)badge.focus();
  }
}
async function loadVisitorBlocks(){
  loadingVisitors=true;
  while(pendingVisitors.size){
    const slots=[...pendingVisitors].filter(slot=>slot.isConnected);
    pendingVisitors.clear();
    const groups=new Map();
    for(const slot of slots){
      const ip=slot.dataset.blockIp;
      if(!groups.has(ip))groups.set(ip,[]);
      groups.get(ip).push(slot);
    }
    const ips=[...groups.keys()];
    for(let start=0;start<ips.length;start+=100){
      const batch=ips.slice(start,start+100);
      const result=await data('firewall/status',{ips:batch.join(','),exclude:state.exclude}).catch(()=>null);
      for(const ip of batch){
        for(const slot of groups.get(ip)){
          if(!slot.isConnected||slot.firstChild)continue;
          const status=result?.States?.[ip]||'unknown';
          if(status==='blocked')slot.replaceChildren(blockedBadge());
          if(status==='no_matching_block')slot.replaceChildren(firewallForm(result,ip,null,true));
          if(status==='unknown')slot.replaceChildren(link('Status unavailable',url('visitors',{...requestContext(),ip}),'block-status'));
        }
      }
    }
  }
  loadingVisitors=false;
}
function visitorCell(ip){
  const slot=node('div',{class:'inline-block','data-block-ip':ip});
  pendingVisitors.add(slot);
  if(!loadingVisitors){
    loadingVisitors=true;
    queueMicrotask(loadVisitorBlocks);
  }
  return div('visitor-cell',visitor(ip),slot);
}
function blockActions(block,status,refresh,update){
  const details=node('details',{},node('summary',{},'Edit block'));
  const mode=field('Mode','Expiration',block.Expires?'temporary':'permanent','text',[
    ['permanent','Permanent'],['temporary','Temporary']]);
  const date=field('Expires','Expiration (local time)',block.Expires?local(new Date(block.Expires*1000)):'','datetime-local');
  const form=node('form',{},div('fields',field('Reason','Reason (optional)',block.Reason),mode,date),submit('Save block'));
  const dateInput=date.querySelector('input');
  function toggle(){
    date.hidden=form.elements.Mode.value==='permanent';
    dateInput.required=!date.hidden;
  }
  form.elements.Mode.onchange=toggle;toggle();
  bind(form,async values=>{
    const prior=block.Expires?local(new Date(block.Expires*1000)):'';
    const chosen=values.get('Expires');
    const expiration=values.get('Mode')==='permanent'?0:(chosen===prior?block.Expires:Math.floor(new Date(chosen).getTime()/1000));
    if(!Number.isFinite(expiration))throw Error('Choose an expiration.');
    const changed=await data('firewall/blocks',{},'PATCH',{
      Kind:block.Scope.Kind,Scope:block.Scope.ID,ID:block.ID,Reason:values.get('Reason'),
      Expires:expiration===block.Expires?undefined:expiration
    });
    Object.assign(block,changed);
    update(block);
  },'Block updated.');
  details.append(form);
  return div('block-actions',details,unblockButton(block,status,refresh));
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
function firewallContext(ip,eager=false,showBlock=true){
  const body=div('',hint('Loading firewall status…'));
  const details=node('details',{open:eager?'':null},node('summary',{},'Cloudflare Firewall'),body);
  const load=async()=>{
    try{
      const r=await data('firewall/status',{ip,exclude:state.exclude}),status=node('p',{role:'status'});
      const trust=btn('Add to trusted IPs',async()=>{
        trust.disabled=true;
        try{await data('firewall/trusted',{},'POST',{Target:ip,Reason:'Added from visitor investigation'});status.textContent='Trusted IP added.';}
        catch(e){status.textContent=e.message;}finally{trust.disabled=false;}
      });
      const blocks=(r.Items||[]).map(b=>{
        const summary=node('p');
        const display=rule=>summary.textContent=rule.Target+' · '+scopeLabel(rule.Scope)+' · '+(rule.Expires?time(rule.Expires):'Permanent')+(rule.Reason?' · '+rule.Reason:'');
        display(b);
        return div('',summary,b.Origin!=='external'&&blockActions(b,status,load,display));
      });
      body.replaceChildren(div('',hint(firewallStates[r.State]),r.Configured&&div('controls',go('View firewall details','firewall',{ip}),trust),status,blocks,
        showBlock&&r.State==='no_matching_block'&&firewallForm(r,ip,async()=>{await load();body.prepend(node('p',{role:'status',tabindex:'-1'},'Cloudflare block accepted.'));body.firstChild.focus();},true),
        eager&&r.ReputationConfigured&&reputationPanel(ip)));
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
    const scopesBox=div('fields'),defaultBox=div('fields'),status=node('p',{role:'status'});
    const showDefault=(keys,selected)=>defaultBox.replaceChildren(field('DefaultBlockScope','Default scope for blocking',keys.has(selected)?selected:'','text',
      [['','Automatic (account preferred)'],...scopeFields([...discovered].filter(([key])=>keys.has(key)).map(([,scope])=>scope))]));
    const showScopes=(keys,selected=cfg.DefaultBlockScope)=>{
      scopesBox.replaceChildren(...[...discovered].map(([key,s])=>field(key,scopeLabel(s),keys.has(key),'checkbox')));
      showDefault(keys,selected);
    };
    scopesBox.onchange=()=>showDefault(new Set([...scopesBox.querySelectorAll(':checked')].map(box=>box.name)),defaultBox.querySelector('select').value);
    showScopes(new Set(discovered.keys()));
    const discover=btn('Discover accounts and zones',async()=>{
      discover.disabled=true;
      try{
        const selected=new Set([...new FormData(form)].map(([key])=>key));
        const inventory=await data('firewall/discover',{},'POST',{Cloudflare:form.elements.Cloudflare.value});
        for(const s of inventory)discovered.set(s.Kind+'/'+s.ID,s);
        showScopes(selected,form.elements.DefaultBlockScope.value);
        status.textContent=inventory.length?inventory.length+' accessible accounts and zones found.':'No accessible accounts or zones returned.';
      }catch(e){status.textContent=e.message;}finally{discover.disabled=false;}
    });
    const form=node('form',{},hint(settings.Error||(!settings.EncryptionReady?'Set INVESTIGATION_FIREWALL_KEY at deployment to enable encrypted credential storage.':
      'Saving a new token or scope checks its IP Access Rules list permission. Write permission is checked by Cloudflare on the first requested change.')),
      div('fields',field('Cloudflare',settings.CloudflareConfigured?'Replace Cloudflare API token':'Cloudflare API token','','password'),
        field('AbuseIPDB',settings.AbuseIPDBConfigured?'Replace AbuseIPDB key':'AbuseIPDB API key','','password'),
        field('ClearCloudflare','Remove Cloudflare token',false,'checkbox'),field('ClearAbuseIPDB','Remove AbuseIPDB key',false,'checkbox')),
      div('controls',discover),status,node('fieldset',{},node('legend',{},'Managed accounts and zones'),scopesBox,defaultBox),
      div('fields',field('SyncSeconds','Sync interval in seconds',cfg.SyncSeconds,'number'),field('ReputationHours','Reputation cache hours',cfg.ReputationHours,'number'),
        field('ReputationDaily','Maximum AbuseIPDB lookups per day',cfg.ReputationDaily,'number'),
        field('AutoReputation','Look up suspicious visitor IPs',cfg.AutoReputation,'checkbox'),field('SecurityActivity','Enable Cloudflare Security Events',cfg.SecurityActivity,'checkbox'),
        field('Automation','Enable automation evaluation',cfg.Automation,'checkbox')),submit('Save firewall settings'));
    bind(form,async v=>{
      const Config={...cfg,DefaultBlockScope:v.get('DefaultBlockScope'),Scopes:[...discovered].filter(([key])=>v.has(key)).map(([,s])=>s)};
      for(const key of ['SyncSeconds','ReputationHours','ReputationDaily'])Config[key]=Number(v.get(key));
      for(const key of ['AutoReputation','SecurityActivity','Automation'])Config[key]=v.has(key);
      await data('firewall/settings',{},'POST',{Config,Cloudflare:v.get('Cloudflare'),AbuseIPDB:v.get('AbuseIPDB'),ClearCloudflare:v.has('ClearCloudflare'),ClearAbuseIPDB:v.has('ClearAbuseIPDB')});
      const credentials=[['Cloudflare','Cloudflare API token'],['AbuseIPDB','AbuseIPDB API key']];
      for(const [key,label] of credentials){
        const input=form.elements[key], clear=form.elements['Clear'+key];
        const configured=clear.checked?false:Boolean(input.value.trim())||settings[key+'Configured'];
        settings[key+'Configured']=configured;
        input.labels[0].firstChild.textContent=(configured?'Replace ':'')+label;
        input.value='';
        clear.checked=false;
      }
    },'Firewall settings saved.');
    section.replaceChildren(node('h2',{},'Cloudflare Firewall'),form);
  }).catch(e=>section.append(hint(e.message)));
  return section;
}
const conditionTypes={detection:'Detection rule',severity:'Severity',occurrences:'Signaled requests',request_rate:'Requests per minute',failed_auth:'Failed authentication POSTs',
  suspicious_endpoints:'Suspicious endpoint requests',targeted_services:'Targeted services',country:'Country',asn:'ASN',provider:'Network provider',
  ip:'IP address or CIDR',user_agent:'User-agent regular expression',watchlist:'Watchlist match',reputation:'Abuse confidence score'};
const numericConditions=['severity','occurrences','request_rate','failed_auth','suspicious_endpoints','targeted_services','reputation'];
const detectionOptions=[
  ['sensitive-path','Sensitive path'],['scanner-agent','Known scanner agent'],['unexpected-method','Unexpected HTTP method'],
  ['repeated-401','Repeated 401 responses'],['repeated-403','Repeated 403 responses'],['excessive-404','Excessive 404 responses'],
  ['possible-brute-force','Possible brute force'],['possible-scanning','Possible scanning'],['high-rate','High request rate'],
  ['many-endpoints','Many endpoints'],['many-services','Many services']
];
const countries='AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW'.split(' ');
function countryOptions(){
  const names=new Intl.DisplayNames([navigator.language],{type:'region'});
  return countries.map(code=>[code,names.of(code)+' ('+code+')']).sort((a,b)=>a[1].localeCompare(b[1]));
}
function bounded(key,label,value,max,min=1){
  const wrapper=field(key,label,value,'number');
  Object.assign(wrapper.lastChild,{min,max,required:true});
  return wrapper;
}
function timeChoice(key,label,value,max){
  const choices=[[60,'1 minute'],[300,'5 minutes'],[600,'10 minutes'],[900,'15 minutes'],[1800,'30 minutes'],
    [3600,'1 hour'],[21600,'6 hours'],[43200,'12 hours'],[86400,'1 day'],[604800,'7 days'],[2592000,'30 days']].filter(([v])=>v<=max);
  if(key==='Duration')choices.push([0,'Permanent']);
  const preset=choices.some(([v])=>v===value);
  const choice=field(key,label,preset?value:'custom','text',[...choices,['custom','Custom…']]);
  const seconds=bounded(key+'Seconds',label+' · Seconds (60–'+count(max)+')',value,max,60);
  const update=()=>{seconds.hidden=seconds.lastChild.disabled=choice.lastChild.value!=='custom';};
  choice.lastChild.onchange=update;
  update();
  return div('time-choice',choice,seconds);
}
function conditionValue(c,options){
  const key=c.Field;
  if(key==='watchlist')return hint('Matches any watchlist entry.');
  if(key==='severity')return field('Minimum','Minimum severity',c.Minimum||2,'text',[[1,'Low'],[2,'Medium'],[3,'High']]);
  if(numericConditions.includes(key)){
    const max=key==='reputation'?100:2000;
    return bounded('Minimum','At least (1–'+count(max)+')',c.Minimum||2,max);
  }
  if(key==='country'||key==='detection'){
    const label=key==='country'?'Country':'Detection rule';
    const choices=[['','Choose a '+label.toLowerCase()],...(key==='country'?countryOptions():options)];
    if(c.Value&&!choices.some(([v])=>v===c.Value))choices.push([c.Value,c.Value]);
    const select=field('Value',label,c.Value,'text',choices);
    select.lastChild.required=true;
    return select;
  }
  const [label,example]={
    ip:['IP or network','192.0.2.0/24'],provider:['Exact provider name','Example Networks'],
    asn:['ASN (digits only)','64500'],user_agent:['Regular expression','(?i)scanner']
  }[key];
  const input=field('Value',label,c.Value);
  Object.assign(input.lastChild,{placeholder:'e.g. '+example,required:true,maxLength:250,pattern:key==='asn'?'[0-9]+':'.*\\S.*'});
  return input;
}
function ruleEditor(current,config,commit){
  const scopes=config.Scopes;
  const a=current||{Name:'',Duration:3600,Window:300,Cooldown:3600,Hourly:5,Daily:20,Logic:'AND',
    Conditions:[{Field:'severity',Minimum:2}],Enabled:false,DryRun:true,Notify:false};
  const title=current?'Edit rule':'New rule';
  const dialog=node('dialog',{class:'rule-editor','aria-labelledby':'rule-title'});
  const name=field('Name','Rule name',a.Name);
  Object.assign(name.lastChild,{required:true,autofocus:true,maxLength:80,pattern:'.*\\S.*',placeholder:'e.g. Repeated sign-in failures'});
  const scope=field('Scope','Cloudflare scope',current?a.Kind+'/'+a.Scope:config.DefaultBlockScope||'','text',
    [['','Choose an account or zone'],...scopeFields(scopes)]);
  scope.lastChild.required=true;
  if(!current&&scopes.length===1)scope.lastChild.selectedIndex=1;
  const conditions=div('conditions'),options=[...detectionOptions];
  const guidance={
    reputation:'Uses the latest unexpired AbuseIPDB score. A missing score cannot meet this threshold.',
    request_rate:'Uses the average requests per minute across the evaluation window.',
    failed_auth:'Counts POST requests to sign-in routes that returned 401 or 403.',
    suspicious_endpoints:'Counts requests for commonly probed paths, such as /.env.',
    targeted_services:'Counts distinct services requested by this IP.',
    occurrences:'Counts requests with one or more security signals.',
    detection:'Choose a signal recorded on at least one request in the window.',
    country:'Uses the country reported for the most recent request.',
    provider:'Copy the full network provider name from the visitor details. Capitalization does not matter.',
    asn:'Enter the network number from the visitor details without the AS prefix.',
    user_agent:'Matches any user agent in the window. Use (?i) for a case-insensitive pattern.',
    ip:'Use a single address or a CIDR range, such as 192.0.2.0/24.'
  };
  const detectionSelects=new Set();
  const add=btn('Add condition',()=>appendCondition({Field:'occurrences',Minimum:2},true));
  add.className='quiet';
  function updateButtons(){
    add.disabled=conditions.childElementCount>=12;
    for(const button of conditions.querySelectorAll('button'))button.disabled=conditions.childElementCount===1;
  }
  let conditionID=0;
  function appendCondition(c,focus=false){
    const kind=field('Field','Condition',c.Field,'text',Object.entries(conditionTypes));
    function control(condition){
      const wrapper=conditionValue(condition,options);
      if(condition.Field==='detection')detectionSelects.add(wrapper.lastChild);
      return wrapper;
    }
    const value=div('match-value',control(c));
    const help=hint(guidance[c.Field]||'');
    help.id='condition-help-'+(++conditionID);
    kind.lastChild.setAttribute('aria-describedby',help.id);
    const cache=new Map([[c.Field,value.firstChild]]);
    kind.lastChild.onchange=()=>{
      const key=kind.lastChild.value;
      if(!cache.has(key))cache.set(key,control({Field:key}));
      value.replaceChildren(cache.get(key));
      help.textContent=guidance[key]||'';
    };
    const remove=btn('Remove',()=>{
      const target=row.nextElementSibling||row.previousElementSibling;
      row.remove();
      updateButtons();
      target.querySelector('select').focus();
    });
    remove.className='quiet danger';
    remove.setAttribute('aria-label','Remove condition');
    const row=div('condition-row',kind,value,remove,help);
    conditions.append(row);
    updateButtons();
    if(focus)kind.lastChild.focus();
  }
  for(const c of a.Conditions)appendCondition(c);
  data('watchlist').then(entries=>{
    for(const w of entries){
      const id='watch:'+w.ID,label='Watch · '+(w.Label||w.Pattern);
      options.push([id,label]);
      for(const select of detectionSelects){
        const existing=[...select.options].find(o=>o.value===id);
        if(existing)existing.textContent=label;
        else select.add(new Option(label,id));
      }
    }
  }).catch(()=>{
    guidance.detection+=' Watchlist entries could not load. Reopen the editor to retry.';
    for(const row of conditions.children){
      if(row.querySelector('[name=Field]').value==='detection')row.lastChild.textContent=guidance.detection;
    }
  });
  const mode=field('Mode','Rule mode',!a.Enabled?'off':a.DryRun?'dry':'live','text',
    [['off','Disabled'],['dry','Dry run'],['live','Block in Cloudflare']]);
  const explanation=hint('');
  explanation.setAttribute('role','status');
  const save=submit(current?'Save rule':'Create rule');
  mode.lastChild.onchange=()=>{
    const v=mode.lastChild.value;
    explanation.textContent={off:'Saved without evaluating traffic. Choose Dry run to test matches.',
      dry:'Records matches without blocking traffic.',live:'When automatic evaluation is on, matches can block public IPs in the selected scope.'}[v];
    explanation.classList.toggle('bad',v==='live');
  };
  mode.lastChild.onchange();
  const hourly=bounded('Hourly','Per hour (1–60)',a.Hourly,60),daily=bounded('Daily','Per day (1–250)',a.Daily,250);
  const checkLimits=()=>{
    delete daily.dataset.error;
    daily.lastChild.setCustomValidity(+daily.lastChild.value<+hourly.lastChild.value?'Set the daily limit at least as high as the hourly limit.':'');
  };
  hourly.oninput=daily.oninput=checkLimits;
  const limits=node('details',{class:'rule-limits'},node('summary',{},'Cooldown and execution limits'),
    hint('Cooldown limits repeat actions for the same IP. Hourly and daily limits apply across all IPs for this rule, including dry runs.'),
    div('rule-grid',timeChoice('Cooldown','IP cooldown',a.Cooldown,86400),hourly,daily));
  const error=node('p',{role:'alert',class:'bad'});
  const cancel=btn('Cancel',()=>dialog.close());
  const form=node('form',{},node('h2',{id:'rule-title'},title),
    div('editor-body',
      div('rule-grid',name,scope),
      node('h3',{},'Match traffic'),
      hint('Every rule requires two or more signaled requests and at least medium severity from the same IP within the evaluation window.'),
      div('rule-grid',field('Logic','Match',a.Logic,'text',[['AND','All conditions'],['OR','Any condition']]),timeChoice('Window','Evaluation window',a.Window,3600)),
      conditions,add,
      node('h3',{},'Response'),
      div('rule-grid',mode,timeChoice('Duration','Block duration',a.Duration,365*86400)),explanation,
      field('Notify','Notify on a match',a.Notify,'checkbox'),limits),
    div('editor-footer',error,cancel,save));
  dialog.oncancel=e=>{if(save.disabled)e.preventDefault();};
  dialog.onclose=()=>dialog.remove();
  form.addEventListener('invalid',e=>{if(limits.contains(e.target))limits.open=true;},true);
  form.addEventListener('input',e=>{
    const input=e.target;
    if(input.labels?.length)delete input.labels[0].dataset.error;
    if(input.matches('input[type=text]')){
      const max=input.maxLength;
      input.setCustomValidity(new TextEncoder().encode(input.value).length>max?'Shorten this value to '+max+' bytes or fewer.':'');
    }
    error.textContent='';
  });
  form.addEventListener('focusout',e=>{
    const input=e.target;
    if(input.matches('input,select')&&input.willValidate&&!input.validity.valid){
      input.labels[0].dataset.error=input.validationMessage;
    }
  });
  form.onsubmit=async e=>{
    e.preventDefault();
    const v=new FormData(form);
    const rule={...a,...selectedScope(v.get('Scope')),Name:v.get('Name').trim(),Logic:v.get('Logic'),
      Enabled:v.get('Mode')!=='off',DryRun:v.get('Mode')!=='live',Notify:v.has('Notify'),
      Hourly:Number(v.get('Hourly')),Daily:Number(v.get('Daily'))};
    for(const key of ['Duration','Window','Cooldown'])rule[key]=Number(v.get(key+'Seconds')??v.get(key));
    if(rule.Enabled&&!rule.DryRun&&rule.Duration===0&&!confirm('Matching IPs will stay blocked until removed. Save this permanent block rule?'))return;
    rule.Conditions=[...conditions.children].map(row=>({
      Field:row.querySelector('[name=Field]').value,Value:row.querySelector('[name=Value]')?.value||'',
      Minimum:Number(row.querySelector('[name=Minimum]')?.value||0)
    }));
    error.textContent='';
    save.textContent='Saving…';
    save.disabled=cancel.disabled=true;
    form.querySelector('.editor-body').inert=true;
    try{
      const saved=await data('firewall/rules',{},'POST',rule);
      dialog.close();
      commit(saved);
    }catch(err){error.textContent=err.message;}
    finally{
      save.textContent=current?'Save rule':'Create rule';
      save.disabled=cancel.disabled=false;
      form.querySelector('.editor-body').inert=false;
      if(dialog.open)save.focus({preventScroll:true});
    }
  };
  dialog.append(form);
  document.body.append(dialog);
  dialog.showModal();
}
function automationPanel(rules,result,activity,refreshStatus){
  const scopes=result.Scopes||[],status=node('p',{role:'status'}),list=div('rule-list');
  const create=btn('New rule',()=>edit(null));
  create.className='primary';
  function edit(rule){
    ruleEditor(rule,result,saved=>{
      if(rule)Object.assign(rule,saved);
      else rules.push(saved);
      render(saved.Name+' saved.');
      if(rule)list.children[rules.indexOf(rule)].querySelector('button').focus({preventScroll:true});
    });
  }
  function render(message){
    status.textContent=message;
    refreshStatus();
    create.disabled=!scopes.length||rules.length>=16;
    list.replaceChildren(...rules.map(r=>{
      const scope=scopes.find(s=>s.Kind===r.Kind&&s.ID===r.Scope);
      const remove=btn('Delete',async()=>{
        if(!confirm('Delete automation rule '+r.Name+'?'))return;
        remove.disabled=true;
        try{
          await data('firewall/rules',{},'DELETE',{ID:r.ID});
          rules.splice(rules.indexOf(r),1);
          render(r.Name+' deleted.');
          create.focus({preventScroll:true});
        }catch(e){status.textContent=e.message;remove.disabled=false;}
      });
      remove.className='quiet danger';
      const change=btn('Edit',()=>edit(r));
      change.disabled=!scopes.length;
      return div('rule-item',div('',node('strong',{},r.Name),hint(scope?scopeLabel(scope):'Scope no longer managed')),
        node('span',{},r.Conditions.length===1?conditionTypes[r.Conditions[0].Field]:r.Conditions.length+' conditions'),
        node('strong',{class:r.Enabled&&!r.DryRun?'bad':''},!r.Enabled?'Disabled':r.DryRun?'Dry run':r.Duration===0?'Permanent block':'Can block'),div('controls',change,remove));
    }));
    if(!scopes.length)list.append(node('p',{class:'hint'},'To create a rule, ',link('choose a managed Cloudflare account or zone',url('settings')+'#cloudflare'),'.'));
    else if(!rules.length)list.append(hint('No rules yet. Start with a dry run to see which IPs match before you allow blocking.'));
    else if(rules.length>=16)list.append(hint('All 16 rules are in use. Delete a rule to make room for another.'));
  }
  render('');
  if(state.rule){
    const current=rules.find(r=>r.ID===Number(state.rule));
    delete state.rule;
    history.replaceState(null,'',url('firewall',state));
    if(current&&scopes.length)queueMicrotask(()=>edit(current));
  }
  return node('section',{},div('section-row',node('h2',{},'Automation rules'),create),
    hint(activity.Automation?'Automatic evaluation is on.':'Automatic evaluation is paused. You can still preview enabled rules.'),list,status);
}
function firewallPagination(more){
  const offset=Number(state.offset||0);
  return div('controls',offset>0&&go('Previous','firewall',{...state,offset:Math.max(0,offset-100)}),more&&go('Next','firewall',{...state,offset:offset+100}));
}
function evaluationOutcome(rule){
  const checks=rule.Checks||[], missed=checks.filter(c=>!c.Met);
  const outcome=node('strong',{},rule.Outcome);
  if(!checks.length)return div('',outcome,rule.Detail&&div('hint',rule.Detail));
  const expected=c=>c.Field==='watchlist'?'Any entry':c.Field==='severity'?'At least '+severityName(c.Minimum):
    numericConditions.includes(c.Field)?'At least '+c.Minimum:c.Value;
  return div('evaluation',outcome,
    rule.Outcome==='Block not confirmed'&&hint(rule.Detail),
    node('details',{},node('summary',{},(checks.length-missed.length)+' of '+checks.length+' met · '+(rule.Logic==='AND'?'All required':'Any required')),
      ...checks.map(c=>div('',node('strong',{class:c.Met?'':'bad'},(c.Met?'Met':'Missed')+' · '+conditionTypes[c.Field]),
        hint('Required '+expected(c)),hint('Observed '+(c.Field==='severity'?severityName(Number(c.Observed)):c.Observed))))));
}
function evaluationResults(items){
  return table('Automation evaluations',['Time','IP address','AbuseIPDB','Rule','Local evidence','Outcome'],items.flatMap(item=>{
    const timeAndIP=[time(item.Time),visitor(item.IP),item.Reputation||'—'];
    return [
      ...(item.Status?[ [...timeAndIP,'—','—',item.Status] ]:[]),
      ...(item.Rules||[]).map(rule=>[...timeAndIP,rule.Name,
        rule.Severity?count(rule.Occurrences)+' signaled · '+severityName(rule.Severity)+' · '+rule.Window+'s':
          rule.Outcome==='Insufficient local evidence'?count(rule.Occurrences)+' signaled · '+rule.Window+'s':'—',
        evaluationOutcome(rule)])
    ];
  }));
}
function automationPreview(activity){
  const output=div(''), address=field('ip','IP address',state.preview);
  const input=address.querySelector('input');
  input.placeholder='e.g. 192.0.2.15';
  input.required=true;
  const lookup=btn('Look up with AbuseIPDB',async()=>{
    if(!input.reportValidity())return;
    const ip=input.value.trim();
    lookup.disabled=true;
    try{
      await data('firewall/reputation',{},'POST',{Target:ip});
      output.replaceChildren(evaluationResults([await data('firewall/automation-preview',{ip})]));
    }catch(e){output.replaceChildren(hint(e.message));}
    finally{lookup.disabled=false;}
  });
  lookup.disabled=!activity.ReputationConfigured;
  const form=node('form',{},div('preview-row',address,div('controls',submit('Preview rules'),lookup)),output);
  bind(form,async values=>{
    output.replaceChildren(evaluationResults([await data('firewall/automation-preview',{ip:values.get('ip').trim()})]));
  },'');
  return panel('Preview an IP',hint('Preview uses retained traffic and cached reputation. A lookup sends the IP to AbuseIPDB. Both actions leave Cloudflare rules untouched.'),form);
}
function automationControls(result,activity,rules,emergency,cleanup){
  function evaluationStatus(){
    const enabled=rules.filter(rule=>rule.Enabled);
    const available=enabled.filter(rule=>scopedRule(rule,result.Scopes));
    return !activity.Automation?'Paused':available.length===0?'No enabled rules with a managed scope':
      available.some(rule=>!rule.DryRun)?'Blocking enabled by rule':'Dry run only';
  }
  const summary=node('span');
  const ruleList=automationPanel(rules,result,activity,()=>{summary.textContent=evaluationStatus();});
  const form=node('form',{},div('fields',
    field('Automation','Evaluate rules automatically',activity.Automation,'checkbox'),
    field('AutoReputation','Look up suspicious public IPs with AbuseIPDB',activity.AutoReputation,'checkbox')),
    submit('Save automation controls'));
  form.querySelector('[name=AutoReputation]').disabled=!activity.ReputationConfigured;
  bind(form,async values=>{
    await data('firewall/automation',{},'POST',{Automation:values.has('Automation'),AutoReputation:values.has('AutoReputation')});
    await firewallPage();
  },'Automation controls saved.');
  return [ruleList,panel('Automation controls',div('automation-state',facts({
    'Rule evaluation':summary,
    'AbuseIPDB lookups':!activity.ReputationConfigured?'API key required':activity.AutoReputation?'Enabled':'Paused',
    'Cloudflare enforcement':result.Configured?'Managed scopes configured':'Cloudflare token and a managed scope required'
  })),hint('New security signals trigger evaluation for suspicious public IPs. Automatic lookups send those IPs to AbuseIPDB.'),
  activity.EncryptionReady?form:hint('Configure the firewall encryption key to save automation controls.'),
  result.CleanupPending&&hint('Automated block cleanup is in progress. See the audit history and synchronization status for results.'),
  div('controls',activity.Automation&&emergency,!activity.Automation&&result.Configured&&cleanup,
    go('Execution history','firewall',{tab:'executions'})))];
}
function scopedRule(rule,scopes){
  return (scopes||[]).some(scope=>scope.Kind===rule.Kind&&scope.ID===rule.Scope);
}
const accessActions={block:'Block',managed_challenge:'Managed Challenge',challenge:'Interactive Challenge'};
const continents={AF:'Africa',AN:'Antarctica',AS:'Asia',EU:'Europe',NA:'North America',OC:'Oceania',SA:'South America'};
function accessSelector(label,options,initial,changed){
  const input=field(label,label,'','text',[['','Choose…'],...options]),chips=div('controls');
  const selected=new Map(options), values=new Set(initial||[]);
  function draw(){
    chips.replaceChildren(...[...values].map(v=>{
      const b=btn((selected.get(v)||v)+' ×',()=>{values.delete(v);draw();changed();input.lastChild.focus();});
      b.setAttribute('aria-label','Remove '+(selected.get(v)||v));
      return b;
    }));
  }
  input.lastChild.onchange=()=>{
    if(input.lastChild.value)values.add(input.lastChild.value);
    input.lastChild.value='';
    draw();changed();
  };
  draw();
  return {element:div('access-picker',input,chips),read:()=>[...values]};
}
function accessSummary(d){
  const where=[...(d.Countries||[]),...(d.Continents||[]).map(c=>continents[c]),
    ...[...(d.Cities||[]),...(d.Regions||[])].map(v=>v+' ('+d.LocationCountry+')'),...(d.ASNs||[]).map(a=>'AS'+a)];
  const except=[...(d.ExceptPaths||[]),...(d.ExceptCountries||[]),...(d.ExceptIPs||[]),...(d.VerifiedBots?['verified bots']:[])];
  return div('access-summary',node('strong',{},(d.Disabled?'Disabled · ':'')+accessActions[d.Action]+(d.Mode==='only'?' outside ':' · ')+where.join(', ')),
    hint([d.Hosts?.join(', ')||'Entire zone and subdomains',d.Paths?.join(', ')||'All paths',d.Methods?.join(', ')||'All methods'].join(' · ')),
    except.length>0&&hint('Exceptions · '+except.join(', ')));
}
// Conservative overlap check for rules this dashboard understands.
function accessOverlap(a,b){
  if(!a||a.Disabled||a.ID===b.ID)return false;
  const common=(xs,ys,match)=>!xs?.length||!ys?.length||xs.some(x=>ys.some(y=>match(x,y)||match(y,x)));
  if(!common(a.Methods,b.Methods,(x,y)=>x===y)||
    !common(a.Hosts,b.Hosts,(x,y)=>x===y||x.startsWith('*.')&&y.endsWith(x.slice(1)))||
    !common(a.Paths,b.Paths,(x,y)=>x===y||x.endsWith('*')&&y.startsWith(x.slice(0,-1))))return false;
  const covers=(p,x)=>p===x||p.endsWith('*')&&x.startsWith(p.slice(0,-1));
  if([a,b].some(rule=>(rule===a?b:a).Paths?.length&&(rule===a?b:a).Paths.every(x=>rule.ExceptPaths?.some(p=>covers(p,x)))))return false;
  const simple=r=>!r.Continents?.length&&!r.ASNs?.length&&!r.LocationCountry;
  const applies=(r,c)=>!r.ExceptCountries?.includes(c)&&(r.Mode==='only'?!r.Countries?.includes(c):r.Countries?.includes(c));
  return !simple(a)||!simple(b)||(a.Mode==='only'&&b.Mode==='only')||countries.some(c=>applies(a,c)&&applies(b,c));
}
function accessImpact(p){
  return div('access-impact',facts({'Requests affected':count(p.Matches),'Unique IPs':count(p.Unique),'Countries':count(p.Countries),
    'Trusted IPs':count(p.Trusted),'Possible webhooks':count(p.Webhooks),'Missing data':count(p.Unknown)}),
    hint((p.Limited?'Limited to the newest ':'Scanned ')+count(p.Scanned)+' public requests in this zone over the last 7 days.'),
    p.Examples?.length>0&&node('details',{},node('summary',{},'Inspect recent matches ('+p.Examples.length+')'),
      table('Affected requests',['Time','Visitor','Request','Country','Status'],p.Examples.map(r=>[time(r.Time),visitor(r.IP),r.Method+' '+r.Service+r.Path,r.Country||'Unknown',r.Status]))),
    node('details',{},node('summary',{},'Cloudflare expression'),node('code',{},p.Expression)));
}
function countryPanels(zones){
  if(!zones.length)return [panel('Access rules',hint('Select individual Cloudflare zones in Integration settings. An account alone cannot target a domain.'))];
  const route='firewall/countries', name=z=>z.Name||z.ID, inventory=new Map();
  const status=node('p',{role:'status'}),rows=new Map(zones.map(z=>[z.ID,div('country-zone')]));
  const create=btn('New access rule',()=>edit()),reload=btn('Refresh rules',()=>load());
  create.className='primary';
  const list=div('country-results',...rows.values());
  const expression=r=>node('details',{},node('summary',{},'Cloudflare expression'),node('code',{},r.expression));
  function render(z,result){
    inventory.set(z.ID,result);
    const {Rules,Drafts,Used}=result;
    rows.get(z.ID).replaceChildren(div('section-row',node('h3',{},name(z)),node('span',{class:Used>=5?'bad':''},Used+' of 5 Free rules used')),
      ...(!Rules.length?[hint('No GoAccess access rules.')]:[]),
      ...Rules.map(r=>{
        const d=Drafts[r.id];
        const remove=btn('Remove',async()=>{
          if(confirm('Remove this rule from '+name(z)+'?\n'+r.expression))await change(z,'DELETE',{ID:r.id,Ref:r.ref});
        });
        const toggle=btn(r.enabled?'Disable':'Enable',async()=>{
          if(confirm((r.enabled?'Disable':'Enable')+' this '+accessActions[r.action]+' rule on '+name(z)+'?\n'+r.expression))await change(z,'PATCH',{...d,Disabled:r.enabled});
        });
        return div('country-entry',div('',d?accessSummary(d):hint('Review this rule in Cloudflare.'),expression(r)),
          div('controls',d&&btn('Edit',()=>edit(d)),d&&toggle,remove));
      }),
      ...(Used>Rules.length?[hint((Used-Rules.length)+' other Cloudflare rules count toward this zone’s limit. Review their order in Cloudflare.')]:[]));
  }
  function busy(value){create.disabled=reload.disabled=value;list.inert=value;}
  async function change(z,method,body){
    busy(true);status.textContent='Updating '+name(z)+'…';
    try{
      render(z,await data(route,{},method,{...body,Zone:z.ID,Inventory:true}));
      status.textContent=name(z)+' · Rule '+(method==='DELETE'?'removed':'updated')+'.';
    }catch(e){status.textContent=e.message+' Refresh before retrying.';}
    finally{busy(false);}
  }
  async function load(){
    busy(true);status.textContent='';
    for(const z of zones){
      rows.get(z.ID).textContent=name(z)+' · Loading…';
      try{render(z,await data(route,{scope:z.ID,inventory:1}));}
      catch(e){inventory.delete(z.ID);rows.get(z.ID).textContent=name(z)+' · '+e.message;}
    }
    busy(false);
  }
  function edit(current){
    const d=current||{},dialog=node('dialog',{class:'rule-editor access-editor','aria-labelledby':'access-title'});
    const output=div('access-review'),error=node('div',{role:'alert'}),body=div('editor-body');
    const fields={},options=countryOptions();
    function invalidate(){output.replaceChildren();error.textContent='';}
    const pick=(key,label,choices=options)=>{
      const obj=accessSelector(label,choices,d[key],invalidate);
      fields[key]=obj.read;
      return obj.element;
    };
    const text=(key,label,example)=>{
      const el=field(key,label,(d[key]||[]).join(', '));
      el.lastChild.placeholder=example;
      el.lastChild.maxLength=4096;
      fields[key]=()=>el.lastChild.value.split(',').map(x=>x.trim()).filter(Boolean);
      return el;
    };
    const select=(key,label,initial,choices)=>{
      const el=field(key,label,d[key]||initial,'text',choices);
      fields[key]=()=>el.lastChild.value;
      return el;
    };
    const zoneFields=zones.map(z=>field(z.ID,name(z),current?z.ID===d.Zone:zones.length===1,'checkbox'));
    const chosen=()=>zones.filter((z,i)=>zoneFields[i].lastChild.checked);
    const scope=div('access-zones',zoneFields);
    const all=btn('Select all',()=>{for(const el of zoneFields)el.lastChild.checked=true;invalidate();});
    const hosts=text('Hosts','Hostnames','app.example.org, *.private.example.org');
    const coverage=field('coverage','Coverage',d.Hosts?.length?'hosts':'all','text',[['all','Entire zones, including subdomains'],['hosts','Specific hostnames']]);
    coverage.lastChild.onchange=()=>{hosts.hidden=coverage.lastChild.value==='all';};
    coverage.lastChild.onchange();
    const mode=select('Mode','Apply action to','block',[['block','Matching visitors'],['only','Everyone except matches']]);
    const action=select('Action','Action','block',Object.entries(accessActions));
    const bots=field('bots','Exclude Cloudflare verified bots',d.VerifiedBots,'checkbox');
    const ips=text('ExceptIPs','IP addresses and CIDR ranges','192.0.2.10, 2001:db8::/48');
    const trust=btn('Add trusted IPs',async()=>{
      trust.disabled=true;
      try{
        const trusted=await data('firewall/trusted');
        ips.lastChild.value=[...new Set([...fields.ExceptIPs(),...trusted.map(t=>t.Target)])].join(', ');
        invalidate();
        if(!trusted.length)error.textContent='No trusted IPs are configured.';
      }catch(e){error.textContent=e.message;}finally{trust.disabled=false;}
    });
    const grid=(...items)=>div('rule-grid',...items);
    const section=title=>node('h3',{},title);
    const more=(title,open,...items)=>node('details',{open:open?'':null},node('summary',{},title),...items);
    const methods='GET POST PUT PATCH DELETE HEAD OPTIONS PROPFIND REPORT MOVE COPY MKCOL LOCK UNLOCK'.split(' ').map(v=>[v,v]);
    body.append(current?node('strong',{},name(chosen()[0])):div('',div('section-row',node('strong',{},'Managed zones'),zones.length>1&&all),scope),
      grid(coverage,hosts),hint('For specific hosts, select one zone. A leading *. covers subdomains only. Separate multiple entries with commas.'),
      section('Visitor match'),grid(mode,action),grid(pick('Countries','Add a country'),pick('Continents','Add a continent',Object.entries(continents))),
      hint('A visitor can match any selected location or network. “Everyone except matches” includes unknown locations.'),
      more('Regions, cities and networks',d.LocationCountry||d.ASNs?.length,
        select('LocationCountry','Country for regions and cities','',[['','Choose…'],...options]),
        grid(text('Regions','Province or state codes','ON, QC'),text('Cities','City names','Toronto, Ottawa')),
        text('ASNs','Network numbers (ASNs)','64500, 64501'),
        hint('Use uppercase region codes and exact city names. Location estimates can be inaccurate. Cloudflare checks availability for your zone before saving.')),
      more('Paths and HTTP methods',d.Paths?.length||d.Methods?.length,
        text('Paths','Include paths','/login, /admin/*'),pick('Methods','Add a method',methods),
        hint('Blank includes all paths and methods. Use a trailing * for a prefix. Challenges can interrupt APIs, sync clients and webhooks.')),
      more('Exceptions',d.ExceptPaths?.length||d.ExceptIPs?.length||d.ExceptCountries?.length||d.VerifiedBots,
        grid(text('ExceptPaths','Exclude paths','/api/webhook/*, /status'),pick('ExceptCountries','Exclude a country')),
        ips,div('controls',trust,bots),
        hint('Trusted IPs are copied once and shared with Cloudflare when checked or saved. Exceptions affect only this rule. Avoid entering secret webhook URLs.')),
      output);
    function draft(){
      const v=Object.fromEntries(Object.entries(fields).map(([k,fn])=>[k,fn()]));
      if(!chosen().length)throw Error('Select at least one zone.');
      v.WholeZone=hosts.hidden;
      v.Hosts=hosts.hidden?[]:v.Hosts.map(h=>h.toLowerCase());
      if(!hosts.hidden&&(chosen().length!==1||!v.Hosts.length))throw Error('Select one zone and enter its hostnames.');

      if(v.LocationCountry&&!v.Regions.length&&!v.Cities.length)throw Error('Add a region or city.');
      if(v.Countries.includes(v.LocationCountry))throw Error('Remove the entire country from the match to narrow it by city or region.');
      if(v.ExceptCountries.some(c=>v.Countries.includes(c)))throw Error('A country appears in both the match and the exceptions.');
      if(v.Paths.some(p=>v.ExceptPaths.some(x=>x===p||x.endsWith('*')&&p.startsWith(x.slice(0,-1)))))throw Error('An included path is fully excluded. Review your exceptions.');
      v.VerifiedBots=bots.lastChild.checked;
      return {...v,Disabled:!!d.Disabled,ID:d.ID,Ref:d.Ref};
    }
    const cancel=btn('Cancel',()=>dialog.close()),preview=btn('Preview impact',()=>review(false)),save=btn('Review & save',()=>review(true));
    save.className='primary';
    let running=false;
    dialog.oncancel=e=>{if(running)e.preventDefault();};
    async function review(check){
      if(running||trust.disabled)return;
      invalidate();
      let v;
      try{v=draft();}catch(e){error.textContent=e.message;return;}
      const method=current?'PATCH':'POST',targets=chosen(),ready=[];
      const lock=on=>{running=body.inert=preview.disabled=cancel.disabled=save.disabled=on;};
      lock(true);
      const title=node('h3',{tabindex:-1},check?'Checking Cloudflare…':'Estimating impact…');
      output.append(title,accessSummary(v));
      title.scrollIntoView({block:'start'});
      for(const z of targets){
        const row=div('access-result',node('strong',{},name(z)));
        output.append(row);
        const existing=Object.values(inventory.get(z.ID)?.Drafts||{}).filter(Boolean);
        const other=existing.filter(o=>accessOverlap(o,v));
        const compatible=existing.find(o=>!current&&!o.Disabled&&o.Mode==='block'&&v.Mode==='block'&&o.Action===v.Action&&
          !o.LocationCountry&&!v.LocationCountry&&o.VerifiedBots===v.VerifiedBots&&
          ['Hosts','Methods','Paths','ExceptPaths','ExceptIPs','ExceptCountries'].every(key=>
            JSON.stringify([...(o[key]||[])].sort())===JSON.stringify([...v[key]].sort())));
        if(compatible&&targets.length===1){
          row.append(hint('Save a rule slot by adding these matches to the existing rule with the same coverage and exceptions.'),
            accessSummary(compatible),btn('Combine in editor',()=>{
              const merged={...compatible};
              for(const key of ['Countries','Continents','ASNs'])merged[key]=[...new Set([...(compatible[key]||[]),...v[key]])];
              dialog.close();edit(merged);
            }));
        }
        if(other.length)row.append(node('details',{open:''},node('summary',{},'Possible overlap with '+other.length+' active rule(s)'),
          hint('These rules share host and method coverage. A broader block can override an exception.'),other.map(accessSummary)));
        const request={...v,Zone:z.ID};
        try{
          if(check){
            const res=await data(route,{},method,{...request,Check:true});
            if(!res.Valid)throw Error('Cloudflare validation was not confirmed.');
            row.append(hint('Cloudflare validation passed.'),expression({expression:res.Expression}));
            ready.push({z,row,request});
          }else row.append(accessImpact(await data('firewall/access-preview',{},'POST',request)));
        }catch(e){row.append(node('p',{class:'bad'},e.message));}
      }
      title.textContent=check?'Review changes':'Estimated impact · Last 7 days';
      if(!check)output.append(hint('Only retained origin traffic is included. Verified bots cannot be identified locally. Missing fields count as unmatched. Other firewall rules are ignored.'));
      if(check&&ready.length===targets.length){
        const apply=btn((current?'Update rule':'Create rule')+' in Cloudflare',async()=>{
          lock(true);apply.remove();
          let failed=false;
          for(const {z,row,request} of ready){
            try{
              const result=await data(route,{},method,{...request,Inventory:true});
              render(z,result);
              row.append(node('strong',{},'Saved'));
              if(!current)zoneFields[zones.indexOf(z)].lastChild.checked=false;
            }catch(e){failed=true;row.append(node('p',{class:'bad'},e.message));}
          }
          lock(false);
          if(failed){error.textContent='Some changes failed. Verify results before retrying.';return;}
          status.textContent='Saved in '+targets.map(name).join(', ')+'.';
          dialog.close();
        });
        apply.className='primary';
        output.append(hint(d.Disabled?'This rule will stay disabled.':'This changes live traffic. Check your own access, APIs and webhooks first.'),apply);
      }else if(check)output.append(hint('No changes saved. Resolve validation errors before continuing.'));
      lock(false);title.focus();
    }
    const form=node('form',{},node('h2',{id:'access-title'},current?'Edit access rule':'New access rule'),body,
      div('controls editor-footer',error,cancel,preview,save));
    form.onsubmit=e=>e.preventDefault();
    form.oninput=invalidate;
    dialog.append(form);document.body.append(dialog);dialog.onclose=()=>dialog.remove();dialog.showModal();
  }
  load();
  return [node('section',{},div('section-row',node('h2',{},'Access rules'),div('controls',reload,create)),
    hint('Manage proxied traffic with Cloudflare custom rules. Combine locations and exceptions in one rule per zone. Requires Zone WAF Edit.'),status,list)];
}
async function firewallPage(){
  const tab=state.tab||'blocks';
  const route=['automation','countries'].includes(tab)?'firewall/health':state.ip?'firewall/status':'firewall/blocks';
  const result=await data(route,state),scopes=result.Scopes||[],status=node('p',{role:'status'});
  const act=(label,fn)=>{const b=btn(label,async()=>{b.disabled=true;try{await fn();}catch(e){status.textContent=e.message;}finally{b.disabled=false;}});return b;};
  const sync=act('Synchronize',async()=>{await data('firewall/sync',{},'POST',{});status.textContent='Synchronization requested. Refresh to check progress.';});
  const emergency=act('Disable automation',async()=>{await data('firewall/automation-disable',{},'POST',{});await firewallPage();});
  const cleanup=act('Remove automated blocks',async()=>{
    if(!confirm('Remove GoAccess-managed automated Cloudflare blocks?'))return;
    const result=await data('firewall/cleanup',{},'POST',{Confirm:true});
    status.textContent=result.Remaining?'Cleanup queued for '+result.Remaining+' managed automated blocks.':'No managed automated blocks remain.';
  });
  const tabs=[['blocks','Blocks'],['trusted','Trusted IPs'],['automation','Automation'],['countries','Access rules'],['audit','Audit history'],['executions','Execution history']];
  if(result.SecurityActivity)tabs.push(['activity','Upstream security activity']);
  const top=[heading('Firewall','Manage Cloudflare IP blocks and access rules.',result.Configured&&sync,
    link('Integration settings',url('settings')+'#cloudflare','button')),
    subnav('Firewall views',tabs.map(([key,label])=>[key,label,url('firewall',key===tab?state:key==='blocks'?{}:{tab:key})]),tab),status,
    result.Health.length?panel('Synchronization',table('Cloudflare scope health',['Scope','Last verified','Status'],
      result.Health.map(h=>[scopeLabel(h.Scope),time(h.Checked),h.Error||'Healthy']))):hint('Select managed scopes in Settings to synchronize Cloudflare blocks.')];
  if(tab==='trusted'){mount(...top,trustedPanel(await data('firewall/trusted')));return;}
  if(tab==='countries'){mount(...top.slice(0,-1),...countryPanels(scopes.filter(s=>s.Kind==='zones')));return;}
  if(tab==='automation'){
    const [activity,rules]=await Promise.all([data('firewall/automation',{exclude:state.exclude}),data('firewall/rules')]);
    const health=top.pop();
    mount(...top,...automationControls(result,activity,rules,emergency,cleanup),automationPreview(activity),
      panel('Recent automatic evaluations',
        hint(count(activity.Queued)+' queued · '+count(activity.Dropped)+' skipped while the queue or worker was busy since restart. Shows up to 25 recent evaluations.'),
        act('Refresh evaluations',firewallPage),
        activity.Items.length?evaluationResults(activity.Items):hint('No recent automatic evaluations for this view.')),
      health);return;
  }
  if(tab==='audit'||tab==='executions'){
    const r=await data('firewall/'+tab,{offset:state.offset,exclude:state.exclude});
    mount(...top,panel(tab==='audit'?'Firewall audit history':'Automation execution history',activeFilters(),filters([],{tab}),
      table('Firewall history',['Time','Actor','Action','Target','Scope','Reason','Result'],
        r.Items.map(e=>[time(e.Time),e.Actor,e.Action,e.Target||'—',e.Scope||'—',e.Reason||'—',e.Result])),firewallPagination(r.More)));return;
  }
  if(tab==='activity'){
    const zones=scopes.filter(s=>s.Kind==='zones'), selector=field('Zone','Managed zone',state.scope,'text',zones.map(s=>[s.ID,scopeLabel(s)])),output=div('');
    const button=act('Load past hour',async()=>{
      const r=await data('firewall/activity',{scope:selector.querySelector('select').value,exclude:state.exclude});
      const scope=selector.querySelector('select').value;
      const items=(r.Events||[]).filter(e=>!state.action||state.action==='all'||e.action===state.action);
      output.replaceChildren(r.CountsFromRecentEvents?hint('Action counts use the recent matching events shown below.'):node('span'),r.CountError?hint(r.CountError):cards(Object.fromEntries((r.Counts||[]).map(c=>
        [c.dimensions.action,go(count(c.count),'firewall',{tab:'activity',scope,action:c.dimensions.action},'')]))),
        ...(state.action&&state.action!=='all'?[div('controls',node('span',{},'Action · '+state.action),go('Clear action','firewall',{tab:'activity',scope,action:'all'}))]:[]),
        table('Cloudflare upstream events',['Time','Action','Source','Visitor','Ray ID'],items.map(e=>[e.datetime,e.action,e.source,visitor(e.clientIP),e.rayName])));
    });
    mount(...top,panel('Cloudflare upstream activity',hint('Sampled Cloudflare event counts and recent matching events. Nginx request counts are separate.'),zones.length?[activeFilters(),filters([],{tab,scope:state.scope,action:state.action||'all'}),selector,button,output]:hint('Select a managed zone in Settings.')));
    if(state.action&&zones.length)button.click();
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
  const bulkOptions=blockOptions(result);
  const bulkForm=node('form',{class:'block-form'},field('Targets','IPs or CIDRs, comma-separated'),
    div('block-tools',submit('Block targets'),bulkOptions));
  bulkForm.onsubmit=async e=>{
    e.preventDefault();const v=new FormData(bulkForm),targets=[...new Set(String(v.get('Targets')).split(',').map(t=>t.trim()).filter(Boolean))];
    const message=document.querySelector('#firewall-results');
    if(!targets.length||targets.length>20){message.textContent='Enter 1 to 20 targets.';return;}
    const chosen=v.get('Scope')??result.DefaultBlockScope;
    if(!chosen){
      bulkOptions.open=true;
      bulkForm.elements.Scope?.focus();
      message.textContent='Choose a managed scope for these blocks.';
      return;
    }
    const scope=scopes.find(s=>s.Kind+'/'+s.ID===chosen);
    if(!confirm('Block '+targets.length+' targets in '+scopeLabel(scope)+'?'))return;
    const Duration=v.get('Duration')==='custom'?Number(v.get('Minutes'))*60:Number(v.get('Duration'));
    const button=bulkForm.querySelector('button');button.disabled=true;
    let done=0;const failures=[];
    for(const Target of targets){
      try{await data('firewall/blocks',{},'POST',{...selectedScope(chosen),Target,Reason:v.get('Reason').trim(),Duration});done++;}
      catch(err){failures.push(Target+': '+err.message);}
    }
    await firewallPage();
    document.querySelector('#firewall-results').textContent='Blocked '+done+' of '+targets.length+'. '+failures.join(' · ');
  };
  const columns=['Select','Target','Scope','Origin','Reason','Country','Network','Created','Expires','Action'];
  const rows=(items,active)=>items.map(b=>{
    const reason=node('span'), expiry=node('span');
    const display=rule=>{reason.textContent=rule.Reason||'—';expiry.textContent=rule.Expires?time(rule.Expires):'Permanent';};
    display(b);
    return [
    active&&b.Origin!=='external'?(()=>{const box=node('input',{type:'checkbox','aria-label':'Select '+b.Target+' '+scopeLabel(b.Scope)});box.onchange=()=>{if(box.checked)checked.add(b.ID);else checked.delete(b.ID);};return box;})():'—',
    b.Target.includes('/')?b.Target:go(b.Target,'firewall',{ip:b.Target}),scopeLabel(b.Scope),b.Origin,reason,b.Country||'—',
    b.ASN?'AS'+b.ASN+' '+b.Provider:'—',b.Created||'—',expiry,
    active&&b.Origin!=='external'?blockActions(b,status,firewallPage,display):'—'];
  });
  const targetStatus=state.ip&&(state.search||state.scope||state.origin)?
    await data('firewall/status',{ip:state.ip,exclude:state.exclude}):result;
  const reportBlock=async()=>{
    await firewallPage();
    const feedback=document.querySelector('#firewall-results');
    feedback.textContent='Cloudflare block accepted.';
    feedback.focus();
  };
  mount(...top,node('p',{id:'firewall-results',role:'status',tabindex:'-1'}),state.ip&&hint(firewallStates[targetStatus.State]),
    panel('Active blocks',activeFilters(),filters([['search','Search'],['origin','Origin',[['','Any'],['manual','Manual'],['automated','Automated'],['external','External']]],
      ['scope','Scope',[['','All scopes'],...scopes.map(s=>[s.ID,scopeLabel(s)])]],['sort','Sort by',[['created','Newest'],['target','IP or CIDR']]]],state.ip?{ip:state.ip}:{},['search','scope']),
      table('Active blocks',columns,rows(result.Items,true)),firewallPagination(result.More),result.Configured&&bulk),
    result.LastKnown.length>0&&panel('Last known rules',hint('Synchronization is pending or failed. These rules have unverified status.'),table('Unverified rules',columns,rows(result.LastKnown,false))),
    result.Configured&&(!state.ip||targetStatus.State==='no_matching_block')&&panel(
      state.ip?'Block '+state.ip:'Block an IP or CIDR',firewallForm(result,state.ip,reportBlock,Boolean(state.ip)),
      !state.ip&&node('details',{class:'bulk-block'},node('summary',{},'Bulk block'),bulkForm)),
    state.ip&&result.ReputationConfigured&&reputationPanel(state.ip));
}

const render={overview,analytics,requests,live,visitors:()=>directory('visitors'),services:()=>directory('services'),security,watchlist,firewall:firewallPage,settings:settingsView}[view];
document.querySelector('#dashboard-filters').append(savedFilters());
(render?render():Promise.reject(Error('Unknown page.'))).catch(e=>mount(heading(title,'The page could not load.'),node('p',{class:'error',role:'alert'},e.message),state.exclude&&go('Remove IP exclusions',view,{...state,exclude:null}),link('Retry',location.href,'button')));
