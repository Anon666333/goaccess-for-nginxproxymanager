import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
const { chromium, devices } = await import(process.env.E2E_PLAYWRIGHT || 'playwright');
import { mkdir } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';

const base=process.env.E2E_URL;
await mkdir('validation-results',{recursive:true});
const browser=await chromium.launch({headless:true,executablePath:process.env.E2E_BROWSER});
const auth={username:'fixture',password:'synthetic'};
const desktop=await browser.newContext({httpCredentials:auth,viewport:{width:1440,height:950}});
const page=await desktop.newPage();
const failures=[];
page.on('pageerror',err=>failures.push(err.message));
const go=(path)=>page.goto(base+path,{waitUntil:'domcontentloaded'});
const visible=(target)=>target.waitFor({state:'visible',timeout:12000});
try{
  const anonymous=await browser.newContext();
  const noAuth=await anonymous.request.get(base+'/api/v1/summary');
  assert.equal(noAuth.status(),401);
  await anonymous.close();

  await go('/investigate/');
  await visible(page.getByRole('heading',{name:'Traffic overview'}));
  const favicon=await page.locator('link[rel="icon"]').getAttribute('href');
  assert.equal(favicon,'/investigate/favicon.ico');
  const iconResponse=await desktop.request.get(base+favicon);
  assert.equal(iconResponse.status(),200);
  assert.equal(iconResponse.headers()['content-type'],'image/x-icon');
  assert.equal(createHash('sha256').update(await iconResponse.body()).digest('hex'),
    '1e1e5baa00e665d329890b9a1518ecb996abd3c78e4903b1ef47fa11b3379a54');
  await visible(page.getByRole('heading',{name:'Traffic over time'}));
  assert.equal(await page.locator('iframe').count(),0);
  const countryMap=page.getByRole('group',{name:'Traffic by country'});
  await visible(countryMap);
  await countryMap.getByRole('link',{name:/United States/}).click();
  await visible(page.getByRole('heading',{name:'Analytics',exact:true}));
  assert.equal(new URL(page.url()).searchParams.get('country'),'US');
  await page.getByRole('table',{name:'Services',exact:true}).getByRole('link',{name:'media.example.test',exact:true}).click();
  await visible(page.getByRole('heading',{name:'media.example.test',exact:true}));
  await page.getByRole('heading',{name:'HTTP responses'}).locator('..').getByRole('link',{name:'403',exact:true}).click();
  await visible(page.getByRole('table',{name:'Individual requests'}));
  for(const [key,value] of Object.entries({country:'US',service:'media.example.test',status:'403'})){
    assert.equal(new URL(page.url()).searchParams.get(key),value);
  }
  await page.goBack();
  await visible(page.getByRole('heading',{name:'media.example.test',exact:true}));
  await page.goForward();
  await visible(page.getByRole('heading',{name:'Requests',exact:true}));
  await go('/investigate/');
  await page.getByRole('combobox',{name:'Metric',exact:true}).selectOption('Bytes');
  const bucket=page.getByRole('list',{name:'Transferred over time'}).getByRole('link').first();
  await bucket.focus();
  assert.match(await page.locator('.trend-readout').textContent(),/transferred/);
  await bucket.press('Enter');
  await visible(page.getByRole('heading',{name:'Analytics',exact:true}));
  assert.equal(new URL(page.url()).searchParams.get('section'),'activity');
  await go('/investigate/');
  if(process.env.E2E_WITH_REPORT==='1'){
    const socketReady=page.waitForEvent('websocket',{predicate:socket=>socket.url().endsWith('/analytics/'),timeout:10000});
    const frameReady=socketReady.then(socket=>socket.waitForEvent('framereceived',{timeout:10000}));
    await Promise.all([go('/analytics/'),frameReady]);
    await page.screenshot({path:'validation-results/goaccess-report.png'});
    await go('/investigate/');
    await visible(page.getByRole('heading',{name:'Traffic overview'}));
  }
  await page.screenshot({path:'validation-results/overview.png'});
  await go('/investigate/live');
  await visible(page.getByText('Live',{exact:true}));
  await page.getByRole('button',{name:'Pause',exact:true}).click();
  await visible(page.getByText('Paused',{exact:true}));
  execFileSync(process.execPath,['validation/fixtures.mjs',process.env.E2E_LOGS,'1','tail']);
  await page.getByRole('button',{name:'Resume',exact:true}).click();
  await visible(page.getByRole('link',{name:'/stream-check',exact:true}).first());
  execFileSync(process.execPath,['validation/fixtures.mjs',process.env.E2E_LOGS,'1','tail']);
  const feed=page.getByRole('table',{name:'Individual requests'});
  await visible(feed.getByRole('link',{name:'/stream-check',exact:true}).nth(1));
  await page.screenshot({path:'validation-results/live.png'});

  await feed.getByRole('link',{name:'203.0.113.7',exact:true}).first().click();
  await visible(page.getByRole('heading',{name:'203.0.113.7'}));
  await page.getByRole('link',{name:'View all endpoints',exact:true}).click();
  await visible(page.getByRole('heading',{name:'Endpoints',exact:true}));
  await page.getByRole('link',{name:'‹ 203.0.113.7',exact:true}).click();
  await page.getByRole('link',{name:'media.example.test',exact:true}).first().click();
  await visible(page.getByRole('heading',{name:'media.example.test'}));
  await page.getByRole('link',{name:'All requests'}).click();
  await page.getByLabel('Source IP',{exact:true}).fill('203.0.113.7');
  await page.getByRole('button',{name:'Apply filters'}).click();
  await visible(page.getByRole('table',{name:'Individual requests'}).getByRole('link',{name:'203.0.113.7',exact:true}).first());
  assert.match(page.url(),/service=media.example.test/);
  assert.match(page.url(),/ip=203.0.113.7/);
  const csv=await desktop.request.get(base+'/api/v1/export?ip=203.0.113.7');
  assert.match(await csv.text(),/stream-check/);
  assert.doesNotMatch(await csv.text(),/discard-me/);
  await page.screenshot({path:'validation-results/requests.png'});
  await go('/investigate/analytics?section=activity&search=stream-check');
  await page.getByRole('link',{name:'Visitors',exact:true}).last().click();
  await visible(page.getByRole('table',{name:'Visitors',exact:true}).getByRole('link',{name:'203.0.113.7',exact:true}));
  assert.equal(new URL(page.url()).searchParams.get('target_search'),'stream-check');

  await go('/investigate/requests');
  const exclusionLabel='Exclude IPs and CIDRs (comma-separated)';
  await page.getByLabel(exclusionLabel,{exact:true}).fill('8.8.8.8, 2001:db8::/32');
  await page.getByRole('button',{name:'Apply filters'}).click();
  await visible(page.getByRole('link',{name:'Exclude · 8.8.8.8 ×',exact:true}));
  const filteredRequests=page.getByRole('table',{name:'Individual requests'});
  await visible(filteredRequests);
  assert.equal(await filteredRequests.getByRole('link',{name:'8.8.8.8',exact:true}).count(),0);
  assert.equal(await filteredRequests.getByRole('link',{name:'2001:db8::d',exact:true}).count(),0);
  const downloaded=await desktop.request.get(new URL(await page.getByRole('link',{name:'Export CSV'}).getAttribute('href'),base).href);
  assert.doesNotMatch(await downloaded.text(),/8.8.8.8|2001:db8::d/);
  await page.getByRole('navigation',{name:'Main navigation'}).getByRole('link',{name:'Analytics',exact:true}).click();
  await visible(page.getByRole('link',{name:'Exclude · 2001:db8::/32 ×',exact:true}));
  await page.getByRole('link',{name:'Exclude · 2001:db8::/32 ×',exact:true}).click();
  assert.equal(new URL(page.url()).searchParams.get('exclude'),'8.8.8.8');
  await visible(page.getByRole('link',{name:'Exclude · 8.8.8.8 ×',exact:true}));

  await go('/investigate/security');
  await page.getByRole('link',{name:'sensitive-path',exact:true}).first().click();
  await visible(page.getByRole('heading',{name:'Supporting request'}));
  await page.getByRole('button',{name:'Acknowledge'}).click();
  await visible(page.getByRole('button',{name:'Reopen'}));
  await page.screenshot({path:'validation-results/security.png'});
  await go('/investigate/watchlist');
  await page.getByLabel('Address or pattern').fill('203.0.113.7');
  await page.getByLabel('Label',{exact:true}).fill('Browser fixture');
  await page.getByRole('button',{name:'Add entry'}).click();
  await visible(page.getByText('Browser fixture',{exact:true}));
  execFileSync(process.execPath,['validation/fixtures.mjs',process.env.E2E_LOGS,'1','tail']);
  for(let attempt=0;attempt<20;attempt++){
    const matches=await desktop.request.get(base+'/api/v1/matches');
    if ((await matches.json()).items.length) break;
    if (attempt===19) throw Error('Watchlist match did not arrive');
    await new Promise(resolve=>setTimeout(resolve,300));
  }
  await page.getByRole('link',{name:'Matches',exact:true}).click();
  await visible(page.getByRole('link',{name:'/stream-check',exact:true}).first());

  await go('/investigate/settings');
  await page.getByLabel('Live feed rows').fill('120');
  await page.getByRole('button',{name:'Save settings'}).click();
  await visible(page.getByText('Settings saved.',{exact:true}));
  await page.getByText('Add webhook destination',{exact:true}).click();
  await page.getByLabel('Destination name',{exact:true}).fill('n8n browser fixture');
  await page.getByLabel('Destination URL',{exact:true}).fill('http://n8n:5678/webhook/goaccess-security');
  await page.getByLabel('Approved hostname or IP',{exact:true}).fill('n8n');
  await page.getByLabel('Allow HTTP for this private destination').check();
  await page.getByRole('button',{name:'Add destination',exact:true}).click();
  await visible(page.getByText('n8n browser fixture · Awaiting delivery',{exact:true}));
  const hook=page.getByText('n8n browser fixture · Awaiting delivery',{exact:true});
  await hook.click();
  await visible(page.getByText('http://n8n:5678',{exact:true}));
  page.once('dialog',dialog=>dialog.accept());
  await page.getByRole('button',{name:'Delete',exact:true}).click();
  await hook.waitFor({state:'detached'});
  await page.getByLabel('Appearance').selectOption('Dark');
  assert.equal(await page.locator('html').getAttribute('data-theme'),'Dark');
  await page.screenshot({path:'validation-results/settings-dark.png'});

  await go('/investigate/firewall');
  await visible(page.getByRole('heading',{name:'Firewall',exact:true}));
  await visible(page.getByText('Select managed scopes in Settings to synchronize Cloudflare blocks.'));
  await page.getByRole('link',{name:'Trusted IPs',exact:true}).click();
  await page.getByLabel('Trusted IP or CIDR').fill('203.0.113.7');
  await page.getByLabel('Reason',{exact:true}).fill('Firewall browser fixture');
  await page.getByRole('button',{name:'Add trusted IP'}).click();
  const trusted=page.getByRole('table',{name:'Trusted IPs'});
  await visible(trusted.getByText('203.0.113.7/32'));
  page.once('dialog',dialog=>dialog.accept());
  await trusted.getByRole('button',{name:'Remove'}).click();
  await trusted.waitFor({state:'hidden'});

  const zone={Kind:'zones',ID:'1'.repeat(32),Name:'Browser fixture zone'};
  const otherScope={Kind:'accounts',ID:'3'.repeat(32),Name:'Browser fixture account'};
  const info={Configured:true,Scopes:[zone,otherScope],DefaultBlockScope:otherScope.Kind+'/'+otherScope.ID,Health:[{Scope:zone,Checked:Math.floor(Date.now()/1000),Error:''}],LastKnown:[],More:false,SecurityActivity:true};
  const fixtureBlocks=[], fixturePosts=[];
  await page.route('**/api/v1/firewall/health',route=>route.fulfill({json:info}));
  await page.route('**/api/v1/firewall/status?*',route=>{
    const params=new URL(route.request().url()).searchParams;
    const ips=params.get('ips'), ip=params.get('ip');
    const blockState=ip=>fixtureBlocks.some(b=>b.Target===ip)?'blocked':'no_matching_block';
    if(ips)return route.fulfill({json:{...info,States:Object.fromEntries(ips.split(',').map(ip=>[ip,blockState(ip)]))}});
    const items=fixtureBlocks.filter(b=>b.Target===ip);
    return route.fulfill({json:{...info,State:blockState(ip),Items:items}});
  });
  await page.route('**/api/v1/firewall/blocks*',async route=>{
    const request=route.request();
    if(request.method()==='POST'){
      const form=request.postDataJSON();
      const scope=info.Scopes.find(s=>s.Kind===form.Kind&&s.ID===form.Scope);
      assert.ok(scope);
      fixturePosts.push(form);
      fixtureBlocks.push({ID:String(fixturePosts.length).repeat(32),Target:form.Target,Origin:'manual',Scope:scope,Reason:form.Reason,Expires:0});
      await route.fulfill({status:204});
    }else if(request.method()==='PATCH'){
      const form=request.postDataJSON();
      const block=fixtureBlocks.find(b=>b.ID===form.ID);
      assert.ok(block);
      if(form.Reason==='Reject me'){await route.fulfill({status:503,json:{error:'Fixture edit rejected'}});return;}
      if(form.Reason!==undefined)block.Reason=form.Reason;
      if(form.Expires!==undefined)block.Expires=form.Expires;
      await route.fulfill({json:block});
    }else if(request.method()==='DELETE'){
      const index=fixtureBlocks.findIndex(b=>b.ID===request.postDataJSON().ID);
      assert.ok(index>=0);
      fixtureBlocks.splice(index,1);
      await route.fulfill({status:204});
    }else {
      await route.fulfill({json:{...info,Items:fixtureBlocks}});
    }
  });
  await go('/investigate/requests?ip=8.8.8.8&exclude=192.168.56.0%2F24');
  const quickURL=page.url();
  await page.getByRole('button',{name:'Block 8.8.8.8',exact:true}).first().click();
  await visible(page.getByText('Blocked',{exact:true}).first());
  assert.equal(await page.getByRole('button',{name:'Block 8.8.8.8',exact:true}).count(),0);
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),'Blocked');
  assert.equal(page.url(),quickURL);
  assert.equal(fixturePosts[0].Duration,0);
  assert.equal(fixturePosts[0].Scope,otherScope.ID);
  assert.equal(fixturePosts[0].Reason,'');
  await go('/investigate/visitors?exclude=192.168.56.0%2F24');
  await visible(page.locator('[data-block-ip="8.8.8.8"]').getByText('Blocked',{exact:true}).first());
  await go('/investigate/security');
  await visible(page.locator('[data-block-ip="8.8.8.8"]').getByText('Blocked',{exact:true}).first());
  await go('/investigate/firewall?ip=8.8.8.8');
  await visible(page.getByText('Cloudflare block confirmed',{exact:true}));
  assert.equal(await page.getByRole('button',{name:'Block 8.8.8.8',exact:true}).count(),0);

  await go('/investigate/requests?ip=2001:db8::d&method=GET');
  const chooseURL=page.url();
  const quick=page.locator('.inline-block').first();
  await quick.getByText('Block options',{exact:true}).click();
  assert.equal(fixturePosts.length,1);
  assert.equal(await quick.getByRole('combobox',{name:'Cloudflare scope',exact:true}).inputValue(),otherScope.Kind+'/'+otherScope.ID);
  await quick.getByRole('combobox',{name:'Cloudflare scope',exact:true}).selectOption(zone.Kind+'/'+zone.ID);
  await quick.getByRole('combobox',{name:'Duration',exact:true}).selectOption('3600');
  await quick.getByLabel('Reason (optional)',{exact:true}).fill('Second browser block');
  await quick.getByRole('button',{name:'Block 2001:db8::d',exact:true}).click();
  await visible(quick.getByText('Blocked',{exact:true}));
  assert.equal(page.url(),chooseURL);
  assert.equal(fixturePosts[1].Duration,3600);
  assert.equal(fixturePosts[1].Scope,zone.ID);
  assert.equal(fixturePosts[1].Reason,'Second browser block');
  fixtureBlocks.pop();

  await go('/investigate/firewall?exclude=192.168.56.0%2F24');
  const editURL=page.url();
  const blockTable=page.getByRole('table',{name:'Active blocks'});
  await blockTable.getByText('Edit block',{exact:true}).click();
  await blockTable.getByLabel('Reason (optional)',{exact:true}).fill('Browser block fixture');
  await blockTable.getByRole('combobox',{name:'Expiration',exact:true}).selectOption('temporary');
  const date=new Date(Date.now()+3600000);
  const localDate=new Date(date-date.getTimezoneOffset()*60000).toISOString().slice(0,16);
  await blockTable.getByLabel('Expiration (local time)',{exact:true}).fill(localDate);
  await blockTable.getByRole('button',{name:'Save block',exact:true}).click();
  await visible(blockTable.getByText('Block updated.',{exact:true}));
  await visible(blockTable.getByText('Browser block fixture',{exact:true}));
  assert.ok(fixtureBlocks[0].Expires>Math.floor(Date.now()/1000));
  await blockTable.getByLabel('Reason (optional)',{exact:true}).fill('Reject me');
  await blockTable.getByRole('button',{name:'Save block',exact:true}).click();
  await visible(blockTable.getByText('Fixture edit rejected',{exact:true}));
  assert.equal(fixtureBlocks[0].Reason,'Browser block fixture');
  await blockTable.getByLabel('Reason (optional)',{exact:true}).fill('');
  await blockTable.getByRole('combobox',{name:'Expiration',exact:true}).selectOption('permanent');
  await blockTable.getByRole('button',{name:'Save block',exact:true}).click();
  await visible(blockTable.getByRole('cell',{name:'Permanent',exact:true}));
  assert.equal(fixtureBlocks[0].Reason,'');
  assert.equal(fixtureBlocks[0].Expires,0);
  assert.equal(page.url(),editURL);
  await page.screenshot({path:'validation-results/firewall.png'});
  page.once('dialog',dialog=>dialog.accept());
  await page.getByRole('button',{name:'Unblock',exact:true}).click();
  await page.getByRole('button',{name:'Unblock',exact:true}).waitFor({state:'hidden'});
  await page.getByLabel('IP or CIDR',{exact:true}).fill('9.9.9.9');
  await page.getByRole('button',{name:'Block',exact:true}).click();
  await visible(page.getByRole('table',{name:'Active blocks'}).getByRole('link',{name:'9.9.9.9',exact:true}));
  assert.equal(page.url(),editURL);
  assert.equal(fixturePosts.at(-1).Duration,0);
  assert.equal(fixturePosts.at(-1).Reason,'');

  await page.route('**/api/v1/firewall/activity?*',route=>route.fulfill({json:{
    Counts:[{dimensions:{action:'block'},count:14},{dimensions:{action:'allow'},count:6}],
    Events:[{action:'block',source:'fixture',clientIP:'8.8.8.8',rayName:'block-only'},{action:'allow',source:'fixture',clientIP:'1.1.1.1',rayName:'allow-only'}]
  }}));
  await page.getByRole('link',{name:'Upstream security activity',exact:true}).click();
  await page.getByRole('button',{name:'Load past hour',exact:true}).click();
  await page.getByRole('link',{name:'14',exact:true}).click();
  await visible(page.getByText('block-only',{exact:true}));
  assert.equal(await page.getByText('allow-only',{exact:true}).count(),0);
  assert.equal(new URL(page.url()).searchParams.get('action'),'block');
  await page.getByRole('link',{name:'Clear action'}).click();
  await visible(page.getByText('allow-only',{exact:true}));

  const mobile=await browser.newContext({...devices['Pixel 7'],httpCredentials:auth});
  const small=await mobile.newPage();
  await small.goto(base+'/investigate/');
  await visible(small.getByRole('group',{name:'Traffic by country'}));
  assert.equal(await small.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await small.getByLabel('Color by').selectOption('Visitors');
  await visible(small.locator('.map-legend').getByText('1',{exact:true}));
  await small.getByRole('button',{name:'Zoom in',exact:true}).click();
  assert.notEqual(await small.getByRole('group',{name:'Traffic by country'}).getAttribute('viewBox'),'0 0 720 288');
  await small.getByRole('button',{name:'Reset map',exact:true}).click();
  await small.screenshot({path:'validation-results/overview-mobile.png'});
  await small.goto(base+'/investigate/requests');
  await visible(small.getByRole('heading',{name:'Requests'}));
  assert.equal(await small.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await small.screenshot({path:'validation-results/mobile.png'});
  await small.goto(base+'/investigate/firewall');
  await visible(small.getByRole('heading',{name:'Firewall',exact:true}));
  assert.equal(await small.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await small.screenshot({path:'validation-results/firewall-mobile.png'});
  assert.deepEqual(failures,[]);
  console.log('Browser acceptance passed');
}finally{
  await browser.close();
}
