import assert from 'node:assert/strict';
import { chromium, devices } from 'playwright';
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
  await visible(page.getByRole('heading',{name:'GoAccess analytics'}));
  if(process.env.E2E_WITH_REPORT==='1'){
    const original=page.frameLocator('iframe[title="GoAccess aggregate analytics"]');
    await visible(original.getByRole('link',{name:'GoAccess',exact:true}).first());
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
  const info={Configured:true,Scopes:[zone],Health:[{Scope:zone,Checked:Math.floor(Date.now()/1000),Error:''}],LastKnown:[],More:false};
  const fixtureBlocks=[];
  await page.route('**/api/v1/firewall/blocks*',async route=>{
    const request=route.request();
    if(request.method()==='POST'){
      const form=request.postDataJSON();
      assert.equal(form.Duration,3600);
      assert.equal(form.Scope,zone.ID);
      fixtureBlocks.push({ID:'2'.repeat(32),Target:form.Target,Origin:'manual',Scope:zone,Reason:form.Reason});
      await route.fulfill({status:204});
    }else if(request.method()==='DELETE'){
      assert.equal(request.postDataJSON().ID,fixtureBlocks[0].ID);
      fixtureBlocks.pop();
      await route.fulfill({status:204});
    }else {
      await route.fulfill({json:{...info,Items:fixtureBlocks}});
    }
  });
  await go('/investigate/firewall');
  await page.getByLabel('IP or CIDR',{exact:true}).fill('8.8.8.8');
  await page.getByRole('textbox',{name:'Block reason',exact:true}).fill('Browser block fixture');
  await page.getByRole('button',{name:'Block',exact:true}).click();
  await visible(page.getByText('Browser block fixture',{exact:true}));
  await page.screenshot({path:'validation-results/firewall.png'});
  page.once('dialog',dialog=>dialog.accept());
  await page.getByRole('button',{name:'Unblock',exact:true}).click();
  await page.getByRole('button',{name:'Unblock',exact:true}).waitFor({state:'hidden'});

  const mobile=await browser.newContext({...devices['Pixel 7'],httpCredentials:auth});
  const small=await mobile.newPage();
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
