/**
 * Genuine Chromium network observations serialized to a HAR 1.2 subset using CDP.
 * Not a DevTools UI export, and not a packet capture.
 * No external assets, browser accounts or real traffic. Only fixture requests to
 * the disposable localhost origin are permitted by Fetch interception. A separate
 * disposable localhost deny-proxy rejects attempted browser background HTTP(S).
 *
 * Usage: node benchmarks/browser_har_acceptance.mjs OUTPUT_DIR
 * Requires existing Chrome (no downloads), Node >= 20, loopback bind permission.
 */
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const HTML = '<!doctype html><meta charset="utf-8"><title>WireScope localhost fixture</title><link rel="icon" href="data:,"><main>Fixture</main>';
const DATA = '{"fixture":"wirescope","result":"identical payload"}';
const FIXTURE = new Set(['/','/start','/data']);
const timeout = (p, ms, description) => {
  let timer;
  return Promise.race([p, new Promise((_, no) => {timer = setTimeout(()=>no(Error(description)),ms);})])
    .finally(()=>clearTimeout(timer));
};
const finite = n=>typeof n==='number' && Number.isFinite(n);
const rounded = n=>Math.round(n*1e6)/1e6;
const hdr = (headers, name) => Object.entries(headers??{}).find(([key])=>key.toLowerCase()===name)?.[1];
const ensure = (ok, message) => {if(!ok) throw Error(message);};
const startMs = (start,end)=> finite(start)&&finite(end)&&start>=0&&end>=start ? rounded(end-start) : -1;
function isoWall(wallSeconds) {
  ensure(finite(wallSeconds),'missing browser wall-time');
  const us = Math.round(wallSeconds*1e6);
  const sec = Math.floor(us/1e6);
  const fraction = String(us-sec*1e6).padStart(6,'0');
  return new Date(sec*1000).toISOString().replace('.000Z','.'+fraction+'Z');
}
function listen(server) {
  return new Promise((resolve,reject)=>{
    server.once('error',reject); server.listen(0,'127.0.0.1',()=>resolve(server.address().port));
  });
}
function close(server) {
  return new Promise(resolve=>{server.closeAllConnections?.(); server.close(resolve);});
}

class PipeCDP {
  constructor(child) {
    this.child=child; this.id=0; this.pending=new Map(); this.subs=new Set(); this.buffer=Buffer.alloc(0);
    child.stdio[4].on('data', chunk=>{
      this.buffer=Buffer.concat([this.buffer,chunk]);
      let end;
      while((end=this.buffer.indexOf(0))>=0){
        const body=this.buffer.subarray(0,end);
        this.buffer=this.buffer.subarray(end+1);
        if(!body.length) continue;
        const msg=JSON.parse(body.toString('utf8'));
        if(msg.id){
          const p=this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if(p) msg.error ? p.reject(Error('CDP command failed: '+p.method+' ('+msg.error.code+')')) : p.resolve(msg.result??{});
        } else for(const listener of this.subs) listener(msg);
      }
    });
    this.failure=err=>{
      for(const p of this.pending.values())p.reject(err);
      this.pending.clear();
    };
    child.on('error',()=>this.failure(Error('Chrome launch failed')));
    child.on('exit',(code,signal)=>this.failure(Error('Chrome exited: '+(code??signal))));
    child.stdio[3].on('error',()=>this.failure(Error('Chrome debug pipe unavailable')));
    child.stdio[4].on('error',()=>this.failure(Error('Chrome debug pipe unavailable')));
  }
  async send(method,params={},sessionId) {
    const id=++this.id;
    const message={id,method,params};
    if(sessionId) message.sessionId=sessionId;
    try {
      return await timeout(new Promise((resolve,reject)=>{
        this.pending.set(id,{resolve,reject,method});
        this.child.stdio[3].write(JSON.stringify(message)+'\0');
      }),15000,'CDP timeout: '+method);
    } finally { this.pending.delete(id); }
  }
  subscribe(listener){this.subs.add(listener);return()=>this.subs.delete(listener);}
}

function serializeLeg(leg, origin) {
  ensure(leg.response && finite(leg.end),'missing CDP response/end timestamp');
  const {request,response,end,decoded,encoded,finishedTransfer} = leg;
  const rt=response.timing;
  ensure(rt && finite(rt.requestTime),'missing browser resource timing');
  const total=rounded((end-request.timestamp)*1000);
  ensure(total>=0,'negative browser request duration');
  const dns=startMs(rt.dnsStart,rt.dnsEnd);
  const connect=startMs(rt.connectStart,rt.connectEnd);
  const ssl=startMs(rt.sslStart,rt.sslEnd);
  const send=startMs(rt.sendStart,rt.sendEnd);
  const wait=startMs(rt.sendEnd,rt.receiveHeadersStart);
  let blocked=rounded((rt.requestTime-request.timestamp)*1000+rt.sendStart-Math.max(0,dns)-Math.max(0,connect));
  if(!finite(blocked)||blocked<0||rt.sendStart<0) blocked=-1;
  let receive=rounded((end-rt.requestTime)*1000-rt.receiveHeadersStart);
  if(!finite(receive)||receive<0||rt.receiveHeadersStart<0) receive=-1;
  const timings={blocked,dns,connect,ssl,send,wait,receive};
  const pathname=new URL(request.request.url).pathname;
  ensure(FIXTURE.has(pathname)&&request.request.url===origin+pathname,'nonfixture request in HAR');
  ensure(response.protocol==='http/1.1','fixture did not use HTTP/1.1');
  const responseHeaders=[];
  for(const name of ['location','content-type','content-length','cache-control']){
    const value=hdr(response.headers,name);
    if(value!==undefined)responseHeaders.push({name,value:String(value)});
  }
  const redirectURL=String(hdr(response.headers,'location')??'');
  const declared=Number(hdr(response.headers,'content-length'));
  ensure(Number.isInteger(declared)&&declared>=0,'missing fixture Content-Length');
  ensure(decoded===declared,'CDP decoded size disagrees with identical fixture body');
  // CDP Network.dataReceived.encodedDataLength may be missing/zero even when
  // content was observed. Don't invent a body-size measurement from that.
  const bodySize=decoded===0?0:(encoded>0?encoded:-1);
  const transfer=finishedTransfer;
  const row={
    pageref:'fixture-page',startedDateTime:isoWall(request.wallTime),time:total,
    request:{method:request.request.method,url:request.request.url,httpVersion:'HTTP/1.1',
      cookies:[],headers:[],queryString:[],headersSize:-1,bodySize:0},
    response:{status:response.status,statusText:response.statusText,httpVersion:'HTTP/1.1',cookies:[],
      headers:responseHeaders,content:{size:decoded,mimeType:response.mimeType||'application/octet-stream'},redirectURL,
      headersSize:-1,bodySize},
    cache:{},timings,
    comment:'CDP-derived, sanitized localhost-only HAR. Not DevTools Save HAR; missing measurements use -1.',
    _wirescopeCapture:{requestMonotonicSeconds:request.timestamp,requestTimeSeconds:rt.requestTime,
      endMonotonicSeconds:end,receiveHeadersStartMs:rt.receiveHeadersStart,
      receiveHeadersEndMs:rt.receiveHeadersEnd,sendEndMs:rt.sendEnd,
      endBasis:leg.endBasis,decodedDataBytes:decoded,encodedBodyBytesReported:bodySize,
      transferBytesReported:finite(transfer)&&transfer>=0?transfer:null}
  };
  if(finite(transfer)&&Number.isSafeInteger(transfer)&&transfer>=0)row.response._transferSize=transfer;
  return row;
}

async function capture(cdp,origin) {
  const {targetId}=await cdp.send('Target.createTarget',{url:'about:blank'});
  const {sessionId}=await cdp.send('Target.attachToTarget',{targetId,flatten:true});
  const send=(method,params={})=>cdp.send(method,params,sessionId);
  const active=new Map(), legs=[], blockedRequests=[], failures=[], intercepts=new Set();
  let resolveLoad;
  const loaded=new Promise(resolve=>{resolveLoad=resolve;});
  let navigated=false;
  const unsubscribe=cdp.subscribe(msg=>{
    if(msg.sessionId!==sessionId)return;
    const p=msg.params??{};
    if(msg.method==='Fetch.requestPaused'){
      let allowed=false;
      try{const u=new URL(p.request.url);allowed=u.origin===origin&&FIXTURE.has(u.pathname)&&!u.search&&p.request.method==='GET';}catch{}
      const action=allowed
        ? send('Fetch.continueRequest',{requestId:p.requestId})
        : send('Fetch.failRequest',{requestId:p.requestId,errorReason:'BlockedByClient'});
      if(!allowed) blockedRequests.push('nonfixture');
      intercepts.add(action);
      action.catch(()=>failures.push('interception failed')).finally(()=>intercepts.delete(action));
      return;
    }
    if(msg.method==='Page.loadEventFired'&&navigated){resolveLoad();return;}
    if(msg.method==='Network.requestWillBeSent'){
      let url;
      try{url=new URL(p.request.url);}catch{return;}
      if(url.origin!==origin||!FIXTURE.has(url.pathname))return;
      const previous=active.get(p.requestId);
      if(previous){
        if(!p.redirectResponse){failures.push('request identifier reused without redirect');return;}
        previous.response=p.redirectResponse;previous.end=p.timestamp;
        previous.endBasis='next requestWillBeSent (redirect continuation)';
        previous.finishedTransfer=p.redirectResponse.encodedDataLength;
        legs.push(previous);
      }
      active.set(p.requestId,{request:p,decoded:0,encoded:0});
    } else if(msg.method==='Network.responseReceived'){
      const leg=active.get(p.requestId);if(leg)leg.response=p.response;
    } else if(msg.method==='Network.dataReceived'){
      const leg=active.get(p.requestId);
      if(leg){leg.decoded+=p.dataLength??0;leg.encoded+=p.encodedDataLength??0;}
    } else if(msg.method==='Network.loadingFinished'){
      const leg=active.get(p.requestId);
      if(leg){
        leg.end=p.timestamp;leg.endBasis='loadingFinished';
        leg.finishedTransfer=p.encodedDataLength;
        legs.push(leg);active.delete(p.requestId);
      }
    } else if(msg.method==='Network.loadingFailed'&&active.has(p.requestId)){
      failures.push('fixture request failed');active.delete(p.requestId);
    }
  });
  try {
    await send('Network.enable');
    await send('Network.setCacheDisabled',{cacheDisabled:true});
    await send('Page.enable');
    await send('Fetch.enable',{patterns:[{urlPattern:'*',requestStage:'Request'}]});
    navigated=true;
    const nav=await send('Page.navigate',{url:origin+'/'});
    ensure(!nav.errorText,'fixture navigation failed');
    await timeout(loaded,10000,'fixture navigation load timed out');
    const result=await send('Runtime.evaluate',{
      expression:"(async()=>{const r=await fetch('/start',{cache:'no-store'});const text=await r.text();return {text,status:r.status,redirected:r.redirected,finalURL:r.url,nav:performance.getEntriesByType('navigation')[0].toJSON()};})()",
      returnByValue:true,awaitPromise:true});
    ensure(!result.exceptionDetails && result.result?.value,'browser fetch failed');
    const fetched=result.result.value;
    ensure(fetched.text===DATA&&fetched.status===200&&fetched.redirected&&fetched.finalURL===origin+'/data',
      'browser redirect or body mismatch');
    for(let i=0;i<300&&(active.size!==0||legs.length<3);i++)await new Promise(resolve=>setTimeout(resolve,10));
    ensure(active.size===0&&legs.length>=3,'browser did not report all three fixture responses');
    await Promise.allSettled([...intercepts]);
    ensure(failures.length===0,'CDP reported incomplete fixture: '+failures.join(','));
    legs.sort((a,b)=>a.request.timestamp-b.request.timestamp);
    const entries=legs.map(leg=>serializeLeg(leg,origin));
    ensure(entries.length===3&&entries.map(r=>new URL(r.request.url).pathname).join(',')==='/,/start,/data',
      'unexpected number/order of browser request legs');
    ensure(entries.map(r=>r.response.status).join(',')==='200,302,200'&&entries[1].response.redirectURL==='/data',
      'browser did not preserve 302 redirect leg');
    ensure(finite(fetched.nav.loadEventEnd)&&fetched.nav.loadEventEnd>0,'missing PerformanceNavigationTiming.loadEventEnd');
    const har={log:{version:'1.2',
      creator:{name:'WireScope CDP localhost acceptance harness',version:'1'},
      comment:'Browser-generated CDP timings serialized as HAR 1.2; only sanitized localhost fixture entries, not a DevTools export.',
      pages:[{startedDateTime:entries[0].startedDateTime,id:'fixture-page',title:'WireScope synthetic',
        pageTimings:{onLoad:fetched.nav.loadEventEnd,
          onContentLoad:fetched.nav.domContentLoadedEventEnd}}],
      entries}};
    return {har,blockedRequests:blockedRequests.length};
  } finally{
    unsubscribe();
    await cdp.send('Target.closeTarget',{targetId}).catch(()=>{});
  }
}

async function run(output) {
  await fs.access(CHROME);
  const chosen=path.resolve(output);
  await fs.mkdir(chosen,{recursive:false,mode:0o700});
  const temporary=await fs.mkdtemp(path.join(os.tmpdir(),'wirescope-har-browser-'));
  let current=null, proxyBlocked=0;
  const server=http.createServer((req,res)=>{
    res.sendDate=false;
    const item=current;
    if(!item||req.method!=='GET'||!FIXTURE.has(req.url)){
      res.writeHead(404,{'Content-Length':0});res.end();return;
    }
    const start=process.hrtime.bigint();
    const status=req.url==='/start'?302:200;
    const body=req.url==='/'?HTML:req.url==='/data'?DATA:'';
    const headers={'Cache-Control':'no-store','Content-Length':Buffer.byteLength(body),
      'Content-Type':req.url==='/'?'text/html; charset=utf-8':'application/json; charset=utf-8'};
    if(status===302)headers.Location='/data';
    const respond=()=>{
      const beforeHeaders=process.hrtime.bigint();
      item.server.push({path:req.url,status,bodyBytes:Buffer.byteLength(body),
        beforeHeadersMs:Number(beforeHeaders-start)/1e6});
      res.writeHead(status,headers);
      res.flushHeaders();
      res.end(body);
    };
    if(req.url==='/data'&&item.delay>0)setTimeout(respond,item.delay);else respond();
  });
  const denied=http.createServer((req,res)=>{proxyBlocked++;res.writeHead(403,{'Content-Length':0,'Connection':'close'});res.end();});
  denied.on('connect',(_req,socket)=>{proxyBlocked++;socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');});
  // Chromium may reset a denied CONNECT as soon as the response arrives.
  // Swallow socket resets only on our two disposable servers.
  for(const endpoint of [server,denied]) {
    endpoint.on('connection',socket=>socket.on('error',()=>{}));
    endpoint.on('clientError',(_error,socket)=>socket.destroy());
  }
  let child;
  try{
    const origin='http://127.0.0.1:'+await listen(server);
    const denyPort=await listen(denied);
    const args=[
      '--headless=new','--remote-debugging-pipe','--user-data-dir='+path.join(temporary,'profile'),
      '--no-first-run','--no-default-browser-check','--disable-background-networking',
      '--disable-component-update','--disable-sync','--metrics-recording-only','--disable-domain-reliability',
      '--disable-client-side-phishing-detection','--disable-extensions','--disable-default-apps',
      '--disable-breakpad','--disable-crash-reporter','--safebrowsing-disable-auto-update','--password-store=basic',
      '--use-mock-keychain','--disable-gpu','--disable-quic','--no-pings',
      '--disable-features=OptimizationHints,MediaRouter,AutofillServerCommunication,Translate,InterestFeedContentSuggestions',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--proxy-server=http://127.0.0.1:'+denyPort,'--proxy-bypass-list=127.0.0.1',
      'about:blank'
    ];
    child=spawn(CHROME,args,{stdio:['ignore','ignore','ignore','pipe','pipe'],
      env:{...process.env,HOME:temporary,CHROME_USER_DATA_DIR:path.join(temporary,'profile')}});
    const cdp=new PipeCDP(child);
    const version=await cdp.send('Browser.getVersion');
    const observations=[];
    for(let pair=1;pair<=5;pair++){
      const order=pair%2===1?[['baseline',0],['variant',250]]:[['variant',250],['baseline',0]];
      for(const [condition,delay] of order){
        current={delay,server:[]};
        const {har,blockedRequests}=await capture(cdp,origin);
        ensure(current.server.map(r=>r.path).join(',')==='/,/start,/data','server did not see exactly three fixture requests');
        const filename=condition+'-'+pair+'.har';
        await fs.writeFile(path.join(chosen,filename),JSON.stringify(har,null,2)+'\n',{mode:0o600,flag:'wx'});
        observations.push({pair,condition,configuredDelayMs:delay,file:filename,
          server:current.server,blockedPageRequests:blockedRequests,
          browserDataWaitMs:har.log.entries[2].timings.wait,
          browserDataDurationMs:har.log.entries[2].time,
          navigationOnloadMs:har.log.pages[0].pageTimings.onLoad});
        current=null;
        console.log('Recorded fixture:',condition,pair);
      }
    }
    await fs.writeFile(path.join(chosen,'browser-observations.json'),JSON.stringify({
      captureMethod:'Chromium CDP Network events serialized to sanitized HAR 1.2 subset, not DevTools export',
      browser:version.product,node:process.version,machine:os.arch(),platform:process.platform,
      pairs:5,fixtureHost:'127.0.0.1',deniedProxyRequests:proxyBlocked,observations
    },null,2)+'\n',{mode:0o600,flag:'wx'});
    await cdp.send('Browser.close').catch(()=>{});
  }finally{
    if(child&&child.exitCode===null&&child.signalCode===null){
      child.kill('SIGTERM');await timeout(once(child,'exit'),4000,'Chrome exit timeout').catch(()=>child.kill('SIGKILL'));
    }
    if(server.listening)await close(server);
    if(denied.listening)await close(denied);
    await fs.rm(temporary,{recursive:true,force:true});
  }
}
try {
  ensure(process.argv.length===3,'usage: node benchmarks/browser_har_acceptance.mjs OUTPUT_DIR');
  await run(process.argv[2]);
} catch(e) {console.error('Controlled browser acceptance stopped:',e.message);process.exitCode=2;}
