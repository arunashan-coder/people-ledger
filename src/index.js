const enc=new TextEncoder();
const json=(body,status=200,headers={})=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers}});
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
const digest=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const mac=async (secret,s)=>hex(await crypto.subtle.sign('HMAC',await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']),enc.encode(s)));
const eq=(a,b)=>{if(a.length!==b.length)return false;let x=0;for(let i=0;i<a.length;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0};
const cookie=(v,age)=>'pl_session='+v+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+age;
async function authorized(req,env){let v=req.headers.get('cookie')?.match(/(?:^|; )pl_session=([^;]+)/)?.[1]||'';let [exp,nonce,sig]=v.split('.');return !!(env.SESSION_SECRET?.length>=32 && /^\d+$/.test(exp||'') && Number(exp)>Date.now() && nonce && sig && eq(sig,await mac(env.SESSION_SECRET,exp+'.'+nonce)))}
const str=(v,max=500)=>typeof v==='string'?v.trim().slice(0,max):'';
function profileUrl(v){try{let u=new URL(v);return u.protocol==='https:'&&(/(^|\.)linkedin\.com$/i).test(u.hostname)&&u.pathname.startsWith('/in/')?'https://www.linkedin.com'+u.pathname.replace(/\/$/,''):''}catch{return ''}}
function sourceUrl(v){try{let u=new URL(v);return ['http:','https:'].includes(u.protocol)?u.href.slice(0,2000):''}catch{return ''}}
const modules=new Set(['growth','sales','government','watch','meet','people']);
async function body(req){let data=await req.text();if(data.length>2e6)throw new Error('Payload too large');return JSON.parse(data)}
async function all(db,sql,...args){return (await db.prepare(sql).bind(...args).all()).results}
export default {async fetch(req,env){
 const u=new URL(req.url),p=u.pathname; 
 if(!p.startsWith('/api/')){
  const asset=await env.ASSETS.fetch(req);let h=new Headers(asset.headers);h.set('X-Content-Type-Options','nosniff');h.set('Referrer-Policy','no-referrer');h.set('X-Frame-Options','DENY');h.set('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");return new Response(asset.body,{status:asset.status,headers:h});
 }
 if(!env.DB||!(env.OWNER_PASSWORD?.length>=16)||!(env.SESSION_SECRET?.length>=32))return json({error:'Owner setup required: database and secrets must be configured.'},503);
 if(!['GET','HEAD'].includes(req.method)&&req.headers.get('origin')!==u.origin)return json({error:'Invalid origin'},403);
 try{
 const db=env.DB;
 if(p==='/api/login'&&req.method==='POST'){
   const ip=await digest(req.headers.get('CF-Connecting-IP')||'local'),now=Date.now();
   await db.prepare('INSERT INTO throttle(ip,count,until) VALUES (?,1,?) ON CONFLICT(ip) DO UPDATE SET count=CASE WHEN until<? THEN 1 ELSE count+1 END, until=CASE WHEN until<? THEN excluded.until ELSE until END').bind(ip,now+900000,now,now).run();
   const t=await db.prepare('SELECT count,until FROM throttle WHERE ip=?').bind(ip).first();if(t.count>10)return json({error:'Too many attempts. Try again in 15 minutes.'},429);
   let {password}=await body(req);if(!eq(await digest(str(password,500)),await digest(env.OWNER_PASSWORD)))return json({error:'Invalid password'},401);
   await db.prepare('DELETE FROM throttle WHERE ip=?').bind(ip).run();
   let val=(now+8*3600000)+'.'+crypto.randomUUID();return json({ok:true},200,{'Set-Cookie':cookie(val+'.'+await mac(env.SESSION_SECRET,val),28800)});
 }
 if(!await authorized(req,env))return json({error:'Sign in required'},401);
 if(p==='/api/logout'&&req.method==='POST')return json({ok:true},200,{'Set-Cookie':cookie('',0)});
 if(p==='/api/state'&&req.method==='GET'){
  const [people,notes,items,meta]=await Promise.all([all(db,'SELECT id,record FROM people'),all(db,'SELECT id,text FROM notes'),all(db,'SELECT * FROM items ORDER BY updated DESC'),all(db,'SELECT record FROM meta WHERE id=?','archive')]);
  return json({people:people.map(x=>({...JSON.parse(x.record),id:x.id})),notes,items,meta:meta.length?JSON.parse(meta[0].record):{}});
 }
 if(p==='/api/import'&&req.method==='POST'){
  let {people,meta}=await body(req);if(!Array.isArray(people)||people.length>75)return json({error:'Maximum 75 records per request'},400);
  let q=[];for(let p of people){let record={n:str(p.n),c:str(p.c),r:str(p.r),d:/^\d{4}-\d{2}-\d{2}$/.test(p.d)?p.d:'',u:profileUrl(p.u),s:str(p.s,80)||'Other / unclassified',sen:p.sen===true};if(!record.n)continue;let id=await digest(record.u.toLowerCase()||[record.n,record.c,record.d].join('|').toLowerCase());q.push(db.prepare('INSERT INTO people(id,record) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record').bind(id,JSON.stringify(record)));}
  if(meta&&typeof meta==='object'){let clean={};for(let k of ['files','endorsements','comments','commentCount','endorsementCount','companyFollows','memberActive'])if(Object.hasOwn(meta,k))clean[k]=meta[k];let value=JSON.stringify(clean);if(value.length>250000)return json({error:'Metadata too large'},400);q.push(db.prepare('INSERT INTO meta(id,record) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record').bind('archive',value))}
  if(q.length)await db.batch(q);return json({ok:true,processed:people.length});
 }
 if(p==='/api/notes'&&req.method==='POST'){let b=await body(req);if(!/^[a-f0-9]{64}$/.test(b.id)||!await db.prepare('SELECT id FROM people WHERE id=?').bind(b.id).first())return json({error:'Unknown person'},400);await db.prepare('INSERT INTO notes(id,text) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET text=excluded.text').bind(b.id,str(b.text,12000)).run();return json({ok:true})}
 if(p==='/api/items'&&req.method==='POST'){let b=await body(req),id=b.id||crypto.randomUUID();if(!/^[a-f0-9-]{36}$/.test(id)||!modules.has(b.module)||!str(b.title))return json({error:'Invalid item'},400);let source=sourceUrl(b.source);if(b.source&&!source)return json({error:'Enter a valid source URL'},400);await db.prepare('INSERT INTO items VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET module=excluded.module,title=excluded.title,detail=excluded.detail,source=excluded.source,status=excluded.status,due=excluded.due,updated=excluded.updated').bind(id,b.module,str(b.title),str(b.detail,12000),source,['Open','In progress','Done','Archived'].includes(b.status)?b.status:'Open',/^\d{4}-\d{2}-\d{2}$/.test(b.due)?b.due:'',new Date().toISOString()).run();return json({ok:true,id})}
 return json({error:'Not found'},404);
 }catch(e){return json({error:'Request could not be completed. Check input or database setup.'},500)}
}};
