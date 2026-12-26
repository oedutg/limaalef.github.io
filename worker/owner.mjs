import { manualRoutes, manualConfig } from './manual-auth.mjs';
import { catalogPublic, catalogAdmin, catalogOrderItems } from './catalog.mjs';
import { efiModes, efiTxid, efiTxidValid, efiCreateCharge, efiGetCharge, efiRegisterWebhook, efiTestConnection, efiCertBound, efiTransport } from './efi-pix.mjs';
import { botApiRoutes } from './bot-api.mjs';
// Independent administration API; no requests to the original archive.
const PREFIX = '/api/owner';
const TTL = 8 * 60 * 60;
const json = (body, status = 200, headers = {}) => Response.json(body, {status, headers: {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff', ...headers}});
const error = (message, status) => json({error:message}, status);
const now = () => Math.floor(Date.now()/1000);
const cookie = (name, value, age) => name+'='+value+'; Path=/api/owner; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
const getCookie = (r, name) => (r.headers.get('Cookie') || '').split(';').map(s=>s.trim()).find(s=>s.startsWith(name+'='))?.slice(name.length+1) || '';
const random = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), b=>b.toString(16).padStart(2,'0')).join('');
const digest = async value => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))),b=>b.toString(16).padStart(2,'0')).join('');
const decode = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)), c=>c.charCodeAt(0));
const parse = s => JSON.parse(new TextDecoder().decode(decode(s)));
const allow = env => String(env.ADMIN_EMAILS || '').split(',').map(s=>s.trim().toLowerCase()).filter(Boolean);
let keys = null, keyExpiry = 0;
const rsaAlgorithm = {name:'RSASSA-PKCS1-v1_5',hash:{name:'SHA-256'}};
async function googleKeys(kid) {
  if(keys && keyExpiry>now() && (!kid || keys.some(k=>k.kid===kid)))return keys;
  let res;
  try { res=await fetch('https://www.googleapis.com/oauth2/v3/certs',{headers:{Accept:'application/json'}}); }
  catch { throw new Error('rede_google'); }
  if(!res.ok)throw new Error('resposta_google');
  let data;
  try{data=await res.json();}catch{throw new Error('resposta_google');}
  const valid=Array.isArray(data?.keys)?data.keys.filter(k=>k && k.kty==='RSA' && typeof k.kid==='string' && typeof k.n==='string' && typeof k.e==='string' && (!k.alg||k.alg==='RS256') && (!k.use||k.use==='sig')):[];
  if(!valid.length)throw new Error('chaves');
  keys=valid;keyExpiry=now()+Math.min(3600,Number(res.headers.get('cache-control')?.match(/max-age=(\d+)/)?.[1]||300));
  return keys;
}
async function importGoogleKey(jwk){
  try{return await crypto.subtle.importKey('jwk',{kty:'RSA',n:jwk.n,e:jwk.e,alg:'RS256',ext:true},rsaAlgorithm,false,['verify']);}
  catch{throw new Error('importacao');}
}
async function googleClaims(token, env, nonce) {
  if(typeof token!=='string'||token.length>12000||!nonce)throw new Error('formato');
  const parts=token.split('.');
  if(parts.length!==3||parts.some(s=>!s||! /^[A-Za-z0-9_-]+$/.test(s)))throw new Error('formato');
  let h,p,signature;
  try{h=parse(parts[0]);p=parse(parts[1]);signature=decode(parts[2]);}catch{throw new Error('formato');}
  if(!h||!p||h.alg!=='RS256'||typeof h.kid!=='string'||!['https://accounts.google.com','accounts.google.com'].includes(p.iss))throw new Error('emissor');
  if(p.aud!==env.GOOGLE_CLIENT_ID)throw new Error('cliente');
  if(!Number.isFinite(p.exp)||p.exp<=now()||!Number.isFinite(p.iat)||p.iat>now()+60)throw new Error('validade');
  if(p.nonce!==nonce)throw new Error('desafio');
  if(p.email_verified!==true||typeof p.email!=='string'||typeof p.sub!=='string'||!p.sub)throw new Error('email');
  const jwk=(await googleKeys(h.kid)).find(k=>k.kid===h.kid);
  if(!jwk)throw new Error('chaves');
  const key=await importGoogleKey(jwk);
  let verified;
  try{verified=await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,signature,new TextEncoder().encode(parts[0]+'.'+parts[1]));}
  catch{throw new Error('verificacao');}
  if(!verified)throw new Error('assinatura');
  return p;
}
async function body(r){
  if(!r.headers.get('Content-Type')?.startsWith('application/json')) throw new Error('JSON required');
  const reader=r.body?.getReader(); if(!reader) throw new Error('Body required');
  let length=0, chunks=[];
  try { while(true){const {done,value}=await reader.read();if(done)break;length+=value.length;if(length>20000){await reader.cancel();throw new Error('Body too large');}chunks.push(value);} }
  finally{reader.releaseLock();}
  const bytes=new Uint8Array(length);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
  return JSON.parse(new TextDecoder().decode(bytes));
}
async function currentSession(r,env){
  const token=getCookie(r,'owner_session');
  if(!/^[0-9a-f]{64}$/.test(token)) return null;
  const row=await env.DB.prepare('SELECT email,expires_at FROM owner_sessions WHERE token_hash=? AND expires_at>?').bind(await digest(token),now()).first();
  return row && allow(env).includes(row.email) ? row:null;
}
const clean=(v,n)=>typeof v==='string'?v.trim().slice(0,n):'';
const safeLink=v=>{const value=clean(v,1500);if(!value)return '';try{if(value.startsWith('/')&&!value.startsWith('//'))return value;const u=new URL(value,'https://local.invalid/');if(u.protocol==='https:'&&!u.username&&!u.password)return value;}catch{}return '';};
function bannerStatus(b){return !b.enabled?'disabled':b.starts_at&&Date.parse(b.starts_at)>Date.now()?'scheduled':b.ends_at&&Date.parse(b.ends_at)<=Date.now()?'expired':'active';}
const bannerView=b=>({...b,status:bannerStatus(b),image_url:b.image_key?PREFIX+'/banners/image/'+b.image_key:''});
async function banners(env){const d=await env.DB.prepare('SELECT id,data,image_key FROM owner_banners').all();return d.results.map(r=>bannerView({...JSON.parse(r.data),id:r.id,image_key:r.image_key})).sort((a,b)=>a.sort_order-b.sort_order);}
const browseTable=kind=>kind==='competition'?'owner_browse_competitions':'owner_browse';
async function browse(env){return (await env.DB.prepare('SELECT id,kind,name,label,image,sort_order FROM owner_browse UNION ALL SELECT id,kind,name,label,image,sort_order FROM owner_browse_competitions ORDER BY sort_order,id').all()).results;}
function bannerData(input){const out={};for(const f of ['title','title_en','headline','headline_en','subtitle','subtitle_en'])out[f]=clean(input[f],160);if(!out.title||!out.headline)throw new Error('Título e destaque obrigatórios.');for(const f of ['bg_color','text_color','title_bg_color','title_text_color'])out[f]=/^#[0-9a-fA-F]{6}$/.test(input[f])?input[f]:'#1f2937';out.link_url=safeLink(input.link_url);out.enabled=!!input.enabled;out.sort_order=Math.max(0,Math.min(9999,Number(input.sort_order)||0));for(const f of ['starts_at','ends_at'])out[f]=input[f]&&Number.isFinite(Date.parse(input[f]))?new Date(input[f]).toISOString():null;if(out.starts_at&&out.ends_at&&out.ends_at<=out.starts_at)throw new Error('Período inválido.');out.image_key=/^[a-f0-9-]{36}$/.test(input.image_key||'')?input.image_key:'';return out;}
async function contentRoutes(request,env,path,method,authenticated){
 const db=env.DB;
 if(method==='GET'&&path===PREFIX+'/banners')return json({banners:(await banners(env)).filter(b=>b.status==='active')});
 if(method==='GET'&&path===PREFIX+'/browse'){const items=await browse(env);return json({teams:items.filter(i=>i.kind==='team'),commentary:items.filter(i=>i.kind==='commentary'),competitions:items.filter(i=>i.kind==='competition')});}
 const image=path.match(/^\/api\/owner\/banners\/image\/([a-f0-9-]{36})$/);
 if(method==='GET'&&image){
   const rows=(await db.prepare('SELECT mime,data FROM owner_banner_images WHERE id=? ORDER BY part').bind(image[1]).all()).results;
   if(!rows.length)return error('Imagem não encontrada.',404);
   const bytes=new Blob(rows.map(r=>new Uint8Array(r.data)),{type:rows[0].mime});
   return new Response(bytes,{headers:{'Content-Type':rows[0].mime,'X-Content-Type-Options':'nosniff','Cache-Control':'public,max-age=3600'}});
 }
 if(!authenticated)return null;
 if(path===PREFIX+'/admin/orders'&&method==='GET'){const r=await db.prepare('SELECT data FROM owner_orders ORDER BY id DESC LIMIT 500').all();return json({orders:r.results.map(x=>JSON.parse(x.data))});}
 if(path===PREFIX+'/banners/admin'&&method==='GET')return json({banners:await banners(env)});
 if(path===PREFIX+'/banners/admin/image'&&method==='POST'){
   const mime=request.headers.get('Content-Type');if(!['image/png','image/jpeg','image/webp','image/avif'].includes(mime))return error('Formato de imagem inválido.',400);
   const reader=request.body?.getReader();if(!reader)return error('Imagem ausente.',400);
   const chunks=[];let total=0;try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>4*1024*1024){await reader.cancel();return error('Imagem maior que 4 MB.',413);}chunks.push(value);}}finally{reader.releaseLock();}
   if(!total)return error('Imagem vazia.',400);const bytes=new Uint8Array(total);let offset=0;for(const ch of chunks){bytes.set(ch,offset);offset+=ch.length;}
   const id=crypto.randomUUID();const statements=[];for(let i=0;i<total;i+=128*1024){const p=bytes.slice(i,i+128*1024);statements.push(db.prepare('INSERT INTO owner_banner_images(id,part,mime,data) VALUES(?,?,?,?)').bind(id,i/(128*1024),mime,p.buffer));}
   await db.batch(statements);return json({image_key:id,image_url:PREFIX+'/banners/image/'+id},201);
 }
 const bm=path.match(/^\/api\/owner\/banners\/admin\/([a-f0-9-]{36})$/);
 if((path===PREFIX+'/banners/admin'&&method==='POST')||(bm&&method==='PUT')){
   let b;try{b=bannerData(await body(request));}catch(e){return error('Informe título, destaque e período válido.',400);}
   if(b.image_key&&!await db.prepare('SELECT id FROM owner_banner_images WHERE id=? LIMIT 1').bind(b.image_key).first())return error('Imagem não encontrada.',400);
   const id=bm?bm[1]:crypto.randomUUID();const old=bm?await db.prepare('SELECT image_key FROM owner_banners WHERE id=?').bind(id).first():null;if(bm&&!old)return error('Banner inexistente.',404);
   await db.prepare('INSERT INTO owner_banners(id,data,image_key) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data,image_key=excluded.image_key').bind(id,JSON.stringify(b),b.image_key).run();
   if(old?.image_key&&old.image_key!==b.image_key)await db.prepare('DELETE FROM owner_banner_images WHERE id=? AND NOT EXISTS(SELECT 1 FROM owner_banners WHERE image_key=?)').bind(old.image_key,old.image_key).run();
   return json({banner:bannerView({...b,id})},bm?200:201);
 }
 if(bm&&method==='DELETE'){const old=await db.prepare('SELECT image_key FROM owner_banners WHERE id=?').bind(bm[1]).first();if(!old)return error('Banner inexistente.',404);await db.batch([db.prepare('DELETE FROM owner_banners WHERE id=?').bind(bm[1]),db.prepare('DELETE FROM owner_banner_images WHERE id=? AND NOT EXISTS(SELECT 1 FROM owner_banners WHERE image_key=?)').bind(old.image_key,old.image_key)]);return json({ok:true});}
 if(path===PREFIX+'/browse/admin'&&method==='GET')return json({items:await browse(env)});
 if(path===PREFIX+'/browse/admin'&&method==='POST'){const x=await body(request);const kind=x.kind,name=clean(x.name,100),label=clean(x.label,60),image=safeLink(x.image);if(!['team','commentary','competition'].includes(kind)||!name)return error('Item inválido.',400);const exists=await db.prepare('SELECT id FROM '+browseTable(kind)+' WHERE kind=? AND name=? COLLATE NOCASE').bind(kind,name).first();if(exists)return error('Item já cadastrado.',409);await db.prepare('INSERT INTO '+browseTable(kind)+'(kind,name,label,image,sort_order) VALUES(?,?,?,?,(SELECT COALESCE(MAX(sort_order),-1)+1 FROM '+browseTable(kind)+' WHERE kind=?))').bind(kind,name,label,image,kind).run();return json({ok:true},201);}
 if(path===PREFIX+'/browse/admin/reorder'&&method==='POST'){const x=await body(request);if(!['team','commentary','competition'].includes(x.kind)||!Array.isArray(x.ids)||x.ids.length>200||!x.ids.every(Number.isInteger)||new Set(x.ids).size!==x.ids.length)return error('Ordem inválida.',400);const current=(await browse(env)).filter(i=>i.kind===x.kind).map(i=>i.id);if(current.length!==x.ids.length||current.some(id=>!x.ids.includes(id)))return error('Lista alterada, atualize.',409);if(x.ids.length)await db.batch(x.ids.map((id,i)=>db.prepare('UPDATE '+browseTable(x.kind)+' SET sort_order=? WHERE id=? AND kind=?').bind(i,id,x.kind)));return json({ok:true});}
 const br=path.match(/^\/api\/owner\/browse\/admin\/(?:(competition)\/)?(\d+)$/);
 if(br&&method==='PUT'){const x=await body(request);const r=await db.prepare('UPDATE '+browseTable(br[1])+' SET label=?,image=? WHERE id=?').bind(clean(x.label,60),safeLink(x.image),+br[2]).run();return r.meta.changes?json({ok:true}):error('Item inexistente.',404);}
 if(br&&method==='DELETE'){await db.prepare('DELETE FROM '+browseTable(br[1])+' WHERE id=?').bind(+br[2]).run();return json({ok:true});}
 if(method==='GET'&&path.startsWith(PREFIX+'/v2/admin/lookup/'))return json({data:[]});
 return null;
}

async function siteSession(r,env){
 const token=getCookie(r,'site_session');
 if(!/^[a-f0-9]{64}$/.test(token))return null;
 const row=await env.DB.prepare('SELECT google_sub,profile,expires_at FROM owner_site_sessions WHERE token_hash=? AND expires_at>?').bind(await digest(token),now()).first();
 return row?{sub:row.google_sub,user:JSON.parse(row.profile),expiresAt:row.expires_at}:null;
}
async function siteAuth(r,env,path,method){
 const db=env.DB;
 if(path===PREFIX+'/site/providers'&&method==='GET')return json(manualConfig(env));
 const manual=await manualRoutes(r,env,path,method,body,async ({sub,user})=>{
  const token=random(),expiresAt=now()+TTL;
  await db.batch([db.prepare('DELETE FROM owner_site_sessions WHERE expires_at<=?').bind(now()),db.prepare('INSERT INTO owner_site_sessions(token_hash,google_sub,profile,expires_at) VALUES(?,?,?,?)').bind(await digest(token),sub,JSON.stringify(user),expiresAt)]);
  return {data:{user,expiresAt},cookie:cookie('site_session',token,TTL)};
 });
 if(manual)return manual;
 if(path===PREFIX+'/site/config'&&method==='GET'){
  const nonce=random();
  await db.batch([db.prepare('DELETE FROM owner_login_challenges WHERE expires_at<=?').bind(now()),db.prepare('INSERT INTO owner_login_challenges(nonce_hash,expires_at) VALUES(?,?)').bind(await digest('site:'+nonce),now()+600)]);
  return json({clientId:env.GOOGLE_CLIENT_ID,nonce});
 }
 if(path===PREFIX+'/site/login'&&method==='POST'){
  let input;try{input=await body(r);}catch{return error('Solicitação inválida.',400);}
  const nonce=input.nonce;
  // O nonce retornado pelo Google é assinado e vinculado ao desafio único no D1.\n  // Não dependa de um cookie de desafio que o navegador pode descartar durante o login.\n  if(typeof nonce!=='string'||!/^[a-f0-9]{64}$/.test(nonce))return error('Desafio de login ausente. Recarregue a página.',401);
  const hash=await digest('site:'+nonce);
  if(!await db.prepare('SELECT nonce_hash FROM owner_login_challenges WHERE nonce_hash=? AND expires_at>?').bind(hash,now()).first())return error('Desafio de login expirado ou já usado. Tente novamente.',401);
  let claims;try{claims=await googleClaims(input.credential,env,nonce);}catch(e){return error('Não foi possível verificar a conta Google ('+e.message+').',401);}
  const consumed=await db.prepare('DELETE FROM owner_login_challenges WHERE nonce_hash=? AND expires_at>?').bind(hash,now()).run();
  if(!consumed.meta.changes)return error('Login já utilizado. Tente novamente.',401);
  const email=claims.email.toLowerCase(), user={email,name:clean(claims.name,120)||email,picture:'',provider:'google',isAdmin:allow(env).includes(email)};
  try{const p=new URL(claims.picture);if(p.protocol==='https:'&&(p.hostname==='googleusercontent.com'||p.hostname.endsWith('.googleusercontent.com')))user.picture=p.href;}catch{}
  const token=random(), expiresAt=now()+TTL;
  await db.batch([db.prepare('DELETE FROM owner_site_sessions WHERE expires_at<=?').bind(now()),db.prepare('INSERT INTO owner_site_sessions(token_hash,google_sub,profile,expires_at) VALUES(?,?,?,?)').bind(await digest(token),claims.sub,JSON.stringify(user),expiresAt)]);
  return json({user,expiresAt},200,{'Set-Cookie':cookie('site_session',token,TTL)});
 }
 if(path===PREFIX+'/site/session'&&method==='GET'){const s=await siteSession(r,env);return s?json({user:s.user,expiresAt:s.expiresAt}):error('Sessão expirada.',401);}
 if(path===PREFIX+'/site/logout'&&method==='POST'){
  const token=getCookie(r,'site_session');if(/^[a-f0-9]{64}$/.test(token))await db.prepare('DELETE FROM owner_site_sessions WHERE token_hash=?').bind(await digest(token)).run();
  return json({ok:true},200,{'Set-Cookie':cookie('site_session','',0)});
 }
 return null;
}
const orderStatuses=['pending','processing','ready','completed','expired','cancelled'];
function orderView(order,admin=false){
 const o=structuredClone(order),released=releasedOrder(o);
 const showLinks=released&&['ready','completed'].includes(o.status);
 o.access={paid:released,showLinks,showPayment:false,showValues:false};
 if(!admin&&o.payment){delete o.payment.attempt;delete o.payment.startedAt;}
 o.items=(o.items||[]).map((item,index)=>{
  if(item.link){const link=item.link;
   if(admin){if(link.url)item.link.proxyUrl=downloadPath(o.id,index,'admin');}
   else {item.link={disabled:!!link.disabled,expiresAt:link.expiresAt||null};if(isUsableLink(o,link))item.link.proxyUrl=downloadPath(o.id,index,'owner');}
  }
  return item;
 });
 return o;
}
function buildOrder(input,session){
 if(!input||!Array.isArray(input.items)||!input.items.length||input.items.length>30)throw Error('Selecione de 1 a 30 itens.');
 const seen=new Set();
 const items=input.items.map(i=>{
  const id=clean(String(i?.id??''),160),sport=clean(i?.sport,25);
  if(!/^[A-Za-z0-9_.:-]+$/.test(id)||!['football','multisport','motor','carnaval','allsports'].includes(sport))throw Error('Item inválido.');
  const k=sport+':'+id;if(seen.has(k))throw Error('Item duplicado.');seen.add(k);
  return {id,sport,label:clean(i.label,250),date:clean(i.date,100),meta:clean(i.meta,250),station:clean(i.station,120),link:null};
 });
 const channel=input.contact?.channel,value=clean(input.contact?.value,250);
 if(!['email','whatsapp','telegram','bluesky','x'].includes(channel)||!value)throw Error('Contato inválido.');
 const createdAt=new Date().toISOString();
 return {id:'ORD-'+crypto.randomUUID(),user:session.user,contact:{channel,value},lang:clean(input.lang,12)||'pt-BR',items,notes:clean(input.notes,2000),status:'pending',createdAt,updatedAt:createdAt,paymentAccessGranted:false,paymentExternal:false};
}
async function publicOrders(r,env,path,method){
 const match=path.match(/^\/api\/owner\/orders\/(ORD-[a-f0-9-]{36})$/);
 if(!(path===PREFIX+'/orders'&&['GET','POST'].includes(method))&&!(match&&method==='GET'))return null;
 const s=await siteSession(r,env);if(!s)return error('Faça login para continuar.',401);
 const db=env.DB;
 if(path===PREFIX+'/orders'&&method==='POST'){
  let o;try{o=buildOrder(await body(r),s);o.items=await catalogOrderItems(env,o.items);}catch(e){return error(e.message,400);}
  await db.batch([db.prepare('INSERT INTO owner_orders(id,data) VALUES(?,?)').bind(o.id,JSON.stringify(o)),db.prepare('INSERT INTO owner_order_identity(order_id,google_sub,created_at) VALUES(?,?,?)').bind(o.id,s.sub,now())]);
  return json({orderId:o.id,linksAvailable:false},201);
 }
 if(match){
  const row=await db.prepare('SELECT o.data FROM owner_orders o JOIN owner_order_identity i ON i.order_id=o.id WHERE o.id=? AND i.google_sub=?').bind(match[1],s.sub).first();
  return row?json(await pricedOrder(env,orderView(JSON.parse(row.data)),await paymentConfig(env))):error('Pedido não encontrado.',404);
 }
 const rows=await db.prepare('SELECT o.data FROM owner_order_identity i JOIN owner_orders o ON o.id=i.order_id WHERE i.google_sub=? ORDER BY i.created_at DESC LIMIT 500').bind(s.sub).all();
 return json({orders:rows.results.map(x=>orderView(JSON.parse(x.data)))});
}
function linkExpiry(hours){
 if(hours===null||hours===0)return null;
 if(!Number.isInteger(hours)||hours<0||hours>8760)throw Error('Validade inválida.');
 return new Date(Date.now()+hours*3600000).toISOString();
}
async function adminOrders(r,env,path,method){
 const m=path.match(/^\/api\/owner\/orders\/(ORD-[a-f0-9-]{36})(?:\/(admin|item\/(\d+)\/link|links\/(disable-all|activate-all)))?$/);
 if(!m)return null;
 const db=env.DB,id=m[1],suffix=m[2],row=await db.prepare('SELECT data FROM owner_orders WHERE id=?').bind(id).first();
 if(!row)return error('Pedido não encontrado.',404);
 const o=JSON.parse(row.data);
 if(method==='GET'&&suffix==='admin')return json(await pricedOrder(env,orderView(o,true),await paymentConfig(env)));
 if(method==='DELETE'&&!suffix){if(activePayment(o.payment))return error('Pedido com transação vinculada não pode ser excluído.',409);await db.batch([db.prepare('DELETE FROM owner_order_identity WHERE order_id=?').bind(id),db.prepare('DELETE FROM owner_orders WHERE id=?').bind(id)]);return json({success:true});}
 if(method!=='PUT')return error('Método inválido.',405);
 let input={};try{if(r.body)input=await body(r);if(!input||typeof input!=='object'||Array.isArray(input))throw Error('Dados inválidos.');
  if(!suffix){
   const allowed=['status','paymentAccessGranted','paymentAmount','paymentDiscount','externalDue','paymentExternal','externalPayment'];
   if(!Object.keys(input).length||Object.keys(input).some(k=>!allowed.includes(k)))return error('Configuração inválida.',400);
   if(activePayment(o.payment)&&Object.keys(input).some(k=>['paymentAmount','paymentDiscount','externalDue','paymentExternal','externalPayment','paymentAccessGranted'].includes(k)))return error('Existe uma transação vinculada; não altere os valores ou forma de pagamento.',409);
   if(activePayment(o.payment)&&['creating','pending'].includes(o.payment.status)&&'status'in input&&input.status!=='ready')return error('Aguarde a conclusão do pagamento antes de alterar o status.',409);
   if('paymentExternal'in input){if(typeof input.paymentExternal!=='boolean')throw Error('Forma inválida.');o.paymentExternal=input.paymentExternal;}
   if('externalPayment'in input){
    const x=input.externalPayment;
    if(!o.paymentExternal)throw Error('Ative o pagamento externo primeiro.');
    if(x===null)delete o.externalPayment;
    else{
     const amount=monetary(x.amount),currency=currencyCode(x.currency),paidAt=new Date(x.paidAt);
     const due=(await orderPricing(db,o,await pricingGlobals(db))).paypal;
     if(amount<=0||currency!==due.currency||amount<due.amount||!Number.isFinite(paidAt.getTime())||paidAt.getTime()>Date.now()+60000)throw Error('Valor, moeda ou data inválidos.');
     o.externalPayment={amount,currency,paidAt:paidAt.toISOString(),reference:clean(x.reference,100),recordedBy:'admin:manual',recordedAt:new Date().toISOString()};
    }
   }
   if('status'in input){if(!orderStatuses.includes(input.status))throw Error('Status inválido.');o.status=input.status;}
   if('paymentAccessGranted'in input){if(typeof input.paymentAccessGranted!=='boolean')throw Error('Acesso inválido.');o.paymentAccessGranted=input.paymentAccessGranted;}
   if('paymentAmount'in input)o.paymentAmount=monetary(input.paymentAmount);
   if('paymentDiscount'in input)o.paymentDiscount=monetary(input.paymentDiscount);
   if((o.paymentDiscount||0)>(o.paymentAmount||0))throw Error('O desconto não pode superar o valor.');
   if('externalDue'in input){const x=input.externalDue;if(x===null)o.externalDue=null;else {const amount=monetary(x.amount),discount=monetary(x.discount||0);if(amount<=0||discount>amount)throw Error('Valor externo inválido.');o.externalDue={amount,discount,currency:currencyCode(x.currency)};}}
  }else if(m[3]!==undefined){
   const item=o.items[Number(m[3])];if(!item)throw Error('Item não encontrado.');
   if(input.remove===true)item.link=null;
   else{
    const l={...(item.link||{disabled:true,expiresAt:null})};
    if('gdrive_id'in input&&input.gdrive_id)return error('Integração Google Drive ainda indisponível.',501);
    if('url'in input){const u=new URL(input.url);if(u.protocol!=='https:'||u.username||u.password)throw Error('Informe um link HTTPS válido.');l.url=u.href;}
    if(!l.url)throw Error('Informe um link primeiro.');
    if('disabled'in input){if(typeof input.disabled!=='boolean')throw Error('Estado inválido.');l.disabled=input.disabled;}
    if('expiry_hours'in input)l.expiresAt=linkExpiry(input.expiry_hours);
    item.link=l;
   }
  }else if(m[4])for(const item of o.items){if(item.link){item.link.disabled=m[4]==='disable-all';if(m[4]==='activate-all')item.link.expiresAt=linkExpiry(input.expiry_hours??0);}}
  else return error('Operação indisponível.',501);
 }catch(e){return error(e.message,400);}
 o.updatedAt=new Date().toISOString();
 const result=await db.prepare('UPDATE owner_orders SET data=? WHERE id=? AND data=?').bind(JSON.stringify(o),id,row.data).run();
 return result.meta.changes?json({success:true}):error('Pedido alterado. Atualize a página.',409);
}

function profilePicture(value){
 try{const p=new URL(value);return p.protocol==='https:'&&(p.hostname==='googleusercontent.com'||p.hostname.endsWith('.googleusercontent.com'))?p.href:'';}catch{return '';}
}
const settingsDefaults={mp:{base_amount:0,fee_percent:0,currency:'BRL'},paypal:{base_amount:0,fee_percent:0,currency:'USD'}};
async function setting(db,key,fallback){
 const row=await db.prepare('SELECT data FROM owner_admin_settings WHERE key=?').bind(key).first();
 return row?{...fallback,...JSON.parse(row.data)}:{...fallback};
}
async function saveSetting(db,key,data){await db.prepare('INSERT INTO owner_admin_settings(key,data) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET data=excluded.data').bind(key,JSON.stringify(data)).run();}
function monetary(v){if(typeof v!=='number'&&typeof v!=='string')throw Error('Valor inválido.');if(typeof v==='string'&&!v.trim())throw Error('Valor inválido.');const n=Number(v);if(!Number.isFinite(n)||n<0||n>1000000)throw Error('Valor inválido.');return Math.round(n*100)/100;}
function currencyCode(v){if(typeof v!=='string'||!/^[A-Z]{3}$/.test(v))throw Error('Moeda inválida.');return v;}
const grossAmount=(base,fee)=>Math.round(base/(1-fee/100)*100)/100;
async function pricingGlobals(db){return {mp:await setting(db,'mp',settingsDefaults.mp),paypal:await setting(db,'paypal',settingsDefaults.paypal)};}
function pricingInput(input){
 const out={mp:{},paypal:{}};
 for(const key of ['mp','paypal']){
  const src=input[key];if(!src||typeof src!=='object'||Array.isArray(src))throw Error('Valores inválidos.');
  for(const f of ['base_amount','discount'])if(src[f]!==''&&src[f]!=null)out[key][f]=monetary(src[f]);
  if(key==='paypal'&&src.currency)out[key].currency=currencyCode(src.currency);
 }
 return out;
}

const paymentModes=['sandbox','live'];
const paymentEncoder=new TextEncoder();
const validObject=x=>!!x&&typeof x==='object'&&!Array.isArray(x);
const encodeBytes=x=>btoa(String.fromCharCode(...new Uint8Array(x)));
const credentialSlot=slot=>'payment_credentials_v1_'+slot;
async function paymentKey(env){
 const s=env.PAYMENT_CREDENTIALS_KEY;
 if(typeof s!=='string'||! /^[a-f0-9]{64}$/.test(s))throw new Error('Armazenamento seguro de credenciais indisponível.');
 return crypto.subtle.importKey('raw',Uint8Array.from(s.match(/../g),x=>parseInt(x,16)),'AES-GCM',false,['encrypt','decrypt']);
}
const paymentAlg=(slot,iv)=>({name:'AES-GCM',iv,additionalData:paymentEncoder.encode(credentialSlot(slot))});
async function readPaymentCredentials(env,slot){
 const row=await setting(env.DB,credentialSlot(slot),{});
 if(!row.ciphertext)return {};
 try{
  const plain=await crypto.subtle.decrypt(paymentAlg(slot,decode(row.iv)),await paymentKey(env),decode(row.ciphertext));
  return JSON.parse(new TextDecoder().decode(plain));
 }catch{throw new Error('Não foi possível acessar as credenciais protegidas.');}
}
function settingStatement(db,key,data){return db.prepare('INSERT INTO owner_admin_settings(key,data) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET data=excluded.data').bind(key,JSON.stringify(data));}
async function encryptedPaymentStatement(env,slot,data){
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const ciphertext=await crypto.subtle.encrypt(paymentAlg(slot,iv),await paymentKey(env),paymentEncoder.encode(JSON.stringify(data)));
 return settingStatement(env.DB,credentialSlot(slot),{iv:encodeBytes(iv),ciphertext:encodeBytes(ciphertext)});
}
function credentialValue(x){
 if(typeof x!=='string'||! /^[!-~]{1,1024}$/.test(x.trim()))throw new Error('Formato de credencial inválido.');
 return x.trim();
}
function credentialPatch(old,input,fields){
 if(!validObject(input)||Object.keys(input).some(k=>!fields.includes(k)))throw new Error('Campos de credencial inválidos.');
 const next={...old};
 for(const k of fields)if(k in input)next[k]=credentialValue(input[k]);
 return next;
}
const maskPayment=x=>x?'••••'+x.slice(-4):'';
const paypalMeta=x=>({configured:!!(x.client_id&&x.client_secret),client_id_masked:maskPayment(x.client_id),webhook_id_set:!!x.webhook_id,webhook_id_masked:maskPayment(x.webhook_id)});
async function paypalView(env,site,stored){
 return {mode:paymentModes.includes(site.mode)?site.mode:'sandbox',site_url:site.site_url,webhook_url:site.site_url+PREFIX+'/webhooks/paypal/'+(paymentModes.includes(site.mode)?site.mode:'sandbox'),updated_at:site.updated_at||null,updated_by:site.updated_by||'',payments_enabled:!!(stored[site.mode||'sandbox']?.client_id&&stored[site.mode||'sandbox']?.client_secret&&stored[site.mode||'sandbox']?.webhook_id),sandbox:paypalMeta(stored.sandbox),live:paypalMeta(stored.live)};
}
async function testPaymentConnection(env,slot,origin){
 const x=await readPaymentCredentials(env,slot);
 if(slot==='mp'){
  if(!x.mp_access_token)return error('Salve o Access Token primeiro.',400);
  let res;
  try{
   res=await fetch('https://api.mercadopago.com/v1/payment_methods',{headers:{Authorization:'Bearer '+x.mp_access_token,Accept:'application/json'},redirect:'manual',signal:AbortSignal.timeout(15000)});
  }catch(e){return error(e?.name==='TimeoutError'||e?.name==='AbortError'?'Mercado Pago não respondeu em 15 segundos. Tente novamente.':'O Worker não conseguiu conectar à API do Mercado Pago. Tente novamente.',502);}
  if(res.status===401||res.status===403)return error('Mercado Pago recusou o Access Token (HTTP '+res.status+'). Confira a credencial e o ambiente da aplicação.',422);
  if(res.status===429)return error('Limite de consultas do Mercado Pago. Tente novamente mais tarde.',429);
  if(!res.ok)return error('Mercado Pago retornou HTTP '+res.status+'. Tente novamente.',502);
  let methods;
  try{methods=await res.json();}catch{return error('Resposta inesperada da API do Mercado Pago.',502);}
  if(!Array.isArray(methods))return error('Não foi possível identificar os meios de pagamento da conta.',502);
  const pix=methods.some(m=>m?.id==='pix'&&m.status==='active');
  return json({ok:true,pix,webhook_configured:!!x.mp_webhook_secret});
 }
 if(!x.client_id||!x.client_secret)return error('Salve as credenciais deste ambiente primeiro.',400);
 const host=slot==='sandbox'?'https://api-m.sandbox.paypal.com':'https://api-m.paypal.com';
 let token;
 try{
  token=await fetch(host+'/v1/oauth2/token',{method:'POST',headers:{Authorization:'Basic '+btoa(x.client_id+':'+x.client_secret),'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},body:'grant_type=client_credentials',redirect:'manual',signal:AbortSignal.timeout(15000)});
 }catch(e){return error(e?.name==='TimeoutError'||e?.name==='AbortError'?'PayPal não respondeu em 15 segundos. Tente novamente.':'O Worker não conseguiu conectar à API do PayPal. Tente novamente.',502);}
 if(token.status===401||token.status===403)return error('PayPal recusou as credenciais (HTTP '+token.status+'). Confira Client ID, Client Secret e ambiente.',422);
 if(token.status===429)return error('Limite de consultas do PayPal. Tente novamente mais tarde.',429);
 if(!token.ok)return error('API de autenticação PayPal retornou HTTP '+token.status+'. Tente novamente.',502);
 let access;
 try{access=(await token.json()).access_token;}catch{return error('Resposta de autenticação PayPal inválida.',502);}
 if(typeof access!=='string'||!access)return error('Resposta de autenticação PayPal inválida.',502);
 if(!x.webhook_id)return json({ok:true,webhook:'not_set'});
 let wh;
 try{wh=await fetch(host+'/v1/notifications/webhooks/'+encodeURIComponent(x.webhook_id),{headers:{Authorization:'Bearer '+access,Accept:'application/json'},redirect:'manual',signal:AbortSignal.timeout(15000)});}
 catch{return error('Credenciais aceitas, mas o Worker não conseguiu consultar o webhook.',502);}
 if(wh.status===404)return json({ok:true,webhook:'not_found'});
 if(!wh.ok)return error('Credenciais aceitas, mas a consulta do webhook retornou HTTP '+wh.status+'. Confira o Webhook ID e permissões.',wh.status===429?429:502);
 let info;
 try{info=await wh.json();}catch{return error('Credenciais aceitas, mas a resposta do webhook é inválida.',502);}
 if(!info||typeof info!=='object'||!Array.isArray(info.event_types))return error('Credenciais aceitas, mas a resposta do webhook é inválida.',502);
 const events=info.event_types;
 const names=events.map(e=>e.name);
 return json({ok:true,webhook:'ok',url_matches:info.url===origin+PREFIX+'/webhooks/paypal/'+slot,missing_events:names.includes('*')?[]:['CHECKOUT.ORDER.APPROVED','PAYMENT.CAPTURE.COMPLETED'].filter(n=>!names.includes(n))});
}

const orderIdValid=x=>typeof x==='string'&&/^ORD-[a-f0-9-]{36}$/.test(x);
const providerIdValid=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(x);
const paymentPaid=o=>o.payment?.status==='approved'&&o.payment.live===true;
const releasedOrder=o=>!!o.paymentAccessGranted||!!o.externalPayment||paymentPaid(o);
async function hasOpenPayment(db,provider,mode){
 const efi=provider==='efi',q="SELECT id FROM owner_orders WHERE json_extract(data,'$.payment.provider')=? AND json_extract(data,'$.payment.status') IN ('creating','pending')"+(mode?" AND json_extract(data,'$.payment.mode')=?":"")+(efi?" AND (json_extract(data,'$.payment.expiresAt') IS NULL OR json_extract(data,'$.payment.expiresAt')>=?)":"")+" LIMIT 1";
 return !!await db.prepare(q).bind(provider,...(mode?[mode]:[]),...(efi?[new Date().toISOString()]:[])).first();
}
const activePayment=p=>p&&['creating','pending','approved','test_approved'].includes(p.status);
const paymentHost=m=>m==='sandbox'?'https://api-m.sandbox.paypal.com':'https://api-m.paypal.com';
const cents=x=>Math.round(Number(x)*100);
const supportedCurrencies=['AUD','BRL','CAD','CHF','CZK','DKK','EUR','GBP','HKD','ILS','MXN','NOK','NZD','PHP','PLN','SEK','SGD','THB','USD'];
async function paymentConfig(env){
 const [mp,globals,site]=await Promise.all([readPaymentCredentials(env,'mp'),pricingGlobals(env.DB),setting(env.DB,'paypal_site',{mode:'sandbox'})]);
 const mode=paymentModes.includes(site.mode)?site.mode:'sandbox',paypal=await readPaymentCredentials(env,mode);
 return {mp:!!(mp.mp_access_token&&mp.mp_webhook_secret&&globals.mp.mp_public_key),paypal:!!(paypal.client_id&&paypal.client_secret&&paypal.webhook_id),mode,globals};
}
async function orderPricing(db,o,globals){
 const row=o.user.provider!=='google'?null:await db.prepare('SELECT data FROM owner_user_pricing WHERE email=?').bind(o.user.email.toLowerCase()).first();
 const user=row?JSON.parse(row.data):{},n=o.items.length;
 const make=(k,custom,discount,currency)=>{
  const g=globals[k],u=user[k]||{},base=u.base_amount>0?u.base_amount:g.base_amount;
  const subtotal=k==='mp'?o.items.reduce((sum,i)=>sum+(Number.isSafeInteger(i.catalogPriceCents)&&i.catalogPriceCents>0?i.catalogPriceCents:cents(base)),0)/100:base*n;
  const amount=custom??grossAmount(subtotal,g.fee_percent),disc=Math.min(amount,discount??((u.discount||0)*n));
  return {amount:Math.max(0,(cents(amount)-cents(disc))/100),discount:cents(disc)/100,currency:currency||u.currency||g.currency,fee:g.fee_percent};
 };
 return {mp:make('mp',o.paymentAmount,o.paymentDiscount,'BRL'),paypal:make('paypal',o.externalDue?.amount,o.externalDue?.discount,o.externalDue?.currency)};
}
async function efiUsable(env){
 try{
  const cfg=await setting(env.DB,'efi',efiDefault);
  if(!cfg.enabled||!efiCertBound(env))return false;
  const cred=await readPaymentCredentials(env,'efi');
  return !!(cred.client_id&&cred.client_secret&&cred.pix_key&&cred.webhook_secret);
 }catch{return false;}
}
async function pricedOrder(env,o,config){
 const p=await orderPricing(env.DB,o,config.globals),saved=o.payment;
 if(saved&&activePayment(saved)&&saved.quote)p[saved.provider==='paypal'?'paypal':'mp']=saved.quote;
 o.valueEffective={method:'mercadopago',...p.mp};o.platformFeePercent=p.mp.fee;
 o.externalDueEffective=p.paypal;o.externalFeePercent=p.paypal.fee;
 const eligible=o.status==='ready'&&!releasedOrder(o);
 const allowedPaypal=config.paypal&&(config.mode==='live'||(o.user.provider==='google'&&allow(env).includes(o.user.email.toLowerCase())));
 const efiEnabled=await efiUsable(env);
 const pixProvider=efiEnabled?'efi':(config.mp?'mercadopago':null);
 o.efiEnabled=efiEnabled;
 o.pixProvider=pixProvider;
 o.paypalEnabled=allowedPaypal;
 o.paypalMode=config.mode;
 o.paymentAvailable=o.paymentExternal?allowedPaypal:!!pixProvider;
 o.access={paid:releasedOrder(o),showLinks:releasedOrder(o)&&['ready','completed'].includes(o.status),showPayment:eligible&&(o.paymentExternal?allowedPaypal&&p.paypal.amount>0:!!pixProvider&&p.mp.amount>0),showValues:eligible||releasedOrder(o)};
 return o;
}
async function paymentFetch(url,opts={}){
 let res;
 try{res=await fetch(url,{...opts,redirect:'manual',signal:AbortSignal.timeout(20000)});}
 catch(e){throw new Error(e?.name==='TimeoutError'||e?.name==='AbortError'?'provider_timeout':'provider_network');}
 if(!res.ok){
  const e=new Error('provider_error');e.providerStatus=res.status;
  // Only allow structured numeric error codes, never echo raw provider messages or payer data.
  try{const d=await res.json();e.providerCode=(d.cause||[]).map(x=>String(x.code)).find(v=>/^\d{1,8}$/.test(v))||'';}catch{}
  throw e;
 }
 try{return await res.json();}catch{throw new Error('provider_json');}
}
async function ppToken(env,mode){
 const c=await readPaymentCredentials(env,mode);
 if(!c.client_id||!c.client_secret)throw new Error('provider_credentials');
 const data=await paymentFetch(paymentHost(mode)+'/v1/oauth2/token',{method:'POST',headers:{Authorization:'Basic '+btoa(c.client_id+':'+c.client_secret),'Content-Type':'application/x-www-form-urlencoded'},body:'grant_type=client_credentials'});
 if(typeof data.access_token!=='string'||!data.access_token)throw new Error('provider_token');
 return data.access_token;
}
async function ppCall(env,mode,path,opts={},token){
 return paymentFetch(paymentHost(mode)+path,{...opts,headers:{Authorization:'Bearer '+(token||await ppToken(env,mode)),'Content-Type':'application/json',...opts.headers}});
}
async function mpCall(env,path,opts={}){
 const c=await readPaymentCredentials(env,'mp');
 if(!c.mp_access_token)throw new Error('provider_credentials');
 return paymentFetch('https://api.mercadopago.com'+path,{...opts,headers:{Authorization:'Bearer '+c.mp_access_token,'Content-Type':'application/json',...opts.headers}});
}
async function paymentRow(db,id,sub){
 return sub?db.prepare('SELECT o.data FROM owner_orders o JOIN owner_order_identity i ON o.id=i.order_id WHERE o.id=? AND i.google_sub=?').bind(id,sub).first():db.prepare('SELECT data FROM owner_orders WHERE id=?').bind(id).first();
}
async function paymentRowByProvider(db,provider,id,sub){
 const col=provider==='paypal'?'paypalOrderId':'mpPaymentId';
 const q="SELECT o.data FROM owner_orders o "+(sub?'JOIN owner_order_identity i ON o.id=i.order_id ':'')+"WHERE json_extract(o.data,'$.payment."+col+"')=?"+(sub?' AND i.google_sub=?':'');
 return db.prepare(q).bind(...(sub?[id,sub]:[id])).first();
}
async function updatePayment(db,id,attempt,fn){
 for(let i=0;i<5;i++){
  const row=await paymentRow(db,id);if(!row)throw new Error('order_missing');
  const o=JSON.parse(row.data);
  if(o.payment?.attempt!==attempt)throw new Error('payment_changed');
  const changed=fn(o);
  if(changed===false)return o;
  o.updatedAt=new Date().toISOString();
  const res=await db.prepare('UPDATE owner_orders SET data=? WHERE id=? AND data=?').bind(JSON.stringify(o),id,row.data).run();
  if(res.meta.changes)return o;
 }
 throw new Error('payment_conflict');
}
const safeApproveUrl=(url,mode)=>{
 try{const u=new URL(url);return u.protocol==='https:'&&u.hostname===(mode==='sandbox'?'www.sandbox.paypal.com':'www.paypal.com')&&!u.username&&!u.password?u.href:null;}catch{return null;}
};
function cpfValid(value){
 if(typeof value!=='string'||!/^\d{11}$/.test(value)||/^(\d)\1{10}$/.test(value))return false;
 for(let n=9;n<=10;n++){let sum=0;for(let i=0;i<n;i++)sum+=Number(value[i])*(n+1-i);if(((sum*10)%11)%10!==Number(value[n]))return false;}return true;
}
const makePaymentResponse=p=>p.provider==='paypal'?{approveUrl:p.approveUrl,token:p.paypalOrderId,status:p.status}:{paymentId:p.mpPaymentId,pixCopyPaste:p.pixCopyPaste,pixQrBase64:p.pixQrBase64,amount:p.quote.amount,expiresAt:p.expiresAt,status:p.status};
const statusResponse=o=>({paid:paymentPaid(o),status:o.payment?.status||'pending',test:o.payment?.status==='test_approved'});
async function reservePayment(env,r,o,row,provider,config,quote){
 const old=o.payment;
 if(activePayment(old)){
  if(old.provider!==provider)throw new Error('payment_changed');
  if(old.status==='approved'||old.status==='test_approved')return old;
  if(old.status==='pending')return old;
  if(old.provider!=='mercadopago'&&Date.now()-old.startedAt>60*60*1000)throw new Error('payment_review');
  return old;
 }
 const p={provider,attempt:crypto.randomUUID(),status:'creating',startedAt:Date.now(),quote,...(provider==='paypal'?{mode:config.mode}:{})};
 o.payment=p;o.updatedAt=new Date().toISOString();
 const result=await env.DB.prepare('UPDATE owner_orders SET data=? WHERE id=? AND data=?').bind(JSON.stringify(o),o.id,row.data).run();
 if(!result.meta.changes)throw new Error('payment_conflict');
 return p;
}
async function syncMp(env,o,data){
 const p=o.payment;
 if(p.provider!=='mercadopago'||String(data.id)!==String(p.mpPaymentId)||data.external_reference!==o.id||data.currency_id!=='BRL'||data.payment_method_id!=='pix'||cents(data.transaction_amount)!==cents(p.quote.amount))throw new Error('payment_mismatch');
 const revoked=['refunded','charged_back','cancelled'].includes(data.status)||Number(data.transaction_amount_refunded||0)>0,isApproved=data.status==='approved'&&!revoked;
 if(p.status==='approved'&&!revoked&&!isApproved)return o;
 return updatePayment(env.DB,o.id,p.attempt,x=>{
  const a=x.payment;
  if(a.status==='approved'&&!revoked)return false;
  if(a.status==='cancelled')return false;
  if(a.status==='pending'&&!isApproved&&!revoked&&data.status!=='rejected')return false;
  if(isApproved){a.live=data.live_mode===true;a.status=a.live?'approved':'test_approved';a.paidAt=data.date_approved||new Date().toISOString();}
  else if(revoked||data.status==='rejected'){a.status='cancelled';a.live=false;if(data.status==='cancelled')a.retryAt=Date.now()+300000;}
  else a.status='pending';
  delete a.pixQrBase64;delete a.pixCopyPaste;
  if(a.status==='pending'){a.pixQrBase64=p.pixQrBase64;a.pixCopyPaste=p.pixCopyPaste;}
 });
}
async function syncPaypal(env,o,token){
 const p=o.payment;
 if(p.status==='cancelled')return o;
 if(p.provider!=='paypal'||!p.paypalOrderId)throw new Error('payment_mismatch');
 const path='/v2/checkout/orders/'+encodeURIComponent(p.paypalOrderId);
 const get=()=>ppCall(env,p.mode,path,{},token);
 let data=await get();
 const validate=d=>{
  const unit=d.purchase_units?.[0];
  if(d.id!==p.paypalOrderId||d.purchase_units?.length!==1||unit?.custom_id!==o.id||unit?.amount?.currency_code!==p.quote.currency||cents(unit.amount.value)!==cents(p.quote.amount))throw new Error('payment_mismatch');
  return unit;
 };
 validate(data);
 if(data.status==='APPROVED'){
  try{await ppCall(env,p.mode,path+'/capture',{method:'POST',headers:{'PayPal-Request-Id':p.attempt},body:'{}'},token);}catch{}
  data=await get();
 }
 const unit=validate(data);
 const caps=unit.payments?.captures||[],cap=caps.length===1?caps[0]:null;
 if(cap&&['REFUNDED','PARTIALLY_REFUNDED','DECLINED'].includes(cap.status)){
  return updatePayment(env.DB,o.id,p.attempt,x=>{x.payment.status='cancelled';x.payment.live=false;if(x.externalPayment?.recordedBy==='paypal:auto')delete x.externalPayment;});
 }
 if(data.status==='VOIDED')return updatePayment(env.DB,o.id,p.attempt,x=>{x.payment.status='cancelled';x.payment.live=false;});
 if(data.status!=='COMPLETED'||cap?.status!=='COMPLETED')return o;
 if(cap.amount?.currency_code!==p.quote.currency||cents(cap.amount.value)!==cents(p.quote.amount)||!providerIdValid(cap.id))throw new Error('payment_mismatch');
 return updatePayment(env.DB,o.id,p.attempt,x=>{
  if(['approved','test_approved','cancelled'].includes(x.payment.status))return false;
  const live=p.mode==='live',paidAt=cap.create_time||new Date().toISOString();
  x.payment.status=live?'approved':'test_approved';x.payment.live=live;x.payment.paidAt=paidAt;x.payment.captureId=cap.id;
  if(live)x.externalPayment={amount:p.quote.amount,currency:p.quote.currency,discount:p.quote.discount,reference:cap.id,paidAt,recordedAt:new Date().toISOString(),recordedBy:'paypal:auto'};
 });
}

function mpMatches(o,p,data){
 return /^\d{1,40}$/.test(String(data?.id))&&data.external_reference===o.id&&data.currency_id==='BRL'&&data.payment_method_id==='pix'&&cents(data.transaction_amount)===cents(p.quote.amount);
}
function mpRecoveryMatches(o,p,data){
 if(!mpMatches(o,p,data))return false;
 if(data.metadata?.archive_attempt)return data.metadata.archive_attempt===p.attempt;
 const t=Date.parse(data.date_created);
 return Number.isFinite(t)&&t>=p.startedAt-60000&&t<=Date.now()+60000;
}
async function findMpPayment(env,o,p){
 const q=new URLSearchParams({external_reference:o.id,sort:'date_created',criteria:'desc',range:'date_created',begin_date:new Date(p.startedAt-60000).toISOString(),end_date:'NOW',limit:'30'});
 const result=await mpCall(env,'/v1/payments/search?'+q.toString());
 if(!Array.isArray(result.results)||Number(result.paging?.total||result.results.length)>30)throw new Error('payment_review');
 const candidates=result.results.filter(d=>mpRecoveryMatches(o,p,d));
 if(candidates.length>1)throw new Error('payment_review');
 if(candidates.length===0)return null;
 const data=await mpCall(env,'/v1/payments/'+String(candidates[0].id));
 if(!mpRecoveryMatches(o,p,data))throw new Error('payment_mismatch');
 return data;
}
async function attachMpPayment(env,o,p,data){
 if(!mpMatches(o,p,data))throw new Error('payment_mismatch');
 const id=String(data.id),tx=data.point_of_interaction?.transaction_data;
 const qr=typeof tx?.qr_code_base64==='string'?tx.qr_code_base64.replace(/\s/g,''):'';
 const copy=typeof tx?.qr_code==='string'?tx.qr_code:'';
 const qrValid=!!(copy&&copy.length<=4096&&qr&&qr.length<=150000&&/^[A-Za-z0-9+/=]+$/.test(qr));
 const definitive=['approved','rejected','cancelled','refunded','charged_back'].includes(data.status)||Number(data.transaction_amount_refunded||0)>0;
 const saved=await updatePayment(env.DB,o.id,p.attempt,x=>{
  if(x.payment.status!=='creating')return false;
  Object.assign(x.payment,{mpPaymentId:id,status:'pending',expiresAt:data.date_of_expiration||new Date(p.startedAt+60*60*1000).toISOString()});
  if(qrValid)Object.assign(x.payment,{pixCopyPaste:copy,pixQrBase64:qr});
 });
 if(saved.payment.mpPaymentId!==id)throw new Error('payment_review');
 if(definitive)return syncMp(env,saved,data);
 if(!qrValid)throw new Error('payment_qr');
 return saved;
}
function checkoutError(e){
 if(['payment_review','payment_changed','payment_conflict'].includes(e.message))return error('Pagamento em processamento. Consulte o pedido antes de tentar novamente.',409);
 if(e.message==='provider_timeout')return error('O provedor demorou a responder. Tente novamente para consultar a mesma cobrança.',502);
 if(e.message==='provider_network')return error('O Worker não conseguiu conectar ao provedor. Tente novamente para consultar a mesma cobrança.',502);
 if(e.message==='provider_json')return error('O provedor retornou uma resposta inesperada. Consulte a mesma cobrança novamente.',502);
 if(e.message==='payment_mismatch')return error('O provedor retornou dados diferentes dos esperados. A cobrança não será duplicada.',502);
 if(e.message==='payment_qr')return error('A cobrança foi localizada, mas o provedor ainda não retornou o QR Code. Tente novamente.',502);
 if(e.providerStatus){const code=e.providerCode?' · código '+e.providerCode:'';return error('O provedor recusou a operação (HTTP '+e.providerStatus+code+'). Confira a conta e as credenciais.',502);}
 return error('Não foi possível concluir a operação de pagamento. Tente consultar novamente.',502);
}

async function checkoutRoutes(r,env,path,method){
 const mpStatus=path.match(/^\/api\/owner\/payments\/([0-9]{1,40})\/status$/);
 const mpCancel=path.match(/^\/api\/owner\/payments\/([0-9]{1,40})\/cancel$/);
 const isMp=path===PREFIX+'/payments/create',isPp=path===PREFIX+'/paypal/create',capture=path===PREFIX+'/paypal/capture';
 if(!mpCancel&&!mpStatus&&!isMp&&!isPp&&!capture)return null;
 if(method!==(mpStatus?'GET':'POST'))return error('Método inválido.',405);
 const s=await siteSession(r,env);if(!s)return error('Faça login para continuar.',401);
 try{
  if(mpCancel){
   const id=mpCancel[1],row=await paymentRowByProvider(env.DB,'mercadopago',id,s.sub);
   if(!row)return error('Pagamento não encontrado.',404);
   const o=JSON.parse(row.data),p=o.payment,path='/v1/payments/'+id;
   if(p.status==='cancelled')return json({...statusResponse(o),retryAt:p.retryAt||0});
   if(p.status!=='pending'||releasedOrder(o))return error('Pagamento não pode ser cancelado.',409);
   let actual=await mpCall(env,path);
   if(!mpMatches(o,p,actual)||String(actual.id)!==id)throw new Error('payment_mismatch');
   if(['pending','in_process'].includes(actual.status)){
    try{await mpCall(env,path,{method:'PUT',body:JSON.stringify({status:'cancelled'})});}catch(e){
     actual=await mpCall(env,path);
     if(actual.status!=='cancelled'&&actual.status!=='approved')throw e;
    }
    actual=await mpCall(env,path);
   }
   if(!mpMatches(o,p,actual)||String(actual.id)!==id)throw new Error('payment_mismatch');
   if(actual.status==='approved'){await syncMp(env,o,actual);return error('Pagamento já aprovado.',409);}
   if(actual.status!=='cancelled')return error('Cancelamento ainda não confirmado.',409);
   const next=await syncMp(env,o,actual);
   return json({...statusResponse(next),retryAt:next.payment.retryAt||0});
  }
  const input=mpStatus?{}:await body(r);
  if(capture||mpStatus){
   const id=mpStatus?mpStatus[1]:input.token,provider=mpStatus?'mercadopago':'paypal';
   if(!providerIdValid(id))return error('Pagamento inválido.',400);
   const row=await paymentRowByProvider(env.DB,provider,id,s.sub);if(!row)return error('Pagamento não encontrado.',404);
   const o=JSON.parse(row.data);
   if(['approved','test_approved','cancelled'].includes(o.payment.status))return json(statusResponse(o));
   const next=mpStatus?await syncMp(env,o,await mpCall(env,'/v1/payments/'+id)):await syncPaypal(env,o);
   return json(statusResponse(next));
  }
  if(!orderIdValid(input.orderId)||(isMp&&!cpfValid(input.cpf)))return error('Pedido ou CPF inválido.',400);
  const row=await paymentRow(env.DB,input.orderId,s.sub);if(!row)return error('Pedido não encontrado.',404);
  const o=JSON.parse(row.data),provider=isMp?'mercadopago':'paypal';
  if(o.status!=='ready'||releasedOrder(o)||!!o.paymentExternal!==isPp)return error('Pedido não disponível para este pagamento.',409);
  const config=await paymentConfig(env),prices=await orderPricing(env.DB,o,config.globals);
  const quote=isMp?prices.mp:prices.paypal;
  if(isMp?!config.mp:!config.paypal||(config.mode==='sandbox'&&!(s.user.provider==='google'&&allow(env).includes(s.user.email.toLowerCase()))))return error('Pagamento não configurado para este pedido.',503);
  if(!Number.isFinite(quote.amount)||quote.amount<=0||quote.amount>1000000||(isPp&&!supportedCurrencies.includes(quote.currency)))return error('Valor ou moeda inválido.',400);
  if(isMp&&o.payment?.status==='cancelled'&&Number(o.payment.retryAt)>Date.now())return json({error:'Aguarde antes de gerar outro PIX.',retryAt:o.payment.retryAt},429);
  const existingAttempt=o.payment?.status==='creating';
  const p=await reservePayment(env,r,o,row,provider,config,quote);
  if(p.status==='test_approved')return error('Teste concluído. Nenhum download foi liberado.',409);
  if(p.status==='pending'){
   if(isMp&&(!p.pixCopyPaste||!p.pixQrBase64)){
    const actual=await mpCall(env,'/v1/payments/'+p.mpPaymentId);
    if(!mpMatches(o,p,actual))throw new Error('payment_mismatch');
    const tx=actual.point_of_interaction?.transaction_data;
    const qr=typeof tx?.qr_code_base64==='string'?tx.qr_code_base64.replace(/\s/g,''):'';
    if(['approved','cancelled','rejected','refunded','charged_back'].includes(actual.status))return json(statusResponse(await syncMp(env,o,actual)));
    if(!qr||!tx?.qr_code||qr.length>150000||! /^[A-Za-z0-9+/=]+$/.test(qr)||typeof tx.qr_code!=='string'||tx.qr_code.length>4096)throw new Error('payment_qr');
    const fixed=await updatePayment(env.DB,o.id,p.attempt,x=>{if(x.payment.status!=='pending')return false;x.payment.pixCopyPaste=tx.qr_code;x.payment.pixQrBase64=qr;});return json(makePaymentResponse(fixed.payment));
   }
   return json(makePaymentResponse(p));
  }
  if(p.status!=='creating')return error('Pagamento já concluído.',409);
  let patch;
  try{
  if(isMp){
   // On an uncertain retry, reconcile by external reference before making another POST.
   let data=existingAttempt?await findMpPayment(env,o,p):null;
   if(!data){
    if(Date.now()-p.startedAt>30*60*1000)throw new Error('payment_review');
    const expiresAt=new Date(p.startedAt+60*60*1000).toISOString();
    data=await mpCall(env,'/v1/payments',{method:'POST',headers:{'X-Idempotency-Key':p.attempt},body:JSON.stringify({transaction_amount:p.quote.amount,description:'Pedido '+o.id,payment_method_id:'pix',external_reference:o.id,date_of_expiration:expiresAt,notification_url:new URL(r.url).origin+PREFIX+'/webhooks/mercadopago',payer:{email:s.user.email,identification:{type:'CPF',number:input.cpf}}})});
    if(!mpMatches(o,p,data)&&/^\d{1,40}$/.test(String(data?.id)))data=await mpCall(env,'/v1/payments/'+String(data.id));
   }
   const saved=await attachMpPayment(env,o,p,data);
   return json(saved.payment.status==='pending'?makePaymentResponse(saved.payment):statusResponse(saved));
  }else{
   const url=new URL('/request-detail.html',r.url);url.searchParams.set('id',o.id);
   url.searchParams.set('paypal','cancel');const cancel=url.href;url.searchParams.set('paypal','return');
   const data=await ppCall(env,p.mode,'/v2/checkout/orders',{method:'POST',headers:{'PayPal-Request-Id':p.attempt},body:JSON.stringify({intent:'CAPTURE',purchase_units:[{custom_id:o.id,amount:{currency_code:p.quote.currency,value:p.quote.amount.toFixed(2)}}],payment_source:{paypal:{experience_context:{return_url:url.href,cancel_url:cancel,user_action:'PAY_NOW',shipping_preference:'NO_SHIPPING'}}}})});
   const approveUrl=safeApproveUrl(data.links?.find(l=>['approve','payer-action'].includes(l.rel))?.href,p.mode);
   if(!providerIdValid(data.id)||!approveUrl)throw new Error('payment_redirect');
   patch={paypalOrderId:data.id,approveUrl};
  }
  }catch(e){
   // A definitive rejection means no charge was created. Ambiguous failures keep the idempotency reservation.
   if(!existingAttempt&&[400,401,403,422].includes(e.providerStatus))await updatePayment(env.DB,o.id,p.attempt,x=>{if(x.payment.status!=='creating')return false;x.payment.status='cancelled';x.payment.live=false;});
   throw e;
  }
  const saved=await updatePayment(env.DB,o.id,p.attempt,x=>{if(x.payment.status!=='creating')return false;Object.assign(x.payment,patch,{status:'pending'});});
  return json(makePaymentResponse(saved.payment));
 }catch(e){return checkoutError(e);}
}
async function webhookRoutes(r,env,path,method){
 const mp=path===PREFIX+'/webhooks/mercadopago',m=path.match(/^\/api\/owner\/webhooks\/paypal\/(sandbox|live)$/);
 if(!mp&&!m)return null;
 if(method!=='POST')return error('Método inválido.',405);
 try{
  if(mp){
   const cred=await readPaymentCredentials(env,'mp'),id=new URL(r.url).searchParams.get('data.id'),rid=r.headers.get('x-request-id');
   const sig=Object.fromEntries((r.headers.get('x-signature')||'').split(',').map(v=>v.trim().split('=')));
   if(!cred.mp_webhook_secret||!id||! /^\d{1,40}$/.test(id)||!rid||! /^\d{1,16}$/.test(sig.ts||'')||! /^[a-f0-9]{64}$/i.test(sig.v1||''))return error('Assinatura inválida.',401);
   const key=await crypto.subtle.importKey('raw',paymentEncoder.encode(cred.mp_webhook_secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
   const signature=Uint8Array.from(sig.v1.match(/../g),b=>parseInt(b,16));
   if(!await crypto.subtle.verify('HMAC',key,signature,paymentEncoder.encode('id:'+id+';request-id:'+rid+';ts:'+sig.ts+';')))return error('Assinatura inválida.',401);
   const data=await mpCall(env,'/v1/payments/'+id);
   if(!orderIdValid(data.external_reference))return json({ok:true});
   const row=await paymentRow(env.DB,data.external_reference);if(!row)return json({ok:true});
   const o=JSON.parse(row.data);
   if(o.payment?.provider==='mercadopago'&&o.payment.status==='creating')return error('Pagamento em processamento.',503);
   if(String(o.payment?.mpPaymentId)===id)await syncMp(env,o,data);
  }else{
   const event=await body(r),mode=m[1],cred=await readPaymentCredentials(env,mode);
   if(!cred.webhook_id)return error('Webhook não configurado.',503);
   if(!['CHECKOUT.ORDER.APPROVED','PAYMENT.CAPTURE.COMPLETED','PAYMENT.CAPTURE.REFUNDED','PAYMENT.CAPTURE.REVERSED','PAYMENT.CAPTURE.DENIED'].includes(event.event_type))return json({ok:true});
   const id=event.event_type==='CHECKOUT.ORDER.APPROVED'?event.resource?.id:event.resource?.supplementary_data?.related_ids?.order_id;
   const revoked=['PAYMENT.CAPTURE.REFUNDED','PAYMENT.CAPTURE.REVERSED','PAYMENT.CAPTURE.DENIED'].includes(event.event_type);
   const capUrl=event.resource?.links?.find(l=>l.rel==='up')?.href||'';
   const relatedCapture=event.resource?.supplementary_data?.related_ids?.capture_id||capUrl.match(/\/v2\/payments\/captures\/([A-Za-z0-9_-]+)$/)?.[1]||(event.event_type==='PAYMENT.CAPTURE.REVERSED'?event.resource?.id:null);
   let row=providerIdValid(id)?await paymentRowByProvider(env.DB,'paypal',id):null;
   if(!row&&revoked&&providerIdValid(relatedCapture))row=await env.DB.prepare("SELECT data FROM owner_orders WHERE json_extract(data,'$.payment.captureId')=? AND json_extract(data,'$.payment.mode')=?").bind(relatedCapture,mode).first();
   if(!row)return error('Pedido em processamento.',503);
   const o=JSON.parse(row.data);if(o.payment.mode!==mode)return error('Ambiente inválido.',400);
   const headers={auth_algo:'paypal-auth-algo',cert_url:'paypal-cert-url',transmission_id:'paypal-transmission-id',transmission_sig:'paypal-transmission-sig',transmission_time:'paypal-transmission-time'};
   const proof=Object.fromEntries(Object.entries(headers).map(([k,v])=>[k,r.headers.get(v)]));
   if(Object.values(proof).some(v=>!v))return error('Assinatura inválida.',401);
   const token=await ppToken(env,mode);
   const checked=await ppCall(env,mode,'/v1/notifications/verify-webhook-signature',{method:'POST',body:JSON.stringify({...proof,webhook_id:cred.webhook_id,webhook_event:event})},token);
   if(checked.verification_status!=='SUCCESS')return error('Assinatura inválida.',401);
   if(revoked&&o.payment.captureId&&(relatedCapture===o.payment.captureId||id===o.payment.paypalOrderId)){
    await updatePayment(env.DB,o.id,o.payment.attempt,x=>{x.payment.status='cancelled';x.payment.live=false;if(x.externalPayment?.recordedBy==='paypal:auto')delete x.externalPayment;});
   }else await syncPaypal(env,o,token);
  }
  return json({ok:true});
 }catch{return error('Não foi possível verificar o pagamento.',503);}
}

async function adminSettings(r,env,path,method,session){
 const db=env.DB;
 const map={[PREFIX+'/admin/payment-settings']:'mp',[PREFIX+'/admin/external-settings']:'paypal'};
 if(map[path]){
  const key=map[path],prev=await setting(db,key,settingsDefaults[key]);
  let cred=key==='mp'?await readPaymentCredentials(env,'mp'):{};
  const result=v=>({...v,total_amount:grossAmount(v.base_amount,v.fee_percent),...(key==='mp'?{mp_public_key:v.mp_public_key||'',mp_configured:!!(cred.mp_access_token&&v.mp_public_key),mp_webhook_configured:!!cred.mp_webhook_secret,webhook_url:new URL(r.url).origin+PREFIX+'/webhooks/mercadopago',payments_enabled:!!(cred.mp_access_token&&cred.mp_webhook_secret&&v.mp_public_key)}:{})});
  if(method==='GET')return json(result(prev));
  if(method!=='PUT')return error('Método inválido.',405);
  try{
   const x=await body(r);if(!validObject(x))throw Error('Dados inválidos.');
   if(Object.keys(x).some(k=>!(key==='mp'?['base_amount','fee_percent','mp_public_key','mp_access_token','mp_webhook_secret','remove_credentials']:['base_amount','fee_percent','currency']).includes(k)))throw Error('Campos inválidos.');
   if('base_amount'in x)prev.base_amount=monetary(x.base_amount);
   if('fee_percent'in x){prev.fee_percent=monetary(x.fee_percent);if(prev.fee_percent>=100)throw Error('A taxa deve ser menor que 100%.');}
   if('currency'in x&&key==='paypal')prev.currency=currencyCode(x.currency);
   const stmts=[];
   if(key==='mp'){
    if(x.remove_credentials===true||'mp_access_token'in x||'mp_webhook_secret'in x){if(await hasOpenPayment(db,'mercadopago'))throw Error('Há pagamentos Pix pendentes. Aguarde a confirmação antes de trocar as credenciais.');}
    if(x.remove_credentials===true){
     if('mp_access_token'in x||'mp_public_key'in x||'mp_webhook_secret'in x)throw Error('Remova ou substitua as credenciais, não ambos.');
     cred={};prev.mp_public_key='';
     stmts.push(db.prepare('DELETE FROM owner_admin_settings WHERE key=?').bind(credentialSlot('mp')));
    }else{
     if('mp_public_key'in x)prev.mp_public_key=credentialValue(x.mp_public_key);
     const patch=Object.fromEntries(['mp_access_token','mp_webhook_secret'].filter(k=>k in x).map(k=>[k,x[k]]));
     if(Object.keys(patch).length){cred=credentialPatch(cred,patch,['mp_access_token','mp_webhook_secret']);stmts.push(await encryptedPaymentStatement(env,'mp',cred));}
    }
   }
   stmts.push(settingStatement(db,key,prev));
   await db.batch(stmts);return json({success:true,...result(prev)});
  }catch(e){return error(e instanceof SyntaxError?'JSON inválido.':e.message,400);}
 }
 if(path===PREFIX+'/admin/payment-settings/test'||path===PREFIX+'/admin/paypal-settings/test'){
  if(method!=='POST')return error('Método inválido.',405);
  try{
   const slot=path.endsWith('/paypal-settings/test')?(await body(r))?.mode:'mp';
   if(slot!=='mp'&&!paymentModes.includes(slot))return error('Ambiente inválido.',400);
   if(path.endsWith('/paypal-settings/test')&&slot==='mp')return error('Ambiente inválido.',400);
   return await testPaymentConnection(env,slot,new URL(r.url).origin);
  }catch{return error('Não foi possível testar a conexão com o provedor.',502);}
 }
 if(path===PREFIX+'/admin/paypal-settings'){
  const origin=new URL(r.url).origin;
  const site=await setting(db,'paypal_site',{site_url:origin,mode:'sandbox'});
  const stored={sandbox:await readPaymentCredentials(env,'sandbox'),live:await readPaymentCredentials(env,'live')};
  if(method==='GET')return json(await paypalView(env,site,stored));
  if(method!=='PUT')return error('Método inválido.',405);
  try{
   const x=await body(r);if(!validObject(x)||Object.keys(x).some(k=>!['site_url','mode','confirm_live','sandbox','live'].includes(k)))throw Error('Dados inválidos.');
   const stmts=[];
   if('site_url'in x){if(typeof x.site_url!=='string'||x.site_url.replace(/\/$/,'')!==origin)throw Error('Use a origem deste site.');site.site_url=origin;}
   for(const m of paymentModes)if(m in x){
    if(await hasOpenPayment(db,'paypal',m))throw Error('Há pagamentos PayPal pendentes neste ambiente.');
    if(validObject(x[m])&&x[m].remove===true&&Object.keys(x[m]).length===1){
     stored[m]={};stmts.push(db.prepare('DELETE FROM owner_admin_settings WHERE key=?').bind(credentialSlot(m)));
    }else{
     stored[m]=credentialPatch(stored[m],x[m],['client_id','client_secret','webhook_id']);
     if(!stored[m].client_id||!stored[m].client_secret)throw Error('Informe o Client ID e Client Secret.');
     stmts.push(await encryptedPaymentStatement(env,m,stored[m]));
    }
   }
   if('mode'in x){
    if(!paymentModes.includes(x.mode)||!paypalMeta(stored[x.mode]).configured)throw Error('Configure as credenciais do ambiente primeiro.');
    if(x.mode==='live'&&x.confirm_live!==true)throw Error('Confirme a seleção do ambiente Live.');
    site.mode=x.mode;
   }
   site.updated_at=new Date().toISOString();site.updated_by=session.email;
   stmts.push(settingStatement(db,'paypal_site',site));await db.batch(stmts);
   return json(await paypalView(env,site,stored));
  }catch(e){return error(e instanceof SyntaxError?'JSON inválido.':e.message,400);}
 }
 const m=path.match(/^\/api\/owner\/admin\/user-pricing(?:\/([^/]+))?$/);
 if(m){
  const global=await pricingGlobals(db);
  if(!m[1]&&method==='GET'){
   const rows=await db.prepare('SELECT email,data,updated_at FROM owner_user_pricing ORDER BY email LIMIT 1000').all();
   return json({global,users:rows.results.map(x=>({email:x.email,...JSON.parse(x.data),updatedAt:new Date(x.updated_at*1000).toISOString()}))});
  }
  if(!m[1])return error('Método inválido.',405);
  let email;try{email=decodeURIComponent(m[1]).trim().toLowerCase();}catch{return error('E-mail inválido.',400);}
  if(email.length>254||!/^\S+@[^\s@]+$/.test(email)||email.split('@').length!==2)return error('E-mail inválido.',400);
  if(method==='GET'){const row=await db.prepare('SELECT data FROM owner_user_pricing WHERE email=?').bind(email).first();return json({global,pricing:row?JSON.parse(row.data):null});}
  if(method==='DELETE'){await db.prepare('DELETE FROM owner_user_pricing WHERE email=?').bind(email).run();return json({global,pricing:null});}
  if(method==='PUT'){try{const p=pricingInput(await body(r));if(!Object.keys(p.mp).length&&!Object.keys(p.paypal).length){await db.prepare('DELETE FROM owner_user_pricing WHERE email=?').bind(email).run();return json({global,pricing:null});}
   await db.prepare('INSERT INTO owner_user_pricing(email,data,updated_at) VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at').bind(email,JSON.stringify(p),now()).run();return json({global,pricing:p});
  }catch(e){return error(e.message,400);}}
  return error('Método inválido.',405);
 }
 return null;
}

const downloadPath=(id,index,actor)=>PREFIX+'/download/'+actor+'/'+encodeURIComponent(id)+'/'+index;
function isUsableLink(o,link){return !!link?.url&&!link.disabled&&(!link.expiresAt||Date.parse(link.expiresAt)>Date.now())&&['ready','completed'].includes(o.status)&&releasedOrder(o);}
async function downloadIP(db,r){
 const ip=r.headers.get('CF-Connecting-IP');if(!ip)return '';
 // A chave não é retornada ao painel. O IP original não é armazenado.
 const key='download_ip_salt';
 let row=await db.prepare('SELECT data FROM owner_admin_settings WHERE key=?').bind(key).first();
 if(!row){
  await db.prepare('INSERT OR IGNORE INTO owner_admin_settings(key,data) VALUES(?,?)').bind(key,JSON.stringify({salt:random()})).run();
  row=await db.prepare('SELECT data FROM owner_admin_settings WHERE key=?').bind(key).first();
 }
 const salt=JSON.parse(row.data).salt;
 return (await digest(salt+':'+ip)).slice(0,20);
}
async function downloadRequest(r,env,path,method){
 const m=path.match(/^\/api\/owner\/download\/(admin|owner)\/(ORD-[a-f0-9-]{36})\/(\d+)$/);
 if(!m||method!=='GET')return null;
 const db=env.DB,actor=m[1],id=m[2],index=Number(m[3]);
 let row;
 if(actor==='admin'){
  if(!await currentSession(r,env))return error('Faça login como administrador.',401);
  row=await db.prepare('SELECT data FROM owner_orders WHERE id=?').bind(id).first();
 }else{
  const s=await siteSession(r,env);if(!s)return error('Faça login para acessar este arquivo.',401);
  row=await db.prepare('SELECT o.data FROM owner_orders o JOIN owner_order_identity i ON i.order_id=o.id WHERE o.id=? AND i.google_sub=?').bind(id,s.sub).first();
 }
 if(!row)return error('Pedido não encontrado.',404);
 const o=JSON.parse(row.data),item=o.items?.[index],link=item?.link;
 if(!link?.url||(actor==='owner'&&!isUsableLink(o,link)))return error('Link indisponível ou expirado.',403);
 let target;try{target=new URL(link.url);if(target.protocol!=='https:'||target.username||target.password)throw Error();}catch{return error('Link inválido.',400);}
 const ip=await downloadIP(db,r),cf=r.cf||{};
 await db.batch([
  db.prepare('DELETE FROM owner_download_log WHERE at<?').bind(now()-30*86400),
  db.prepare('INSERT INTO owner_download_log(at,actor,order_id,user,game_id,game_name,sport,ip_id,city,region,country) VALUES(?,?,?,?,?,?,?,?,?,?,?)').bind(now(),actor,id,clean(o.user?.email,254),clean(item.id,160),clean(item.label,250),clean(item.sport,25),ip,clean(cf.city,100),clean(cf.region,100),clean(cf.country,10))
 ]);
 return new Response(null,{status:302,headers:{Location:target.href,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'}});
}
const dlDay=t=>new Date((t-3*3600)*1000).toISOString().slice(0,10);
function dlRange(url){
 const p=url.searchParams,today=dlDay(now()),from=p.get('from')||dlDay(now()-6*86400),to=p.get('to')||today;
 if(!/^\d{4}-\d{2}-\d{2}$/.test(from)||!/^\d{4}-\d{2}-\d{2}$/.test(to))throw Error('Período inválido.');
 const start=Date.parse(from+'T03:00:00Z')/1000,end=Date.parse(to+'T03:00:00Z')/1000+86400;
 if(!Number.isFinite(start)||!Number.isFinite(end)||end<=start||end-start>31*86400||to>today||new Date(start*1000).toISOString().slice(0,10)!==from||new Date((end-86400)*1000).toISOString().slice(0,10)!==to)throw Error('Período inválido.');
 const clauses=['at>=?','at<?'],args=[start,end];
 for(const [param,col] of [['actor','actor'],['order','order_id'],['email','user']]){
  const v=p.get(param);if(v){if(param==='actor'&&!['owner','admin'].includes(v))throw Error('Origem inválida.');clauses.push('lower('+col+')=lower(?)');args.push(v.slice(0,254));}
 }
 const game=p.get('game');if(game){clauses.push('(instr(lower(game_name),lower(?))>0 OR instr(lower(game_id),lower(?))>0)');args.push(game.slice(0,250),game.slice(0,250));}
 return {from,to,clauses,args};
}
function dlEvent(x){return {at:new Date(x.at*1000).toISOString(),actor:x.actor,order:x.order_id,user:x.user,game:{id:x.game_id,name:x.game_name,mode:x.sport},ip:x.ip_id?'ID '+x.ip_id.slice(0,10):'',city:x.city,region:x.region,country:x.country,fileBytes:null};}
function dlSummary(rows,range,truncated){
 const days=new Map(),games=new Map(),users=new Map(),orders=new Map(),cities=new Map(),ips=new Set();
 const group=(map,key,init)=>{if(!map.has(key))map.set(key,{...init,downloads:0});const v=map.get(key);v.downloads++;return v;};
 for(const x of rows){
  const day=dlDay(x.at);group(days,day,{day});
  const game=group(games,x.sport+':'+x.game_id,{id:x.game_id,name:x.game_name,mode:x.sport,users:new Set()});game.users.add(x.user);
  const user=group(users,x.user,{user:x.user,lastAt:new Date(x.at*1000).toISOString(),ips:new Set()});
  const order=group(orders,x.order_id,{order:x.order_id,user:x.user,ips:new Set(),cities:new Set()});
  if(x.ip_id){ips.add(x.ip_id);user.ips.add(x.ip_id);order.ips.add(x.ip_id);}
  if(x.city){const key=[x.city,x.region,x.country].join('|');order.cities.add(key);group(cities,key,{city:x.city,region:x.region,country:x.country});}
 }
 const rank=map=>[...map.values()].sort((a,b)=>b.downloads-a.downloads);
 return {range:{from:range.from,to:range.to},truncated,totals:{downloads:rows.length,uniqueUsers:users.size,uniqueOrders:orders.size,uniqueIps:ips.size,fileBytes:null},
 byDay:rank(days),byGame:rank(games).slice(0,20).map(({users,...g})=>({...g,uniqueUsers:users.size})),byUser:rank(users).slice(0,20).map(({ips,...u})=>({...u,distinctIps:ips.size})),byOrder:rank(orders).sort((a,b)=>b.ips.size-a.ips.size).slice(0,20).map(({ips,cities,...o})=>({...o,distinctIps:ips.size,distinctCities:cities.size})),byCity:rank(cities).slice(0,20)};
}
async function adminDownloads(r,env,path,method){
 if(![PREFIX+'/admin/downloads',PREFIX+'/admin/downloads/summary'].includes(path)||method!=='GET')return null;
 let range;try{range=dlRange(new URL(r.url));}catch(e){return error(e.message,400);}
 const db=env.DB,p=new URL(r.url).searchParams,where=range.clauses.join(' AND ');
 if(path.endsWith('/summary')){
  const {results}=await db.prepare('SELECT * FROM owner_download_log WHERE '+where+' ORDER BY id DESC LIMIT 5001').bind(...range.args).all();
  return json(dlSummary(results.slice(0,5000),range,results.length>5000));
 }
 const limit=Math.min(100,Math.max(1,parseInt(p.get('limit')||'50',10)||50));
 const cursor=p.get('cursor');if(cursor!==null&&(!/^\d+$/.test(cursor)||!Number.isSafeInteger(Number(cursor))))return error('Cursor inválido.',400);
 const filter=cursor?' AND id<?':'',args=cursor?[...range.args,Number(cursor)]:range.args;
 const {results}=await db.prepare('SELECT * FROM owner_download_log WHERE '+where+filter+' ORDER BY id DESC LIMIT ?').bind(...args,limit+1).all();
 const page=results.slice(0,limit);
 return json({events:page.map(dlEvent),nextCursor:results.length>limit?String(page[page.length-1].id):null});
}
const efiDefault={enabled:false,mode:'sandbox'};
const efiWebhookPath=PREFIX+'/webhooks/efi';
// A Efí acrescenta "/pix" ao caminho cadastrado salvo se a URL terminar com "?ignorar=".
// Mantemos as duas rotas para não quebrar webhooks registrados antes desta correção.
const efiWebhookPaths=[efiWebhookPath,efiWebhookPath+'/pix'];
const efiWebhookUrl=(r,secret)=>new URL(r.url).origin+efiWebhookPath+'?token='+encodeURIComponent(secret||'')+'&ignorar=';
async function efiCred(env){
 try{return await readPaymentCredentials(env,'efi');}
 catch{return {};}
}
const efiStatusResponse=o=>({
 provider:'efi',txid:o.payment?.efiTxid||null,status:o.payment?.status,
 paid:o.payment?.status==='approved',test:o.payment?.status==='test_approved',
 paidAt:o.payment?.paidAt||null,expiresAt:o.payment?.expiresAt||null,
 amount:o.payment?.quote?.amount
});
async function efiRowByTxid(db,txid,sub=null){
 const sql=sub
  ?"SELECT o.id,o.data FROM owner_orders o JOIN owner_order_identity i ON i.order_id=o.id WHERE i.google_sub=? AND json_extract(o.data,'$.payment.provider')='efi' AND json_extract(o.data,'$.payment.efiTxid')=?"
  :"SELECT id,data FROM owner_orders WHERE json_extract(data,'$.payment.provider')='efi' AND json_extract(data,'$.payment.efiTxid')=?";
 return sub?db.prepare(sql).bind(sub,txid).first():db.prepare(sql).bind(txid).first();
}
async function syncEfi(env,o,cob){
 const p=o.payment;
 if(p?.provider!=='efi'||cob?.txid!==p.efiTxid||cents(cob?.valor?.original)!==cents(p.quote?.amount))throw new Error('payment_mismatch');
 const isApproved=cob.status==='CONCLUIDA';
 const isCancelled=['REMOVIDA_PELO_USUARIO_RECEBEDOR','REMOVIDA_PELO_PSP'].includes(cob.status);
 if(p.status==='approved'&&!isCancelled&&!isApproved)return o;
 return updatePayment(env.DB,o.id,p.attempt,x=>{
  const a=x.payment;
  if(a.status==='approved'&&!isCancelled)return false;
  if(a.status==='cancelled')return false;
  if(a.status==='pending'&&!isApproved&&!isCancelled)return false;
  if(isApproved){
   a.live=a.mode==='live';
   a.status=a.live?'approved':'test_approved';
   a.paidAt=cob.pix?.[0]?.horario||new Date().toISOString();
  }else if(isCancelled){
   a.status='cancelled';
   a.live=false;
  }else a.status='pending';
  if(a.status!=='pending'){delete a.pixQrBase64;delete a.pixCopyPaste;}
 });
}
async function efiWebhook(r,env,path,method){
 if(!efiWebhookPaths.includes(path))return null;
 if(method!=='POST')return error('Método inválido.',405);
 try{
  const cfg=await setting(env.DB,'efi',efiDefault),cred=await efiCred(env);
  const provided=new URL(r.url).searchParams.get('token')||r.headers.get('x-webhook-secret')||'';
  if(!cred.webhook_secret||!provided||await digest(provided)!==await digest(cred.webhook_secret))return error('Assinatura inválida.',401);
  const payload=await body(r).catch(()=>({}));
  const list=Array.isArray(payload?.pix)?payload.pix:[];
  const mode=efiModes.includes(cfg.mode)?cfg.mode:'sandbox';
  for(const entry of list){
   const txid=entry?.txid;
   if(!efiTxidValid(txid))continue;
   const row=await efiRowByTxid(env.DB,txid);
   if(!row)continue;
   const o=JSON.parse(row.data);
   if(o.payment?.status==='creating')continue;
   const cob=await efiGetCharge(env,cred,o.payment?.mode||mode,txid);
   await syncEfi(env,o,cob);
  }
  return json({ok:true});
 }catch(e){console.error('Efí webhook error',e?.name||'Error');return error('Falha ao processar webhook Efí.',500);}
}
async function efiCheckout(r,env,path,method){
 const isCreate=path===PREFIX+'/efi/create';
 const m=path.match(/^\/api\/owner\/efi\/([a-zA-Z0-9]{26,35})\/status$/);
 if(!isCreate&&!m)return null;
 const s=await siteSession(r,env);
 if(!s)return error('Faça login para continuar.',401);
 const cfg=await setting(env.DB,'efi',efiDefault),cred=await efiCred(env);
 if(isCreate){
  if(method!=='POST')return error('Método inválido.',405);
  if(!cfg.enabled)return error('Pagamento via Efí Bank não está ativo.',503);
  if(!cred.client_id||!cred.client_secret||!cred.pix_key||!cred.webhook_secret)return error('Credenciais do Efí Bank incompletas.',503);
  let input;try{input=await body(r);}catch{return error('Dados inválidos.',400);}
  if(!orderIdValid(input?.orderId))return error('Pedido inválido.',400);
  const cpf=String(input?.cpf||'').replace(/\D/g,'');
  if(!cpfValid(cpf))return error('Informe um CPF válido.',400);
  const row=await paymentRow(env.DB,input.orderId,s.sub);
  if(!row)return error('Pedido não encontrado.',404);
  const o=JSON.parse(row.data);
  if(releasedOrder(o)||o.paymentExternal||o.status!=='ready')return error('Este pedido não está pronto para pagamento Pix.',409);
  if(o.payment&&['approved','test_approved'].includes(o.payment.status))return error('Este pedido já foi pago.',409);
  const mode=efiModes.includes(cfg.mode)?cfg.mode:'sandbox';
  if(mode==='sandbox'&&!(s.user?.provider==='google'&&allow(env).includes(String(s.user?.email||'').toLowerCase())))return error('Pagamentos em homologação estão disponíveis apenas para administradores.',503);
  const pc=await paymentConfig(env),prices=await orderPricing(env.DB,o,pc.globals),quote=prices.mp;
  const amountCents=cents(quote.amount);
  if(!Number.isSafeInteger(amountCents)||amountCents<=0)return error('Valor do pedido inválido.',400);
  const txid=efiTxid(),attempt=crypto.randomUUID(),startedAt=Date.now(),expiresAt=new Date(startedAt+3600000).toISOString();
  const next={...o,updatedAt:new Date().toISOString(),payment:{provider:'efi',mode,efiTxid:txid,attempt,status:'creating',startedAt,quote,expiresAt,live:false}};
  const res=await env.DB.prepare('UPDATE owner_orders SET data=? WHERE id=? AND data=?').bind(JSON.stringify(next),o.id,row.data).run();
  if(!res.meta.changes)return error('Pedido alterado. Tente novamente.',409);
  try{
   const charge=await efiCreateCharge(env,cred,mode,{txid,amountCents,cpf,name:o.user?.name||s.user?.name||'Cliente',expiresInSec:3600,description:'Pedido '+o.id});
   const saved=await updatePayment(env.DB,o.id,attempt,x=>{
    x.payment.status='pending';
    x.payment.efiTxid=charge.txid;
    x.payment.pixCopyPaste=charge.pixCopyPaste;
    x.payment.pixQrBase64=charge.pixQrBase64;
   });
   return json({provider:'efi',mode,paymentId:saved.payment.efiTxid,txid:saved.payment.efiTxid,pixCopyPaste:saved.payment.pixCopyPaste,pixQrBase64:saved.payment.pixQrBase64,amount:quote.amount,expiresAt,status:'pending'});
  }catch(e){
   await updatePayment(env.DB,o.id,attempt,x=>{x.payment.status='cancelled';}).catch(()=>{});
   return error(e?.message||'Não foi possível gerar o Pix na Efí.',502);
  }
 }
 if(method!=='GET')return error('Método inválido.',405);
 const txid=m[1];
 const row=await efiRowByTxid(env.DB,txid,s.sub);
 if(!row)return error('Cobrança não encontrada.',404);
 const o=JSON.parse(row.data);
 if(o.payment?.status==='pending'){
  try{
   const mode=o.payment.mode||cfg.mode||'sandbox';
   const cob=await efiGetCharge(env,cred,mode,txid);
   const updated=await syncEfi(env,o,cob);
   return json(efiStatusResponse(updated));
  }catch(e){console.error('Efí status error',e?.name||'Error');}
 }
 return json(efiStatusResponse(o));
}
async function efiAdmin(r,env,path,method){
 if(!path.startsWith(PREFIX+'/admin/efi-settings'))return null;
 const db=env.DB;
 const prev=await setting(db,'efi',efiDefault);
 let cred=await readPaymentCredentials(env,'efi');
 const certBound=efiCertBound(env),transport=efiTransport(env);
 const secret=cred.webhook_secret||'';
 const info=v=>({
  ...v,cert_bound:certBound,transport,
  efi_configured:!!(cred.client_id&&cred.client_secret&&cred.pix_key),
  pix_key_configured:!!cred.pix_key,
  webhook_configured:!!secret,
  webhook_registered:!!v.webhook_registered,
  webhook_url:secret?new URL(r.url).origin+efiWebhookPath+'?token=••••••&ignorar=':new URL(r.url).origin+efiWebhookPath+'?ignorar='
 });
 if(path===PREFIX+'/admin/efi-settings'){
  if(method==='GET')return json(info(prev));
  if(method!=='PUT')return error('Método inválido.',405);
  try{
   const x=await body(r);if(!validObject(x))throw Error('Dados inválidos.');
   if(Object.keys(x).some(k=>!['enabled','mode','client_id','client_secret','pix_key','webhook_secret','remove_credentials'].includes(k)))throw Error('Campos inválidos.');
   if('enabled'in x)prev.enabled=x.enabled===true;
   if('mode'in x&&x.mode!==prev.mode){if(!efiModes.includes(x.mode))throw Error('Ambiente inválido.');prev.mode=x.mode;prev.webhook_registered=false;}
   const stmts=[];
   if(x.remove_credentials===true||'client_id'in x||'client_secret'in x||'pix_key'in x||'webhook_secret'in x){
    if(await hasOpenPayment(db,'efi'))throw Error('Há pagamentos Pix da Efí pendentes. Aguarde a confirmação antes de trocar as credenciais.');
   }
   if(x.remove_credentials===true){
    cred={};prev.enabled=false;prev.webhook_registered=false;
    stmts.push(db.prepare('DELETE FROM owner_admin_settings WHERE key=?').bind(credentialSlot('efi')));
   }else{
    const patch=Object.fromEntries(['client_id','client_secret','pix_key','webhook_secret'].filter(k=>k in x).map(k=>[k,x[k]]));
    if(Object.keys(patch).length){
     cred=credentialPatch(cred,patch,['client_id','client_secret','pix_key','webhook_secret']);
     if(['client_id','client_secret','pix_key'].some(k=>k in patch))prev.webhook_registered=false;
     stmts.push(await encryptedPaymentStatement(env,'efi',cred));
    }
   }
   stmts.push(settingStatement(db,'efi',prev));
   await db.batch(stmts);
   return json({success:true,...info(prev)});
  }catch(e){return error(e instanceof SyntaxError?'JSON inválido.':e.message,400);}
 }
 if(path===PREFIX+'/admin/efi-settings/test'){
  if(method!=='POST')return error('Método inválido.',405);
  try{return json(await efiTestConnection(env,cred,efiModes.includes(prev.mode)?prev.mode:'sandbox'));}
  catch(e){return error(e?.message||'Não foi possível testar o Efí Bank.',502);}
 }
 if(path===PREFIX+'/admin/efi-settings/webhook'){
  if(method!=='POST')return error('Método inválido.',405);
  try{
   const webhookSecret=cred.webhook_secret||random();
   const nextCred={...cred,webhook_secret:webhookSecret};
   const mode=efiModes.includes(prev.mode)?prev.mode:'sandbox';
   // Salva o segredo ANTES de registrar: a Efí envia uma notificação de teste
   // ao cadastrar e ela precisa passar na validação do token.
   await (await encryptedPaymentStatement(env,'efi',nextCred)).run();
   const url=efiWebhookUrl(r,webhookSecret);
   const res=await efiRegisterWebhook(env,nextCred,mode,url);
   prev.webhook_registered=true;
   await settingStatement(db,'efi',prev).run();
   cred=nextCred;
   return json({ok:true,webhook_configured:true,webhook_registered:true,webhook_url:new URL(r.url).origin+efiWebhookPath+'?token=••••••&ignorar=',efi:res});
  }catch(e){return error(e?.message||'Não foi possível registrar o webhook na Efí.',502);}
 }
 return null;
}

export default {async fetch(request,env){
  const u=new URL(request.url), path=u.pathname, method=request.method;
  if(u.hostname==='api.arthurdimas.com.br'||path.startsWith('/v1/')){
    if(!env.DB)return error('Banco de dados indisponível.',503);
    try{const bot=await botApiRoutes(request,env,{setting,readPaymentCredentials,updatePayment,syncEfi});if(bot)return bot;}
    catch(e){console.error('Bot API failure',e?.name||'Error');return error('Erro interno na API do bot.',500);}
  }
  if(!path.startsWith(PREFIX+'/'))return env.ASSETS?env.ASSETS.fetch(request):new Response('Not found',{status:404});
  if(!['GET','POST','PUT','PATCH','DELETE'].includes(method))return error('Método não permitido.',405);
  if(method!=='GET' && !/^\/api\/owner\/webhooks\/(mercadopago|efi(?:\/pix)?|paypal\/(sandbox|live))$/.test(path) && request.headers.get('Origin')!==u.origin)return error('Origem não autorizada.',403);
  if(!env.DB || !env.GOOGLE_CLIENT_ID || !allow(env).length)return error('Administração ainda não configurada.',503);
  try{
    if(path===PREFIX+'/health'&&method==='GET'){
      if(!await currentSession(request,env))return json({ok:true,timestamp:new Date().toISOString()});
      const cfg=await paymentConfig(env);return json({mercadopago:cfg.mp?'pronto para configuração de pedidos':'configuração incompleta',paypal:cfg.paypal?'credenciais cadastradas ('+cfg.mode+')':'não configurado',timestamp:new Date().toISOString()});
    }
    const webhook=await webhookRoutes(request,env,path,method);if(webhook)return webhook;
    const efiHook=await efiWebhook(request,env,path,method);if(efiHook)return efiHook;
    const checkout=await checkoutRoutes(request,env,path,method);if(checkout)return checkout;
    const efiPay=await efiCheckout(request,env,path,method);if(efiPay)return efiPay;
    const siteAuthResponse=await siteAuth(request,env,path,method);if(siteAuthResponse)return siteAuthResponse;
    const delivery=await downloadRequest(request,env,path,method);if(delivery)return delivery;
    const ordersResponse=await publicOrders(request,env,path,method);if(ordersResponse)return ordersResponse;
    const catalog=await catalogPublic(request,env,path,method);if(catalog)return catalog;
    const publicContent=await contentRoutes(request,env,path,method,false);
    if(publicContent)return publicContent;
    if(path===PREFIX+'/auth-health' && method==='GET'){
      try {
        const jwks=await googleKeys();
        await Promise.all(jwks.map(importGoogleKey));
        return json({ok:true,googleKeys:'verified',verification:'RS256'});
      } catch(e) {
        return json({ok:false,stage:e.message},503);
      }
    }
    if(path===PREFIX+'/config' && method==='GET'){
      const nonce=random();
      await env.DB.batch([env.DB.prepare('DELETE FROM owner_login_challenges WHERE expires_at<=?').bind(now()),env.DB.prepare('INSERT INTO owner_login_challenges(nonce_hash,expires_at) VALUES(?,?)').bind(await digest(nonce),now()+600)]);
      return json({clientId:env.GOOGLE_CLIENT_ID,nonce},200,{'Set-Cookie':cookie('owner_nonce',nonce,600)});
    }
    if(path===PREFIX+'/login' && method==='POST'){
      let input;try{input=await body(request);}catch{return error('Solicitação de login inválida.',400);}
      const nonce=input.nonce || getCookie(request,'owner_nonce');
      if(typeof nonce!=='string'||!/^[a-f0-9]{64}$/.test(nonce))return error('Desafio de login ausente. Recarregue a página.',401);
      const hash=await digest(nonce);
      const challenge=await env.DB.prepare('SELECT nonce_hash FROM owner_login_challenges WHERE nonce_hash=? AND expires_at>?').bind(hash,now()).first();
      if(!challenge)return error('Sessão de login expirada. Recarregue a página.',401);
      let claims;
      try{claims=await googleClaims(input.credential,env,nonce);}catch(e){
        const reasons={formato:'Formato da credencial inválido.',emissor:'Emissor Google inválido.',cliente:'O Client ID não corresponde ao site.',validade:'Token expirado ou horário inválido.',desafio:'O Google não retornou o desafio esperado.',email:'E-mail Google não verificado.',rede_google:'O servidor não conseguiu se conectar ao Google (G01).',resposta_google:'Resposta de chaves do Google indisponível (G02).',chaves:'Chave pública do Google indisponível (G03).',importacao:'Falha ao importar a chave pública do Google (G04).',verificacao:'Falha na verificação criptográfica (G05).',assinatura:'Assinatura Google inválida.'};
        return error(reasons[e.message]||'Não foi possível verificar o token Google (G00).', ['rede_google','resposta_google','chaves','importacao','verificacao'].includes(e.message)?503:401);
      }
      const consumed=await env.DB.prepare('DELETE FROM owner_login_challenges WHERE nonce_hash=? AND expires_at>?').bind(hash,now()).run();
      if(!consumed.meta.changes)return error('Desafio de login já usado. Recarregue a página.',401);
      const email=claims.email.toLowerCase();
      if(!allow(env).includes(email))return error('Conta sem permissão administrativa.',403);
      const token=random(), expiry=now()+TTL;
      const name=clean(claims.name,120)||email,picture=profilePicture(claims.picture);
      await env.DB.batch([
        env.DB.prepare('DELETE FROM owner_sessions WHERE expires_at<=?').bind(now()),
        env.DB.prepare('INSERT INTO owner_sessions(token_hash,email,expires_at) VALUES(?,?,?)').bind(await digest(token),email,expiry),
        env.DB.prepare('INSERT INTO owner_admin_profiles(email,name,picture) VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET name=excluded.name,picture=excluded.picture').bind(email,name,picture)
      ]);
      const headers=new Headers({'Cache-Control':'no-store','Content-Type':'application/json','X-Content-Type-Options':'nosniff'});
      headers.append('Set-Cookie',cookie('owner_session',token,TTL));headers.append('Set-Cookie',cookie('owner_nonce','',0));
      return new Response(JSON.stringify({email,name,picture}),{headers});
    }
    const session=await currentSession(request,env);
    if(!session)return error('Faça login para continuar.',401);
    const catalogSettings=await catalogAdmin(request,env,path,method);if(catalogSettings)return catalogSettings;
    const logsResponse=await adminDownloads(request,env,path,method);if(logsResponse)return logsResponse;
    const settingsResponse=await adminSettings(request,env,path,method,session);if(settingsResponse)return settingsResponse;
    const efiSettings=await efiAdmin(request,env,path,method);if(efiSettings)return efiSettings;
    const adminOrderResponse=await adminOrders(request,env,path,method);if(adminOrderResponse)return adminOrderResponse;
    const adminContent=await contentRoutes(request,env,path,method,true);if(adminContent)return adminContent;
    if(path===PREFIX+'/session' && method==='GET'){const p=await env.DB.prepare('SELECT name,picture FROM owner_admin_profiles WHERE email=?').bind(session.email).first();return json({email:session.email,name:p?.name||session.email,picture:p?.picture||''});}
    if(path===PREFIX+'/logout' && method==='POST'){
      await env.DB.prepare('DELETE FROM owner_sessions WHERE token_hash=?').bind(await digest(getCookie(request,'owner_session'))).run();
      return json({ok:true},200,{'Set-Cookie':cookie('owner_session','',0)});
    }
    return error('Funcionalidade ainda não conectada ao backend próprio.',501);
  }catch(e){console.error('Owner API failure', e?.name||'Error');return error('Não foi possível concluir a operação.',500);}
}};





