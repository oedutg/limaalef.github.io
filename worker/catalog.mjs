const base='/api/owner/catalog', admin='/api/owner/admin/catalog';
const json=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const err=(error,status=400)=>json({error},status);
const safe=(v,n=300)=>String(v??'').replace(/[<>]/g,'').trim().slice(0,n);
const norm=v=>safe(v).normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/[^a-z0-9]/g,'');
const url=v=>{try{const u=new URL(v);return u.protocol==='https:'&&!u.username&&!u.password&&!/["'<>]/.test(v)?u.href:'';}catch{return '';}};
const publicCols='id,public_id,game_id,station,origin,commentary,quality,audio,duration,file_size,bitrate,notes,active';
const archiveSports=['football','multisport','motor'];
const active='EXISTS (SELECT 1 FROM owner_catalog_sources s WHERE s.game_id=g.id AND s.active=1)';
const rows=async(db,sql,args=[]) => (await db.prepare(sql).bind(...args).all()).results;
const validPrice=v=>v===null||(Number.isSafeInteger(v)&&v>0&&v<=100000000);
const priceOf=v=>validPrice(v)?v:null;
const sourcePrice=(m,id)=>priceOf(m.source_prices?.[id])??priceOf(m.price_cents);
const score=g=>({fullTime:{home:g.home_goals,away:g.away_goals}});
function metadata(g){try{return JSON.parse(g.metadata)||{};}catch{return {};}}

// Only direct HTTPS image links are accepted; the Worker never fetches them.
const directImage=v=>typeof v==='string'&&v.length<=1024&&/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\/(?:[A-Za-z0-9._~%()+-]+\/)*[A-Za-z0-9._~%()+-]+\.(?:jpe?g|png|webp|gif|avif)(?:\?[A-Za-z0-9._~%()+&=,;:@\/-]*)?$/i.test(v)&&!v.split('/').some(x=>x==='.'||x==='..');
const galleryUrls=g=>{const a=metadata(g).gallery_urls;return Array.isArray(a)?[...new Set(a.filter(directImage))].slice(0,6):[];};
const sourceGalleryUrls=(g,sourceId)=>{const map=metadata(g).source_gallery_urls;const a=map&&typeof map==='object'&&!Array.isArray(map)&&Object.hasOwn(map,sourceId)?map[sourceId]:null;return Array.isArray(a)?[...new Set(a.filter(directImage))].slice(0,6):[];};
const sourceGalleryMap=(g,ss)=>Object.fromEntries(ss.map(s=>[s.id,sourceGalleryUrls(g,s.id)]));
const saoPauloDate=()=>new Intl.DateTimeFormat('en-CA',{timeZone:'America/Sao_Paulo'}).format(new Date());
const saoPauloDay=iso=>new Intl.DateTimeFormat('en-CA',{timeZone:'America/Sao_Paulo',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date(iso));
const modeOf=s=>s==='motor'?'motorsport':s==='multisport'||s==='carnaval'?s:'football';
const fmtBrDate=d=>typeof d==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(d)?`${d.slice(8,10)}/${d.slice(5,7)}/${d.slice(0,4)}`:''; function gameLabel(g){ const dt=fmtBrDate(g.date);
 if(g.sport==='motor'||g.sport==='multisport')return [(g.phase||g.home)+(dt?` (${dt})`:''),g.competition].filter(Boolean).join(' — ');
 const scored=g.home_goals!=null&&g.away_goals!=null,mid=scored?` ${g.home_goals} x ${g.away_goals} `:' x ';
 return `${g.home||''}${g.away?mid+g.away:''}${dt?` (${dt})`:''}${g.competition?' — '+g.competition:''}`.trim().slice(0,300);
}
async function ensureChangelog(db){
 await db.prepare('CREATE TABLE IF NOT EXISTS owner_catalog_changelog (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, mode TEXT NOT NULL, action TEXT NOT NULL, game_id TEXT NOT NULL, public_id INTEGER, description TEXT NOT NULL)').run();
 await db.prepare('CREATE INDEX IF NOT EXISTS owner_catalog_changelog_created ON owner_catalog_changelog(created_at DESC, id DESC)').run();
}
async function logChange(db,g,action,extra='',sourceId=null){
 if(!g?.id)return;
 await ensureChangelog(db);
 const pub=sourceId?await db.prepare('SELECT public_id,station FROM owner_catalog_sources WHERE id=?').bind(sourceId).first():await db.prepare('SELECT public_id,station FROM owner_catalog_sources WHERE game_id=? AND public_id IS NOT NULL ORDER BY id LIMIT 1').bind(g.id).first();
 const st=safe(extra||pub?.station,80);const description=(gameLabel(g)+(st?` · ${st}`:''))||g.id;
 await db.prepare('INSERT INTO owner_catalog_changelog(created_at,mode,action,game_id,public_id,description) VALUES(?,?,?,?,?,?)').bind(new Date().toISOString(),modeOf(g.sport),action,g.id,pub?.public_id??null,description).run();
}
async function changelog(db,p){
 await ensureChangelog(db);
 const page=Math.max(1,Math.min(10000,Number(p.get('page'))||1)),size=Math.max(1,Math.min(50,Number(p.get('limit'))||10));
 const mode=['football','multisport','motorsport','carnaval'].includes(p.get('mode'))?p.get('mode'):'';
 const where=mode?'WHERE mode=?':'',args=mode?[mode]:[];
 const all=await rows(db,'SELECT id,created_at,mode,action,game_id,public_id,description FROM owner_catalog_changelog '+where+' ORDER BY id DESC',args);
 const groups=new Map();
 const hasPub=new Set();
 for(const r of all)if(r.public_id!=null)hasPub.add(saoPauloDay(r.created_at)+'|'+r.mode+'|'+r.game_id);
 for(const r of all){
  const dayKey=saoPauloDay(r.created_at)+'|'+r.mode;
  if(r.public_id==null&&r.action!=='removed'&&hasPub.has(dayKey+'|'+r.game_id))continue;
  let g=groups.get(dayKey);
  if(!g){g={timestamp:r.created_at,mode:r.mode,games:new Map()};groups.set(dayKey,g);}
  const gk=r.game_id+'|'+(r.public_id??'');if(!g.games.has(gk))g.games.set(gk,r);
 }
 const list=[...groups.values()];
 const total=list.length,slice=list.slice((page-1)*size,page*size);
 const data=slice.map(g=>{
  const changes=[...g.games.values()].map(r=>{const parts=String(r.description||'').split(' · ');const baseDesc=parts[0]||'';const st=(parts[1]||'').trim();return {id:r.public_id,action:r.action,description:st?`${baseDesc} (${st})`:baseDesc};});
  const summary={added:0,modified:0,removed:0};
  for(const c of changes)if(Object.hasOwn(summary,c.action))summary[c.action]++;
  return {timestamp:g.timestamp,mode:g.mode,summary,changes};
 });
 return json({success:true,data,pagination:{current_page:page,total_pages:Math.max(1,Math.ceil(total/size)),items_per_page:size,total_items:total}});
}
async function saveGallery(r,db,g,ss=[]){
 let x;try{x=await r.json();}catch{return err('Dados inválidos.');}
 const images=x?.images,expected=x?.expected,sourceId=typeof x?.source_id==='string'&&x.source_id.trim()?x.source_id.trim():null;
 if(!Array.isArray(images)||images.length>6||!images.every(directImage)||new Set(images).size!==images.length)return err('Informe até 6 links diretos HTTPS de imagens, sem duplicatas.');
 if(sourceId){
  if(!ss.some(s=>s.id===sourceId))return err('Fonte inválida.');
  const current=sourceGalleryUrls(g,sourceId);
  if(!Array.isArray(expected)||JSON.stringify(expected)!==JSON.stringify(current))return err('A galeria da transmissão mudou. Recarregue e tente novamente.',409);
  const jsonPath='$.source_gallery_urls.'+JSON.stringify(sourceId);
  const patch=JSON.stringify({source_gallery_urls:{[sourceId]:images}});
  const result=await db.prepare("UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=? AND coalesce(json_extract(metadata,?), '[]')=?").bind(patch,g.id,jsonPath,JSON.stringify(current)).run();
  if(!result.meta.changes)return err('A galeria da transmissão mudou. Recarregue e tente novamente.',409);
  await logChange(db,g,'modified','',sourceId);
  return json({ok:true,source_id:sourceId,images});
 }
 const current=galleryUrls(g);
 if(!Array.isArray(expected)||JSON.stringify(expected)!==JSON.stringify(current))return err('A galeria mudou. Recarregue e tente novamente.',409);
 const result=await db.prepare("UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=? AND coalesce(json_extract(metadata,'$.gallery_urls'),'[]')=?").bind(JSON.stringify({gallery_urls:images}),g.id,JSON.stringify(current)).run();
 if(!result.meta.changes)return err('A galeria mudou. Recarregue e tente novamente.',409);
 await logChange(db,g,'modified');
 return json({ok:true,images});
}
const localTeams=Object.fromEntries(['brasil','argentina','espanha','atletico-mg','athletico','bahia','botafogo','chapecoense','corinthians','coritiba','cruzeiro','flamengo','fluminense','gremio','internacional','mirassol','palmeiras','red_bull_bragantino','remo','santos','são_paulo','vasco','vitoria'].map(n=>[norm(n),'/teams_logos/'+encodeURIComponent(n)+'.svg']));
localTeams.rbbragantino=localTeams.redbullbragantino;
const teamLogo=name=>localTeams[norm(name)]||'';
// Public image URLs are stored, never fetched by this Worker.
const logoFields={home_logo_url:'home',away_logo_url:'away',competition_logo_url:'competition'};
function customLogo(v){
 if(v===null||v==='')return null;
 if(typeof v!=='string'||v.length>2048||/[\u0000-\u0020\u007f"'<>]/.test(v))throw Error('Informe uma URL pública HTTPS válida para a logo.');
 const u=url(v);if(!u)throw Error('Informe uma URL pública HTTPS válida para a logo.');
 return u;
}
const stationLogo=(s,m)=>m.source_logo_overrides?.[s.id]||(norm(s.station)==='fanatiz'?'/channel_logos/fanatiz.svg':'')||m.station_logos?.[norm(s.station)+(norm(s.station)==='sportv'&&/4k/i.test(s.quality||'')?'4k':'')]||m.station_logos?.[norm(s.station)]||'';
const fmtBitrate=v=>{const s=String(v??'').trim();if(!s)return '';const n=parseFloat(s.replace(/,/g,'.').replace(/[^\d.-]/g,''));return Number.isFinite(n)?String(Number(n.toFixed(2))):s;};
const BR_UFS={'acre':'AC','alagoas':'AL','amapa':'AP','amazonas':'AM','bahia':'BA','ceara':'CE','distrito federal':'DF','espirito santo':'ES','goias':'GO','maranhao':'MA','mato grosso':'MT','mato grosso do sul':'MS','minas gerais':'MG','para':'PA','paraiba':'PB','parana':'PR','pernambuco':'PE','piaui':'PI','rio de janeiro':'RJ','rio grande do norte':'RN','rio grande do sul':'RS','rondonia':'RO','roraima':'RR','santa catarina':'SC','sao paulo':'SP','sergipe':'SE','tocantins':'TO'};
const BR_CAPITALS={'rio branco':'AC','maceio':'AL','macapa':'AP','manaus':'AM','salvador':'BA','fortaleza':'CE','brasilia':'DF','vitoria':'ES','goiania':'GO','sao luis':'MA','sao luiz':'MA','cuiaba':'MT','campo grande':'MS','belo horizonte':'MG','belem':'PA','joao pessoa':'PB','curitiba':'PR','recife':'PE','teresina':'PI','rio de janeiro':'RJ','natal':'RN','porto alegre':'RS','porto velho':'RO','boa vista':'RR','florianopolis':'SC','sao paulo':'SP','aracaju':'SE','palmas':'TO','espirito santo':'ES','mirassol':'SP','novo horizonte':'SP','ponte preta':'SP','aracaju, sergipe':'SE','araraquara':'SP','campinas':'SP','caxias do sul':'RS','ribeirao preto':'SP','sao bernardo do campo':'SP','volta redonda':'RJ'}; const brRegionUf=(v,city='')=>{const s=String(v??'').trim();const normKey=x=>String(x??'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim();const clean=s.replace(/,\s*(brasil|brazil)\s*$/i,'').trim();const uf=BR_UFS[normKey(clean)];if(uf)return uf;if(!s||/^(brasil|brazil)$/i.test(s)){const cap=BR_CAPITALS[normKey(city)];if(cap)return cap;}return s;};
function source(s,m={}){return {id:s.id,public_id:s.public_id??null,available:!!s.active,station:{name:s.station,logo:stationLogo(s,m),origem:s.origin,source_type:s.origin,commentary:s.commentary,narracao:s.commentary},video_quality:s.quality,audio_format:s.audio,video_bitrate:fmtBitrate(s.bitrate),event_name:m.source_events?.[s.id]?.name||'',event_date:m.source_events?.[s.id]?.date||'',event_country:m.source_events?.[s.id]?.country||''};}
function item(g,ss,selected,detail=false){
 const m=metadata(g),s=selected||ss.find(s=>s.active)||ss[0]||{}, info=detail?(m.details||{}):{};
 const city=m.location_override?.city||m.location?.city||m.details?.venue?.city||'', region=brRegionUf(m.location_override?.region||m.location?.region||m.details?.venue?.region||'', m.location_override?.city||m.location?.city||m.details?.venue?.city||'');
 if(g.sport==='motor'){
  const rawEvents=Array.isArray(m.events)?m.events:[];const legacyIds=new Set(rawEvents.map(e=>e.id).filter(Boolean));const legacyEvents=rawEvents.map(e=>({...(e.id?{id:e.id}:{}),event_type:e.event_type||'',utcDate:e.date||g.date,type:e.type||'',available:!!e.active,station:{name:e.station||'',logo:'',commentary:e.commentary||'',source_type:e.origin||'',origem:e.origin||''},technical_details:{video_quality:e.quality||'',audio_format:e.audio||'',duration:e.duration||'',file_size:e.file_size??null,video_bitrate:fmtBitrate(e.bitrate)},additional_info:e.notes||''}));const sourceEvents=ss.map(src=>{const imgs=sourceGalleryUrls(g,src.id);return {id:src.id,public_id:src.public_id??null,event_type:m.source_events?.[src.id]?.name||src.station||'Transmissão',utcDate:m.source_events?.[src.id]?.date||g.date||'',event_country:m.source_events?.[src.id]?.country||'',available:!!src.active,type:src.origin||'',station:{name:src.station,logo:stationLogo(src,m),origem:src.origin,source_type:src.origin,commentary:src.commentary,narracao:src.commentary},technical_details:{video_quality:src.quality||'',audio_format:src.audio||'',duration:src.duration||'',file_size:src.file_size??null,video_bitrate:fmtBitrate(src.bitrate)},additional_info:src.notes||'',...(imgs.length?{media:{image:imgs}}:{})};});
  const sourceIds=new Set(sourceEvents.map(e=>e.id).filter(Boolean));const sourceKeys=new Set(sourceEvents.map(e=>norm(e.event_type)+'|'+String(e.utcDate||'').slice(0,10)));const filteredLegacy=legacyEvents.filter(e=>!(e.id&&sourceIds.has(e.id))&&!sourceKeys.has(norm(e.event_type)+'|'+String(e.utcDate||'').slice(0,10)));return {id:g.id,sport:'motor',game_id:g.id,public_id:s.public_id??null,city,region,available:selected?!!selected.active:ss.some(x=>x.active),competition:{name:g.competition,phase:g.phase||g.home,logo:m.custom_logos?.competition||m.competition_logo||'',country_name:m.country_name||'',country_flag:m.country_flag||''},start_date:g.date,end_date:m.end_date||g.date,utcDate:m.kickoff_excel||g.date,date:g.date,main_station_logo:stationLogo(s,m),events:[...filteredLegacy,...sourceEvents],sources:ss.map(x=>source(x,m)),has_embed_video:false};
 }
 return {...info,id:selected?s.id:g.id,public_id:s.public_id??null,city,region,...(info.venue?.region?{venue:{...info.venue,region:brRegionUf(info.venue.region, info.venue.city)}}:{}),...(info.location?.region?{location:{...info.location,region:brRegionUf(info.location.region, info.location.city)}}:{}),game_id:g.id,sport:g.sport||'football',...(g.sport==='multisport'?{archive_event:true,event_name:g.home,start_date:m.kickoff_excel||g.date,end_date:m.kickoff_excel||g.date}:{}),available:selected?!!selected.active:ss.some(s=>s.active),utcDate:m.kickoff_excel||m.kickoff_api||g.date,date:g.date,
 home_team:{...(info.home_team||{}),name:g.home,goals:g.home_goals,logo:m.custom_logos?.home||m.home_logo||teamLogo(g.home)},away_team:{...(info.away_team||{}),name:g.away,goals:g.away_goals,logo:m.custom_logos?.away||m.away_logo||teamLogo(g.away)},
 competition:{name:g.competition,phase:g.phase,logo:m.custom_logos?.competition||m.competition_logo||''},championship:{name:g.competition,phase:g.phase},score:{...(info.score||{}),...score(g)},
 station:source(s,m).station,technical_details:{video_quality:s.quality,audio_format:s.audio,duration:s.duration,file_size:s.file_size,video_bitrate:fmtBitrate(s.bitrate)},
 additional_info:(s.notes||'').replace(/https?:\/\/\S+/gi,''),sources:ss.map(x=>source(x,m)),has_embed_video:false};
}
async function sources(db,ids,priv=false){
 if(!ids.length)return [];
 return rows(db,'SELECT '+(priv?'*':publicCols)+' FROM owner_catalog_sources WHERE game_id IN ('+ids.map(()=>'?').join(',')+')'+' ORDER BY id',ids);
}
async function listing(db,p,priv=false,history=false,sport='football',historyDay=''){
 const page=Math.max(1,Math.min(10000,Number(p.get('page'))||1)),size=Math.max(1,Math.min(100,Number(p.get('max_items')||p.get('limit'))||52));
 let where=[priv?'1=1':"(g.sport='motor' OR EXISTS (SELECT 1 FROM owner_catalog_sources s WHERE s.game_id=g.id))"],a=[];
 const chosen=priv?(p.get('sport')||'all'):sport;if(chosen!=='all'){if(!archiveSports.includes(chosen))return {success:true,data:[],total_files:0,total_size:0,total_duration:0,pagination:{current_page:1,total_pages:1,items_per_page:size,total_items:0}};where.push('g.sport=?');a.push(chosen);}
 const q=safe(p.get('q')||p.get('search'),150);
 if(q){where.push("(g.home||' '||g.away||' '||g.competition||' '||g.date||' '||g.id LIKE ? OR EXISTS(SELECT 1 FROM owner_catalog_sources s WHERE s.game_id=g.id AND (s.station LIKE ? OR s.id LIKE ? OR s.public_id=CAST(? AS INTEGER))))");a.push('%'+q+'%','%'+q+'%','%'+q+'%',/^\d+$/.test(q)?q:'0');}
 if(p.get('team')){where.push('(g.home=? COLLATE NOCASE OR g.away=? COLLATE NOCASE)');a.push(p.get('team'),p.get('team'));}
 if(p.get('competition')||p.get('championship')){where.push('g.competition=? COLLATE NOCASE');a.push(p.get('competition')||p.get('championship'));}
 if(p.get('commentary')){where.push('EXISTS(SELECT 1 FROM owner_catalog_sources s WHERE s.game_id=g.id AND s.commentary LIKE ?)');a.push('%'+p.get('commentary')+'%');}
 if(history){where.push("substr(g.date,6)=?");a.push((historyDay||saoPauloDate()).slice(5));}
 const clause=where.join(' AND '), total=(await db.prepare('SELECT count(*) AS n FROM owner_catalog_games g WHERE '+clause).bind(...a).first()).n;
 const stats=await db.prepare("SELECT count(*) AS total_files,coalesce(sum(s.file_size),0) AS total_size,coalesce(sum(CASE WHEN s.duration GLOB '*:*:??' THEN cast(substr(s.duration,1,instr(s.duration,':')-1) AS INTEGER)*3600+cast(substr(s.duration,-5,2) AS INTEGER)*60+cast(substr(s.duration,-2) AS INTEGER) ELSE 0 END),0) AS total_duration FROM owner_catalog_sources s JOIN owner_catalog_games g ON g.id=s.game_id WHERE "+clause).bind(...a).first();
 const games=await rows(db,'SELECT g.id,g.sport,g.date,g.home,g.away,g.competition,g.phase,g.home_goals,g.away_goals,json_remove(g.metadata,\'$.details\') AS metadata FROM owner_catalog_games g WHERE '+clause+' ORDER BY date DESC,id LIMIT ? OFFSET ?', [...a,size,(page-1)*size]);
 const ss=await sources(db,games.map(g=>g.id),priv),group=new Map();
 for(const s of ss){if(!group.has(s.game_id))group.set(s.game_id,[]);group.get(s.game_id).push(s);}
 return {success:true,...stats,data:games.map(g=>priv?{...g,sources:group.get(g.id)||[]}:item(g,group.get(g.id)||[])),pagination:{current_page:page,total_pages:Math.max(1,Math.ceil(total/size)),items_per_page:size,total_items:total}};
}
async function get(db,id,priv=false){
 const numeric=/^\d+$/.test(String(id))?Number(id):null;
 const g=await db.prepare('SELECT * FROM owner_catalog_games WHERE id=? OR id=(SELECT game_id FROM owner_catalog_sources WHERE id=? OR public_id=?)').bind(id,id,numeric).first();
 if(!g)return null;
 const ss=await sources(db,[g.id],priv);
 if(!priv&&g.sport!=='motor'&&!ss.length)return null;
 return {g,ss,selected:ss.find(x=>x.id===id||(numeric!==null&&Number(x.public_id)===numeric))};
}
export async function catalogPublic(r,env,path,method){
 if(!path.startsWith(base+'/'))return null;
 if(method!=='GET')return err('Método não permitido',405);
 const sub=path.slice(base.length),p=new URL(r.url).searchParams,db=env.DB;
 if(sub==='/changelog')return changelog(db,p);
 if(sub.startsWith('/directory/')){
  const kind=sub.split('/').pop(), queries={teams:"WITH raw AS (SELECT home name,coalesce(nullif(json_extract(metadata,'$.custom_logos.home'),''),nullif(json_extract(metadata,'$.home_logo'),'')) image FROM owner_catalog_games g WHERE sport='football' UNION ALL SELECT away name,coalesce(nullif(json_extract(metadata,'$.custom_logos.away'),''),nullif(json_extract(metadata,'$.away_logo'),'')) image FROM owner_catalog_games g WHERE sport='football'),counts AS (SELECT name,count(*) matches FROM raw GROUP BY name),logos AS (SELECT name,image,row_number() OVER (PARTITION BY name ORDER BY count(*) DESC,image ASC) rn FROM raw WHERE image IS NOT NULL AND image!='' GROUP BY name,image) SELECT c.name,c.matches,l.image FROM counts c LEFT JOIN logos l ON l.name=c.name AND l.rn=1",competitions:"WITH raw AS (SELECT competition name,sport,coalesce(nullif(json_extract(metadata,'$.custom_logos.competition'),''),nullif(json_extract(metadata,'$.competition_logo'),'')) image FROM owner_catalog_games g),counts AS (SELECT name,sport,count(*) matches FROM raw GROUP BY name,sport),logos AS (SELECT name,sport,image,row_number() OVER (PARTITION BY name,sport ORDER BY count(*) DESC,image ASC) rn FROM raw WHERE image IS NOT NULL AND image!='' GROUP BY name,sport,image) SELECT c.name,c.sport,c.matches,l.image FROM counts c LEFT JOIN logos l ON l.name=c.name AND l.sport IS c.sport AND l.rn=1",commentary:"SELECT commentary name,count(DISTINCT game_id) matches FROM owner_catalog_sources GROUP BY commentary"};
  if(!queries[kind])return err('Não encontrado',404);
  return json({items:(await rows(db,queries[kind])).filter(x=>x.name).map(x=>({...x,sport:x.sport||'football'}))});
 }
 if(sub==='/archive/matches'){
  const day=saoPauloDate();
  if(p.get('today_in_history'))return json({...await listing(db,p,false,true,'football',day),filters:{search:day}});
  return json({success:true,data:{}});
 }
 const m=sub.match(/^\/v2\/(?:matches\/(football|all|multisport|carnaval)|(?:motorsport))\/?(?:([a-zA-Z0-9-]+)(\/detail)?)?\/?$/);
 if(!m)return err('Não encontrado',404);
 const sport=m[1]||'motor';
 if(!m[2])return json(await listing(db,p,false,false,sport));
 if(!archiveSports.includes(sport)&&sport!=='all')return err('Evento não encontrado',404);
 const found=await get(db,m[2]);if(!found||(sport!=='all'&&found.g.sport!==sport))return err('Evento não encontrado',404);
const selectedSource=found.selected || (found.ss.length===1?found.ss[0]:undefined);
 const data=item(found.g,found.ss,selectedSource,true);
 const images=selectedSource?sourceGalleryUrls(found.g,selectedSource.id):galleryUrls(found.g);
 if(images.length){data.image=images;data.media={...(data.media||{}),image:images};}
 else if(selectedSource){delete data.image;if(data.media)delete data.media.image;}
 return json({success:true,data});
}
async function enrich(db,g,id){
 const u=new URL('https://api-archive.limaalef.com/v2/matches/football/'+(id?encodeURIComponent(id):''));
 if(!id){u.searchParams.set('team',g.home);u.searchParams.set('max_items','100');u.searchParams.set('page','1');}
 const res=await fetch(u,{headers:{Accept:'application/json'},signal:AbortSignal.timeout(10000)});
 if(!res.ok)throw Error('API de informações indisponível.');
 const raw=(await res.json()).data;
 const items=Array.isArray(raw)?raw:raw?[raw]:[];
 const matches=items.filter(x=>String(x.utcDate||x.date||'').slice(0,10)===g.date&&norm(x.home_team?.name)===norm(g.home)&&norm(x.away_team?.name)===norm(g.away)
 &&(g.home_goals==null||Number(x.home_team?.goals??x.score?.fullTime?.home)===g.home_goals)&&(g.away_goals==null||Number(x.away_team?.goals??x.score?.fullTime?.away)===g.away_goals));
 if(!matches.length)throw Error('Nenhuma correspondência exata encontrada. Informe o ID externo, se conhecido.');
 const signatures=new Set(matches.map(x=>JSON.stringify([x.home_team?.logo,x.away_team?.logo,x.competition?.logo])));
 if(signatures.size>1)throw Error('Correspondências ambíguas. Informe o ID externo.');
 const logo=v=>url(v)||(/^(?:teams_logos|competition_logos|channel_logos)\/[\p{L}\d_ .+%()\/-]+\.(?:svg|png|webp|jpg)$/iu.test(String(v||''))&&!String(v).includes('..')?'/'+String(v).split('/').map(encodeURIComponent).join('/'):'');
 const x=matches[0],previous=metadata(g),m={...previous,external_id:safe(x.sources?.[0]?.id||x.id,100),home_logo:logo(x.home_team?.logo)||previous.home_logo||'',away_logo:logo(x.away_team?.logo)||previous.away_logo||'',competition_logo:logo(x.competition?.logo)||previous.competition_logo||''};
 await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({external_id:m.external_id,home_logo:m.home_logo,away_logo:m.away_logo,competition_logo:m.competition_logo,...(x.venue?.city?{location:{city:safe(x.venue.city),region:safe(x.venue.region)}}:{})}),g.id).run();
 return m;
}

const validDate=v=>typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString().slice(0,10)===v;
const validGoal=v=>v===null||(Number.isInteger(v)&&v>=0&&v<=999);
function parseEvents(v){
 if(v==null)return {events:[]};
 if(!Array.isArray(v)||v.length>30)return {error:'Informe até 30 eventos no grupo.'};
 const events=[];
 for(const raw of v){
  if(!raw||typeof raw!=='object')return {error:'Evento inválido.'};
  const event_type=safe(raw.event_type||raw.name,120),date=raw.date||raw.utcDate?String(raw.date||raw.utcDate).slice(0,10):'';
  const filled=event_type||date||raw.station||raw.commentary||raw.origin||raw.type||raw.quality||raw.audio||raw.duration||raw.notes;
  if(!filled)continue;
  if(!event_type)return {error:'Informe o nome de cada evento do grupo.'};
  if(date&&!validDate(date))return {error:'Data de evento inválida.'};
  let file_size=raw.file_size;if(file_size===''||file_size==null)file_size=null;else{file_size=Number(file_size);if(!Number.isSafeInteger(file_size)||file_size<0)return {error:'Tamanho inválido.'};}
  events.push({event_type,date,station:safe(raw.station,120),origin:safe(raw.origin,80),commentary:safe(raw.commentary,200),type:safe(raw.type,80),quality:safe(raw.quality,40),audio:safe(raw.audio,40),duration:safe(raw.duration,20),bitrate:safe(raw.bitrate,20),file_size,notes:safe(raw.notes,1000),active:raw.active===true||raw.active===1});
 }
 return {events};
}
const externalId=v=>/^[a-zA-Z0-9_-]{1,100}$/.test(String(v||''));
const externalBase='https://api-archive.limaalef.com/v2/matches/football/';
function externalMatch(x){
 const raw=String(x.utcDate||x.date||''), stamp=Date.parse(raw);
 const local=Number.isFinite(stamp)&&raw.includes('T')?new Date(stamp-10800000).toISOString():raw;
 const date=local.slice(0,10), hg=x.home_team?.goals??x.score?.fullTime?.home??null,ag=x.away_team?.goals??x.score?.fullTime?.away??null;
 const goal=v=>v===null||v===''?null:Number(v);
 const id=String(x.sources?.[0]?.id??x.id??'');
 const logo=v=>url(v)||(/^\/?(?:teams_logos|competition_logos)\/[\p{L}\d_ .+%()/-]+\.(?:svg|png|webp|jpg)$/iu.test(String(v||''))&&!String(v).includes('..')?'/'+String(v).replace(/^\//,''):'');
 return {external_id:id,city:safe(x.venue?.city),region:safe(x.venue?.region),home:safe(x.home_team?.name),away:safe(x.away_team?.name),competition:safe(x.competition?.name||x.championship?.name),phase:safe(x.competition?.phase||x.championship?.phase),date,time:local.includes('T')?local.slice(11,16):'',home_goals:goal(hg),away_goals:goal(ag),home_logo:logo(x.home_team?.logo),away_logo:logo(x.away_team?.logo),competition_logo:logo(x.competition?.logo)};
}
async function externalRequest(id,p){
 const u=new URL(externalBase+(id?encodeURIComponent(id):''));
 if(p)for(const [k,v] of p)u.searchParams.set(k,v);
 const r=await fetch(u,{headers:{Accept:'application/json'},signal:AbortSignal.timeout(10000)});
 if(!r.ok)throw Error('API de informações indisponível. Use o cadastro manual.');
 return r.json();
}
async function searchExternal(p){
 const team=safe(p.get('team'),120),date=safe(p.get('date'),10),competition=safe(p.get('competition'),120),page=Math.max(1,Math.min(1000,Math.floor(Number(p.get('page'))||1)));
 if(!team)return err('Informe o nome de um time para buscar.');
 if(date&&!validDate(date))return err('Data inválida.');
 try{
  const d=await externalRequest(null,new URLSearchParams({team,max_items:'100',page:String(page)}));
  const data=(Array.isArray(d.data)?d.data:[]).map(externalMatch).filter(x=>externalId(x.external_id)&&validDate(x.date)&&x.home&&x.away&&x.competition&&(!date||x.date===date)&&(!competition||norm(x.competition).includes(norm(competition))));
  return json({data,pagination:{current_page:page,total_pages:Math.max(1,Number(d.pagination?.total_pages)||1)}});
 }catch{return err('API de informações indisponível. Use o cadastro manual.',502);}
}
async function createGame(r,db){
 let x;try{x=await r.json();}catch{return err('Dados inválidos.');}
 if(!x||typeof x!=='object')return err('Dados inválidos.');
 const sport=x.sport||'football';if(!archiveSports.includes(sport))return err('Categoria inválida.');const football=sport==='football';
 let m={created_manually:true},v=x;
 if(x.external_id){
  if(!football)return err('A associação externa está disponível somente para futebol.');
  if(!externalId(x.external_id))return err('ID externo inválido.');
  try{
   const d=await externalRequest(x.external_id),raw=Array.isArray(d.data)?d.data[0]:d.data;
   if(!raw)return err('Partida não encontrada na API.',404);
   v=externalMatch(raw);m={external_id:String(x.external_id),home_logo:v.home_logo,away_logo:v.away_logo,competition_logo:v.competition_logo,location:{city:v.city,region:v.region}};
  }catch{return err('Não foi possível consultar a partida na API.',502);}
 }
 try{for(const [field,key] of Object.entries(logoFields)){if(Object.hasOwn(x,field)){const logo=customLogo(x[field]);if(logo)(m.custom_logos??={})[key]=logo;}}}catch(e){return err(e.message);}
 if(sport==='motor'){
  const parsed=parseEvents(x.events);if(parsed.error)return err(parsed.error);
  const end=typeof x.end_date==='string'?x.end_date:'';if(end&&!validDate(end))return err('Data final inválida.');
  const groupName=safe(v.phase)||safe(v.home);v={...v,home:groupName,phase:groupName};
  if(end)m.end_date=end;if(parsed.events.length)m.events=parsed.events;
 }
 const home=safe(v.home),away=football?safe(v.away):'',competition=safe(v.competition),phase=safe(v.phase),date=v.date,time=v.time||'',hg=football?v.home_goals??null:null,ag=football?v.away_goals??null:null,price=x.price_cents??null;
 if(!home||(football&&(!away||norm(home)===norm(away)))||!competition||!validDate(date)||time&&!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)||!validGoal(hg)||!validGoal(ag)||(hg===null)!==(ag===null)||!validPrice(price))return err('Verifique times, campeonato, data, horário, placar e preço.');
 const rowsOnDate=await rows(db,'SELECT id,home,away,competition,phase,metadata FROM owner_catalog_games WHERE date=? AND sport=?',[date,sport]);
 const duplicate=rowsOnDate.find(g=>norm(g.home)===norm(home)&&norm(g.away)===norm(away)&&norm(g.competition)===norm(competition)&&(football||norm(g.phase)===norm(phase)));
 const sameExternal=m.external_id?await db.prepare("SELECT id FROM owner_catalog_games WHERE json_extract(metadata,'$.external_id')=?").bind(m.external_id).first():null;
 if(duplicate||sameExternal)return json({error:'Partida já cadastrada. Abra o registro existente para adicionar fontes.',existing_id:(duplicate||sameExternal).id},409);
 const key=(football?[date,norm(home),norm(away),norm(competition)]:[sport,date,norm(home),norm(competition),norm(phase)]).join('|');
 const id='game-'+Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(key))),b=>b.toString(16).padStart(2,'0')).join('').slice(0,32);
 for(const k of ['city','region'])if(safe(x[k]))(m.location_override??={})[k]=safe(x[k]);
 if(time)m.kickoff_excel=date+'T'+time+':00-03:00';
 if(price!==null)m.price_cents=price;
 const result=await db.prepare('INSERT OR IGNORE INTO owner_catalog_games(id,date,home,away,competition,phase,home_goals,away_goals,metadata,sport) VALUES(?,?,?,?,?,?,?,?,?,?)').bind(id,date,home,away,competition,phase,hg,ag,JSON.stringify(m),sport).run();
 if(!result.meta.changes)return json({error:'Partida já cadastrada.',existing_id:id},409);
 await logChange(db,{id,sport,date,home,away,competition,phase,home_goals:hg,away_goals:ag},'added');
 return json({ok:true,id},201);
}

export async function catalogAdmin(r,env,path,method){
 if(path!==admin&&!path.startsWith(admin+'/'))return null;
 const db=env.DB,p=new URL(r.url).searchParams;
 if(path===admin&&method==='GET')return json(await listing(db,p,true));
 if(path===admin&&method==='POST')return createGame(r,db);
 if(path===admin+'/search-external'&&method==='GET')return searchExternal(p);
 const m=path.slice(admin.length).match(/^\/([a-zA-Z0-9-]+)(?:\/(sources|enrich|images))?$/);
 if(!m)return err('Não encontrado',404);
 const f=await get(db,m[1],true);if(!f)return err('Jogo não encontrado',404);
 if(method==='GET'&&!m[2])return json({game:f.g,sources:f.ss,images:galleryUrls(f.g),source_images:sourceGalleryMap(f.g,f.ss)});
 if(method==='PUT'&&m[2]==='images')return saveGallery(r,db,f.g,f.ss);
 if(method==='PATCH'&&!m[2]){
  const x=await r.json(),k=x.field,v=x.value;
  if(Object.hasOwn(logoFields,k)){
   let logo;try{logo=customLogo(v);}catch(e){return err(e.message);}
   await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({custom_logos:{[logoFields[k]]:logo}}),f.g.id).run();
  }else if(['city','region'].includes(k)){
   await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({location_override:{[k]:safe(v)||null}}),f.g.id).run();
  }else if(k==='price_cents'){
   if(!validPrice(v))return err('Informe um valor em centavos maior que zero ou deixe vazio.');
   await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({price_cents:v}),f.g.id).run();
  }else if(k==='end_date'){
   if(f.g.sport!=='motor')return err('Campo inválido.');
   const end=v==null||v===''?'':String(v);if(end&&!validDate(end))return err('Data final inválida.');
   await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({end_date:end||null}),f.g.id).run();
  }else if(k==='events'){
   if(f.g.sport!=='motor')return err('Campo inválido.');
   const parsed=parseEvents(v);if(parsed.error)return err(parsed.error);
   await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({events:parsed.events}),f.g.id).run();
  }else{
   if(!['home','away','competition','phase','date','home_goals','away_goals'].includes(k))return err('Campo inválido.');
   let val=v;
   if(k==='date'){
    if(typeof v!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(v)||!Number.isFinite(Date.parse(v))||new Date(v).toISOString().slice(0,10)!==v)return err('Data inválida.');
   }else if(k.endsWith('_goals')){
    if(v!==null&&(!Number.isInteger(v)||v<0||v>999))return err('Placar inválido.');
   }else{
    val=safe(v);if(['home','away','competition'].includes(k)&&!val)return err('Preencha o campo.');
   }
   const patch={};
   if(val!==f.g[k]&&['date','home','away','competition','home_goals','away_goals'].includes(k)){
    patch.external_id=null;patch.details=null;patch.location=null;
    if(k==='date'){patch.kickoff_excel=null;patch.kickoff_api=null;}
    if(k==='home'){patch.home_logo=null;patch.custom_logos={home:null};}
    if(k==='away'){patch.away_logo=null;patch.custom_logos={away:null};}
    if(k==='competition'){patch.competition_logo=null;patch.custom_logos={competition:null};}
   }
   if(k==='phase'&&f.g.sport==='motor')await db.prepare('UPDATE owner_catalog_games SET phase=?,home=?,metadata=json_patch(metadata,?) WHERE id=?').bind(val,val,JSON.stringify(patch),f.g.id).run();
   else await db.prepare('UPDATE owner_catalog_games SET '+k+'=?,metadata=json_patch(metadata,?) WHERE id=?').bind(val,JSON.stringify(patch),f.g.id).run();
  }
  const logged={...f.g};
  if(['home','away','competition','phase','date','home_goals','away_goals'].includes(k))logged[k]=k==='date'||k.endsWith('_goals')?v:safe(v);
  if(k==='phase'&&f.g.sport==='motor')logged.home=logged.phase;
  await logChange(db,logged,'modified');
  return json({ok:true});
 }
 if(method==='PATCH'&&m[2]==='sources'){
  const x=await r.json(),old=f.ss.find(s=>s.id===x.id),k=x.field,v=x.value;
  if(!old)return err('Fonte inválida');
  if(k==='public_id'){
   if(!Number.isSafeInteger(v)||v<1||v>999999999)return err('Informe um ID inteiro entre 1 e 999999999.');
   if(await db.prepare('SELECT id FROM owner_catalog_sources WHERE public_id=? AND id<>?').bind(v,old.id).first())return err('Este ID público já pertence a outra fonte.',409);
   try{await db.prepare('UPDATE owner_catalog_sources SET public_id=? WHERE id=? AND game_id=?').bind(v,old.id,f.g.id).run();}catch(e){if(/UNIQUE constraint failed/i.test(String(e)))return err('Este ID público já pertence a outra fonte.',409);throw e;}
  }else if(k==='station_logo_url'){
   let logo;try{logo=customLogo(v);}catch(e){return err(e.message);}
   await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({source_logo_overrides:{[old.id]:logo}}),f.g.id).run();
  }else if(k==='price_cents'){
   if(!validPrice(v))return err('Informe um valor em centavos maior que zero ou deixe vazio.');
   await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({source_prices:{[old.id]:v}}),f.g.id).run();}else if(['event_name','event_date','event_country'].includes(k)){const val=safe(v,k==='event_date'?10:300);if(k==='event_date'&&val&&!validDate(val))return err('Data de evento inválida.');await db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({source_events:{[old.id]:{[k.slice(6)]:val||''}}}),f.g.id).run();
  }else{
   if(!['station','origin','commentary','quality','audio','duration','file_size','bitrate','notes','storage','active','private_url'].includes(k))return err('Campo inválido.');
   let val=safe(v,k==='private_url'?2000:k==='notes'?1000:300);
   if(k==='station'&&!val)return err('Informe a emissora ou fonte.');
   if(k==='private_url'&&val&&!url(val))return err('Informe um link HTTPS válido.');
   if(k==='file_size'){val=v===null?null:Number(v);if(val!==null&&(!Number.isSafeInteger(val)||val<0))return err('Tamanho inválido.');}
   if(k==='active'){if(typeof v!=='boolean')return err('Disponibilidade inválida.');val=v?1:0;}
   const update=db.prepare('UPDATE owner_catalog_sources SET '+k+'=? WHERE id=? AND game_id=?').bind(val,old.id,f.g.id);
   if(k==='station'&&norm(old.station)!==norm(val))await db.batch([update,db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({source_logo_overrides:{[old.id]:null}}),f.g.id)]);else await update.run();
  }
  await logChange(db,f.g,'modified',k==='station'?safe(v,300):old.station,old.id);
  return json({ok:true});
 }
 if(method==='POST'&&m[2]==='enrich'){if(f.g.sport!=='football')return err('A associação externa está disponível somente para futebol.');try{const x=await r.json();const metadata=await enrich(db,f.g,safe(x.external_id,100));await logChange(db,f.g,'modified');return json({metadata});}catch(e){return err(e.message,422);}}
 if(method==='POST'&&m[2]==='sources'){
  const x=await r.json(),old=f.ss.find(s=>s.id===x.id);
  if(x.id&&!old)return err('Fonte inválida');
  if('price_cents' in x&&!validPrice(x.price_cents))return err('Preço inválido.');
  const id=old?.id||'src-'+crypto.randomUUID(),link=safe(x.private_url,2000);
  let stationLogoValue;try{if(Object.hasOwn(x,'station_logo_url'))stationLogoValue=customLogo(x.station_logo_url);}catch(e){return err(e.message);}
  if(link&&!url(link))return err('Informe um link HTTPS válido.');
  if(!safe(x.station))return err('Informe a emissora ou fonte.');
  const bytes=x.file_size===''||x.file_size==null?null:Number(x.file_size);
  if(bytes!==null&&(!Number.isSafeInteger(bytes)||bytes<0))return err('Tamanho inválido.');
  const insert=db.prepare('INSERT INTO owner_catalog_sources(id,game_id,station,origin,commentary,quality,audio,duration,file_size,bitrate,notes,storage,active,private_url) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET station=excluded.station,origin=excluded.origin,commentary=excluded.commentary,quality=excluded.quality,audio=excluded.audio,duration=excluded.duration,file_size=excluded.file_size,bitrate=excluded.bitrate,notes=excluded.notes,storage=excluded.storage,active=excluded.active,private_url=excluded.private_url').bind(id,f.g.id,safe(x.station),safe(x.origin),safe(x.commentary),safe(x.quality),safe(x.audio),safe(x.duration),bytes,safe(x.bitrate),safe(x.notes,1000),safe(x.storage),x.active===true?1:0,link);
  const statements=[insert];
  if(stationLogoValue!==undefined||(old&&norm(old.station)!==norm(x.station)))statements.push(db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({source_logo_overrides:{[id]:stationLogoValue??null}}),f.g.id));
  if('price_cents' in x)statements.push(db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({source_prices:{[id]:x.price_cents}}),f.g.id));const eName=safe(x.event_name,300),eDate=safe(x.event_date,10),eCountry=safe(x.event_country,300);if(eDate&&!validDate(eDate))return err('Data de evento inválida.');if(eName||eDate||eCountry)statements.push(db.prepare('UPDATE owner_catalog_games SET metadata=json_patch(metadata,?) WHERE id=?').bind(JSON.stringify({source_events:{[id]:{name:eName,date:eDate,country:eCountry}}}),f.g.id));
  await db.batch(statements);
  await logChange(db,f.g,old?'modified':'added',safe(x.station),id);
  return json({ok:true,id});
 }
 if(method==='DELETE'&&!m[2]){
  await logChange(db,f.g,'removed');
  await db.batch([db.prepare('DELETE FROM owner_catalog_sources WHERE game_id=?').bind(f.g.id),db.prepare('DELETE FROM owner_catalog_games WHERE id=?').bind(f.g.id)]);
  return json({ok:true});
 }
 return err('Método não permitido',405);
}
export async function catalogOrderItems(env,items){
 const out=[],seen=new Set();
 for(const i of items){
  const f=await get(env.DB,i.id);
  if(!f||i.sport!==f.g.sport||(!f.selected&&f.ss.length!==1)||!(f.selected||f.ss[0])?.active)throw Error('Selecione uma fonte disponível do nosso acervo.');
  const s=f.selected||f.ss[0],g=f.g;
  if(seen.has(s.id))throw Error('Fonte duplicada.');seen.add(s.id);
  const priv=await env.DB.prepare('SELECT private_url FROM owner_catalog_sources WHERE id=? AND active=1').bind(s.id).first();
  out.push({...i,id:s.id,label:g.sport==='football'?g.home+' '+(g.home_goals??'')+' × '+(g.away_goals??'')+' '+g.away:g.home,date:metadata(g).kickoff_excel||metadata(g).kickoff_api||g.date,meta:[g.competition,g.phase,s.station].filter(Boolean).join(' · '),station:s.station,catalogPriceCents:sourcePrice(metadata(g),s.id),link:priv?.private_url?{url:priv.private_url,disabled:true,expiresAt:null}:null});
 }
 return out;
}

