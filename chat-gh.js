// وتساب GH — مدمج في خادم لمحة بطلب محمد «اربطه مع خادم منصة لمحة».
// مساراته منفصلة تحت /chat-gh/ وبياناته في ملف مستقل، بلا لعبة وبلا متجر.
// Node بلا مكتبات. تنبيه: قرص الاستضافة المجانية مؤقت؛ بلا حفظ خارجي قد
// تُصفَّر البيانات عند إعادة النشر. المكالمات WebRTC بـ STUN فقط (بلا TURN)
// فقد لا تتصل في بعض الشبكات.
'use strict';
const fs=require('fs'),path=require('path'),crypto=require('crypto');
const DATA_FILE=process.env.CHAT_GH_DATA_FILE||path.join(__dirname,'chat-gh-data.json');
const VERSION='2.2.0',MAX_BODY=5*1024*1024,MAX_MEDIA=3_400_000,STATUS_TTL=864e5;
let db={users:[],sessions:[],messages:[],groups:[],statuses:[],communities:[],channels:[],channelPosts:[],events:[],broadcasts:[],calls:[],signals:[],scheduledCalls:[],otp:[],otpTickets:[]};
try{if(fs.existsSync(DATA_FILE))db=Object.assign(db,JSON.parse(fs.readFileSync(DATA_FILE,'utf8')))}catch(e){console.error(e.message)}
for(const k of Object.keys(db))if(!Array.isArray(db[k]))db[k]=[];
let timer=null;
function flush(){try{fs.writeFileSync(DATA_FILE+'.tmp',JSON.stringify(db));fs.renameSync(DATA_FILE+'.tmp',DATA_FILE)}catch(e){console.error(e.message)}}
function save(){if(timer)return;timer=setTimeout(()=>{timer=null;flush()},30)}

const id=()=>crypto.randomBytes(9).toString('hex'),now=()=>Date.now();
const hash=(pw,salt)=>crypto.scryptSync(String(pw),salt,64).toString('hex');
const DEF_PRIV={lastSeen:'everyone',online:'everyone',photo:'everyone',about:'everyone',links:'everyone',status:'everyone',readReceipts:true,disappearing:0,groups:'everyone',liveLocation:'nobody',silenceUnknownCalls:false,appLock:false,chatLock:false,cameraEffects:true};
const DEF_SET={theme:'light',wallpaper:'sand',brightness:100,bubble:'indigo',icon:'indigo',notifications:true,msgNotif:true,groupNotif:true,callNotif:true,statusNotif:true,vibrate:true,sound:true,enterSend:false,mediaQuality:'auto',autoDownload:true};
function ensure(u){u.privacy=Object.assign({},DEF_PRIV,u.privacy||{});u.settings=Object.assign({},DEF_SET,u.settings||{});
 u.favorites=u.favorites||[];u.blocked=u.blocked||[];u.starred=u.starred||[];u.lists=u.lists||[];u.phone=u.phone||'';u.twoStep=u.twoStep||'';return u}
db.users.forEach(ensure);
function isContact(a,b){return db.messages.some(m=>!m.conv.startsWith('g:')&&m.conv.split(':').includes(a)&&m.conv.split(':').includes(b))}
function canSee(viewer,u,field){if(!viewer||viewer.id===u.id)return true;const v=(u.privacy||{})[field]||'everyone';
 if(v==='nobody')return false;if(v==='contacts')return isContact(viewer.id,u.id);return true}
function pub(u,viewer){ensure(u);const seeLS=canSee(viewer,u,'lastSeen'),seeOn=canSee(viewer,u,'online');
 return{id:u.id,name:u.name,handle:u.handle,phone:viewer&&viewer.id===u.id?u.phone:(canSee(viewer,u,'links')?u.phone:''),
  bio:canSee(viewer,u,'about')?u.bio||'':'',avatar:canSee(viewer,u,'photo')?u.avatar||'':'',
  online:seeOn&&now()-(u.lastSeen||0)<45000,lastSeen:seeLS?u.lastSeen||0:0}}
function meFull(u){ensure(u);return{...pub(u,u),email:u.email,privacy:u.privacy,settings:u.settings,
 favorites:u.favorites,blocked:u.blocked,starred:u.starred,lists:u.lists}}
function send(res,code,obj){res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Access-Control-Allow-Origin':'*','Access-Control-Allow-Headers':'Content-Type, Authorization','Access-Control-Allow-Methods':'GET,POST,OPTIONS'});res.end(JSON.stringify(obj))}
function body(req){return new Promise((res,rej)=>{let s=0;const c=[];req.on('data',x=>{s+=x.length;if(s>MAX_BODY){rej(new Error('too_large'));req.destroy()}else c.push(x)});
 req.on('end',()=>{try{res(c.length?JSON.parse(Buffer.concat(c).toString()):{})}catch{rej(new Error('bad'))}});req.on('error',rej)})}
function auth(req){const t=String(req.headers.authorization||'').replace(/^Bearer\s+/i,'');
 const s=db.sessions.find(x=>x.token===t);if(!s)return null;const u=db.users.find(x=>x.id===s.userId);
 if(u){u.lastSeen=now();s.lastAt=now()}return u?ensure(u):null}
function session(u,device){const token=crypto.randomBytes(32).toString('hex');
 db.sessions.push({token,userId:u.id,createdAt:now(),lastAt:now(),device:String(device||'هذا الجهاز').slice(0,60)});save();return token}
function handle(name){let base=String(name||'user').trim().toLowerCase().replace(/[^a-z0-9_]/g,'').slice(0,16)||'user',h=base,n=0;
 while(db.users.some(u=>u.handle===h))h=base+(++n);return h}

// ===== رمز SMS: لا حساب ولا دخول إلا بعد تحقق الرمز على الخادم =====
// المزود من متغيرات البيئة فقط، لا أسرار في الكود. المزود التجريبي test
// يعمل فقط عندما NODE_ENV=test (اختبار محلي)، ولا يُفعّل في الإنتاج أبدًا.
const SMS={provider:(process.env.SMS_PROVIDER||'').toLowerCase(),
 from:process.env.SMS_FROM||'',apiKey:process.env.SMS_API_KEY||'',
 apiSecret:process.env.SMS_API_SECRET||'',accountSid:process.env.SMS_ACCOUNT_SID||'',
 webhookUrl:process.env.SMS_WEBHOOK_URL||'',webhookToken:process.env.SMS_WEBHOOK_TOKEN||'',
 testOutbox:process.env.SMS_TEST_OUTBOX||''};
function smsConfigured(){
 if(SMS.provider==='test')return process.env.NODE_ENV==='test'&&!!SMS.testOutbox;
 if(SMS.provider==='twilio')return !!(SMS.accountSid&&SMS.apiSecret&&SMS.from);
 if(SMS.provider==='vonage')return !!(SMS.apiKey&&SMS.apiSecret&&SMS.from);
 if(SMS.provider==='webhook')return !!SMS.webhookUrl;
 return false}
async function sendSms(phone,text){
 if(SMS.provider==='test'){if(process.env.NODE_ENV!=='test')throw new Error('sms_not_configured');
  fs.appendFileSync(SMS.testOutbox,JSON.stringify({phone,text,at:now()})+'\n');return}
 if(SMS.provider==='twilio'){
  const r=await fetch(`https://api.twilio.com/2010-04-01/Accounts/${SMS.accountSid}/Messages.json`,
   {method:'POST',headers:{Authorization:'Basic '+Buffer.from(SMS.accountSid+':'+SMS.apiSecret).toString('base64'),
    'Content-Type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams({To:phone,From:SMS.from,Body:text})});
  if(!r.ok)throw new Error('sms_send_failed');return}
 if(SMS.provider==='vonage'){
  const r=await fetch('https://rest.nexmo.com/sms/json',{method:'POST',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({api_key:SMS.apiKey,api_secret:SMS.apiSecret,from:SMS.from,to:phone.replace(/^\+/,''),text})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok||!(d.messages&&d.messages[0]&&d.messages[0].status==='0'))throw new Error('sms_send_failed');return}
 if(SMS.provider==='webhook'){
  const r=await fetch(SMS.webhookUrl,{method:'POST',
   headers:{'Content-Type':'application/json',...(SMS.webhookToken?{Authorization:'Bearer '+SMS.webhookToken}:{})},
   body:JSON.stringify({to:phone,text})});
  if(!r.ok)throw new Error('sms_send_failed');return}
 throw new Error('sms_not_configured')}
const OTP_TTL=5*60*1000,OTP_RESEND=60*1000,OTP_MAX_ATTEMPTS=5,OTP_MAX_SENDS=5,OTP_WINDOW=3600*1000;
const otpHash=(code,salt)=>crypto.createHmac('sha256',salt).update(String(code)).digest('hex');
function normPhone(ccIn,phoneIn){const cc=String(ccIn||'').replace(/[^\d+]/g,'');
 let phone=String(phoneIn||'').trim();
 phone=phone.startsWith('+')?'+'+phone.replace(/\D/g,''):cc+phone.replace(/\D/g,'').replace(/^0+/,'');
 return{cc:cc||('+'+phone.replace(/\D/g,'').slice(0,3)),phone}}
const convKey=(a,b)=>[a,b].sort().join(':');
function groupOf(conv){return conv.startsWith('g:')?db.groups.find(g=>g.id===conv.slice(2)):null}
function canAccess(u,conv){const g=groupOf(conv);if(g)return g.members.includes(u.id);
 const p=conv.split(':');return p.length===2&&p.includes(u.id)&&p.every(x=>db.users.some(y=>y.id===x))}
function msgOut(m,viewer){const s=db.users.find(x=>x.id===m.from);
 return{id:m.id,conv:m.conv,from:m.from,fromName:s?s.name:'',kind:m.kind,text:m.text||'',media:m.media||'',
  meta:m.meta||{},at:m.at,read:(m.readBy||[]).some(x=>x!==m.from),starred:viewer?(viewer.starred||[]).includes(m.id):false,
  votes:m.votes||{}}}
const KINDS=['text','image','audio','document','location','contact','poll','event'];
function makeMsg(me,conv,b){const kind=KINDS.includes(b.kind)?b.kind:'text',text=String(b.text||'').slice(0,4000),media=String(b.media||'');
 if(kind==='text'&&!text.trim())throw new Error('اكتب رسالة');
 if(['image','audio','document'].includes(kind)&&(!media.startsWith('data:')||media.length>MAX_MEDIA))throw new Error('الملف كبير أو غير صالح (الحد نحو 2.5MB)');
 const meta=(b.meta&&typeof b.meta==='object')?JSON.parse(JSON.stringify(b.meta).slice(0,4000)):{};
 if(kind==='poll'){meta.options=(Array.isArray(meta.options)?meta.options:[]).map(x=>String(x).slice(0,120)).filter(Boolean).slice(0,12);
  if(!meta.question||meta.options.length<2)throw new Error('الاستطلاع يحتاج سؤالًا وخيارين على الأقل')}
 if(kind==='location'&&(!isFinite(+meta.lat)||!isFinite(+meta.lng)))throw new Error('الموقع غير صالح');
 const ttl=+(me.privacy.disappearing||0);
 const m={id:id(),conv,from:me.id,kind,text,media:['image','audio','document'].includes(kind)?media:'',meta,at:now(),readBy:[me.id],votes:{},expiresAt:ttl?now()+ttl*1000:0};
 db.messages.push(m);save();return m}

function chatGhHealth(){return{app:'whatsapp-gh',version:VERSION,path:'/chat-gh',auth:'sms-code',
 smsVerification:smsConfigured(),smsProvider:smsConfigured()?SMS.provider:null,
 users:db.users.length,messages:db.messages.length}}
async function handleChatGh(req,res,pathname){const url=new URL(req.url,'http://x');
 let p=pathname;if(p.startsWith('/chat-gh'))p=p.slice('/chat-gh'.length)||'/';
 if(req.method==='OPTIONS')return send(res,200,{ok:true});
 try{
  if(p==='/health')return send(res,200,{ok:true,app:'mohammed-chat',version:VERSION,scope:'messaging-only',
   includesLamha:true,hostedOn:'lamha-server',includesGame:false,includesStore:false,auth:'sms-code',smsVerification:smsConfigured(),smsProvider:smsConfigured()?SMS.provider:null,
   calls:'webrtc-stun-only-no-turn',users:db.users.length,messages:db.messages.length});
  if(p==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});
   return res.end('<!doctype html><html dir="rtl" lang="ar"><meta charset="utf-8"><title>دردشة محمد</title><body style="font-family:sans-serif;text-align:center;padding:40px"><h1>دردشة محمد</h1><p>خادم المراسلة شغال. افتح التطبيق وسجّل برقم جوالك.</p></body></html>')}
  if((p==='/api/register'||p==='/api/login')&&req.method==='POST')
   return send(res,410,{error:'الدخول بكلمة المرور أُلغي؛ الحساب والدخول بس بعد رمز SMS'});
  if(p==='/api/auth/sms/request'&&req.method==='POST'){const b=await body(req);
   const{cc,phone}=normPhone(b.countryCode,b.phone);
   if(!/^\+\d{7,15}$/.test(phone))return send(res,400,{error:'اكتب رقم جوال صحيحًا مع مفتاح الدولة'});
   if(!smsConfigured())return send(res,503,{error:'إرسال SMS لسا غير مفعّل حتى يُربط مزود رسائل؛ ما انفتح حساب وما أُرسل رمز وهمي',smsNotConfigured:true});
   db.otp=(db.otp||[]).filter(o=>now()-o.windowStart<OTP_WINDOW);
   let o=db.otp.find(x=>x.phone===phone);
   if(o&&now()-o.sentAt<OTP_RESEND)return send(res,429,{error:'انتظر قبل إعادة إرسال الرمز',resendIn:Math.ceil((OTP_RESEND-(now()-o.sentAt))/1000)});
   if(o&&o.sends>=OTP_MAX_SENDS)return send(res,429,{error:'أُرسل الرمز مرات كثيرة لهذا الرقم، جرّب بعد ساعة'});
   const code=String(crypto.randomInt(0,1000000)).padStart(6,'0'),salt=crypto.randomBytes(16).toString('hex');
   const rec={phone,countryCode:cc,hash:otpHash(code,salt),salt,expiresAt:now()+OTP_TTL,attempts:0,
    sentAt:now(),sends:(o?o.sends:0)+1,windowStart:o?o.windowStart:now()};
   db.otp=db.otp.filter(x=>x.phone!==phone);db.otp.push(rec);save();
   try{await sendSms(phone,`رمز وتساب GH: ${code}\nلا تشاركه مع أحد. ينتهي بعد 5 دقائق.`)}
   catch(e){db.otp=db.otp.filter(x=>x!==rec);save();
    return send(res,502,{error:'ما قدرنا نرسل رسالة SMS الآن، جرّب بعد شوي'})}
   return send(res,200,{ok:true,phone,existing:db.users.some(u=>u.phone===phone),
    expiresIn:OTP_TTL/1000,resendIn:OTP_RESEND/1000})}
  if(p==='/api/auth/sms/verify'&&req.method==='POST'){const b=await body(req);
   const{cc,phone}=normPhone(b.countryCode,b.phone),code=String(b.code||'').replace(/\D/g,'');
   const o=(db.otp||[]).find(x=>x.phone===phone);
   if(!o||now()>o.expiresAt){db.otp=(db.otp||[]).filter(x=>x.phone!==phone);save();
    return send(res,401,{error:'الرمز انتهى أو ما طُلب رمز لهذا الرقم، اطلب رمزًا جديدًا'})}
   if(o.attempts>=OTP_MAX_ATTEMPTS){db.otp=db.otp.filter(x=>x.phone!==phone);save();
    return send(res,429,{error:'محاولات كثيرة غلط، اطلب رمزًا جديدًا'})}
   const okCode=code.length===6&&crypto.timingSafeEqual(Buffer.from(otpHash(code,o.salt)),Buffer.from(o.hash));
   if(!okCode){o.attempts++;save();
    return send(res,401,{error:'الرمز غلط',attemptsLeft:OTP_MAX_ATTEMPTS-o.attempts})}
   db.otp=db.otp.filter(x=>x.phone!==phone);
   const u=db.users.find(x=>x.phone===phone);
   if(u){ensure(u);u.lastSeen=now();save();
    return send(res,200,{token:session(u,b.device),user:meFull(u),existing:true})}
   const ticket=crypto.randomBytes(24).toString('hex');
   db.otpTickets=(db.otpTickets||[]).filter(t=>now()<t.expiresAt);
   db.otpTickets.push({hash:otpHash(ticket,'ticket'),phone,countryCode:cc,expiresAt:now()+10*60*1000});save();
   return send(res,200,{ok:true,needName:true,ticket,phone})}
  if(p==='/api/auth/sms/complete'&&req.method==='POST'){const b=await body(req);
   const name=String(b.name||'').trim();
   if(name.length<2)return send(res,400,{error:'اكتب اسمك'});
   db.otpTickets=(db.otpTickets||[]).filter(t=>now()<t.expiresAt);
   const t=db.otpTickets.find(x=>x.hash===otpHash(String(b.ticket||''),'ticket'));
   if(!t)return send(res,401,{error:'انتهت جلسة التحقق، اطلب رمز SMS من جديد'});
   if(db.users.some(u=>u.phone===t.phone))return send(res,409,{error:'هذا الرقم عنده حساب، سجّل الدخول برمز SMS'});
   db.otpTickets=db.otpTickets.filter(x=>x!==t);
   const u=ensure({id:id(),name,email:'',phone:t.phone,countryCode:t.countryCode,
    handle:handle(b.handle||name),bio:'',avatar:'',createdAt:now(),lastSeen:now()});
   db.users.push(u);save();
   return send(res,200,{token:session(u,b.device),user:meFull(u),existing:false})}

  const me=auth(req);if(!me)return send(res,401,{error:'سجّل الدخول برقم جوالك أولًا'});
  if(p==='/api/me')return send(res,200,{user:meFull(me)});
  if(p==='/api/logout'&&req.method==='POST'){const t=String(req.headers.authorization||'').replace(/^Bearer\s+/i,'');
   db.sessions=db.sessions.filter(s=>s.token!==t);save();return send(res,200,{ok:true})}
  if(p==='/api/profile'&&req.method==='POST'){const b=await body(req);
   if(b.name!==undefined&&String(b.name).trim().length>=2)me.name=String(b.name).trim().slice(0,60);
   if(b.bio!==undefined)me.bio=String(b.bio).slice(0,160);
   if(b.avatar!==undefined&&String(b.avatar).length<=MAX_MEDIA)me.avatar=String(b.avatar);
   save();return send(res,200,{user:meFull(me)})}
  if(p==='/api/account'&&req.method==='POST'){const b=await body(req);
   if(b.handle!==undefined){const h=String(b.handle).trim().toLowerCase().replace(/^@/,'');
    if(!/^[a-z0-9_]{3,20}$/.test(h))return send(res,400,{error:'اسم المستخدم إنجليزي 3-20 حرفًا/رقمًا'});
    if(db.users.some(u=>u.id!==me.id&&u.handle===h))return send(res,409,{error:'اسم المستخدم مأخوذ'});me.handle=h}
   if(b.email!==undefined){const e=String(b.email).trim().toLowerCase();
    if(e&&!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e))return send(res,400,{error:'بريد غير صحيح'});
    if(e&&db.users.some(u=>u.id!==me.id&&u.email===e))return send(res,409,{error:'البريد مستخدم'});me.email=e}
   if(b.phone!==undefined){const ph='+'+String(b.phone).replace(/\D/g,'');
    if(!/^\+\d{7,15}$/.test(ph))return send(res,400,{error:'رقم غير صحيح'});
    if(db.users.some(u=>u.id!==me.id&&u.phone===ph))return send(res,409,{error:'الرقم عنده حساب'});me.phone=ph}
   save();return send(res,200,{user:meFull(me)})}
  if(p==='/api/settings'&&req.method==='POST'){const b=await body(req);
   if(b.privacy)for(const k of Object.keys(DEF_PRIV))if(b.privacy[k]!==undefined)me.privacy[k]=b.privacy[k];
   if(b.settings)for(const k of Object.keys(DEF_SET))if(b.settings[k]!==undefined)me.settings[k]=b.settings[k];
   for(const k of['favorites','blocked','starred'])if(Array.isArray(b[k]))me[k]=[...new Set(b[k].map(String))].slice(0,500);
   if(Array.isArray(b.lists))me.lists=b.lists.slice(0,30).map(l=>({id:String(l.id||id()),name:String(l.name||'قائمة').slice(0,40),
    convs:Array.isArray(l.convs)?l.convs.map(String).slice(0,200):[]}));
   save();return send(res,200,{user:meFull(me)})}
  if(p==='/api/search'){const q=String(url.searchParams.get('q')||'').trim().toLowerCase().replace(/^@/,'');
   const digits=q.replace(/\D/g,'');
   const list=db.users.filter(u=>u.id!==me.id&&!(u.blocked||[]).includes(me.id)&&
    (!q||u.name.toLowerCase().includes(q)||u.handle.toLowerCase().includes(q)||(digits&&u.phone.replace(/\D/g,'').includes(digits))))
    .slice(0,50).map(u=>pub(u,me));return send(res,200,{users:list})}
  if(p==='/api/devices'){const t=String(req.headers.authorization||'').replace(/^Bearer\s+/i,'');
   return send(res,200,{devices:db.sessions.filter(s=>s.userId===me.id)
    .map(s=>({id:s.token.slice(0,8),device:s.device||'جهاز',createdAt:s.createdAt,lastAt:s.lastAt||s.createdAt,current:s.token===t}))})}
  if(p==='/api/devices/revoke'&&req.method==='POST'){const b=await body(req);
   const t=String(req.headers.authorization||'').replace(/^Bearer\s+/i,'');
   db.sessions=db.sessions.filter(s=>!(s.userId===me.id&&s.token!==t&&(b.all||s.token.startsWith(String(b.id||'x')))));
   save();return send(res,200,{ok:true})}
  if(p==='/api/conversations'){db.messages=db.messages.filter(m=>!m.expiresAt||m.expiresAt>now());
   const by={};const ensureC=c=>by[c]||(by[c]={conv:c,last:null,unread:0});
   ensureC(convKey(me.id,me.id));
   for(const m of db.messages){if(!canAccess(me,m.conv))continue;const c=ensureC(m.conv);
    if(!c.last||m.at>c.last.at)c.last=m;
    if(m.from!==me.id&&!(m.readBy||[]).includes(me.id))c.unread++}
   for(const g of db.groups)if(g.members.includes(me.id))ensureC('g:'+g.id);
   const label=m=>!m?'':m.kind==='text'?m.text:{image:'📷 صورة',audio:'🎤 رسالة صوتية',document:'📄 مستند',
    location:'📍 موقع',contact:'👤 جهة اتصال',poll:'📊 '+(m.meta.question||'استطلاع'),event:'🗓 '+(m.meta.title||'مناسبة')}[m.kind]||'رسالة';
   const list=Object.values(by).map(c=>{let title,avatar='',other=null,members=0,communityId='';
    if(c.conv.startsWith('g:')){const g=groupOf(c.conv);title=g?g.name:'مجموعة';members=g?g.members.length:0;communityId=g?g.communityId||'':''}
    else{const oid=c.conv.split(':').find(x=>x!==me.id)||me.id;other=db.users.find(x=>x.id===oid);
     title=oid===me.id?me.name+' (أنت)':other?other.name:'شخص';avatar=other?pub(other,me).avatar:''}
    return{conv:c.conv,title,avatar,members,communityId,other:other?pub(other,me):null,unread:c.unread,
     favorite:me.favorites.includes(c.conv),lastText:label(c.last),lastAt:c.last?c.last.at:0,
     lastFromMe:c.last?c.last.from===me.id:false,lastRead:c.last?(c.last.readBy||[]).some(x=>x!==c.last.from):false,
     isGroup:c.conv.startsWith('g:'),isSelf:c.conv===convKey(me.id,me.id)}})
    .sort((a,b)=>(b.lastAt||0)-(a.lastAt||0));
   return send(res,200,{conversations:list})}
  if(p==='/api/messages'){const conv=String(url.searchParams.get('conv')||'');
   if(!canAccess(me,conv))return send(res,403,{error:'ما تقدر تشوف هذه المحادثة'});
   db.messages=db.messages.filter(m=>!m.expiresAt||m.expiresAt>now());
   let changed=false;const list=db.messages.filter(m=>m.conv===conv).slice(-300).map(m=>{
    if(me.privacy.readReceipts&&m.from!==me.id&&!(m.readBy||[]).includes(me.id)){m.readBy=[...(m.readBy||[]),me.id];changed=true}
    return msgOut(m,me)});
   if(changed)save();
   let peer=null,group=null;const g=groupOf(conv);
   if(g)group={id:g.id,name:g.name,desc:g.desc||'',owner:g.owner,communityId:g.communityId||'',
    members:g.members.map(x=>{const u=db.users.find(y=>y.id===x);return u?pub(u,me):null}).filter(Boolean)};
   else{const oid=conv.split(':').find(x=>x!==me.id)||me.id;const o=db.users.find(x=>x.id===oid);peer=o?pub(o,me):null}
   return send(res,200,{messages:list,peer,group})}
  if(p==='/api/send'&&req.method==='POST'){const b=await body(req);let conv=String(b.conv||'');
   if(b.to){const o=db.users.find(x=>x.id===b.to);if(!o)return send(res,404,{error:'الشخص غير موجود'});
    ensure(o);if(o.blocked.includes(me.id))return send(res,403,{error:'ما تقدر ترسل لهذا الشخص'});
    if(me.blocked.includes(o.id))return send(res,403,{error:'أنت حاظر هذا الشخص، ارفع الحظر أولًا'});
    conv=convKey(me.id,o.id)}
   if(!conv||!canAccess(me,conv))return send(res,403,{error:'ما تقدر ترسل هنا'});
   const g=groupOf(conv);if(g&&g.announcement&&g.owner!==me.id)return send(res,403,{error:'الإعلانات للمشرف فقط'});
   try{const m=makeMsg(me,conv,b);return send(res,200,{message:msgOut(m,me)})}
   catch(e){return send(res,400,{error:e.message})}}
  if(p==='/api/poll/vote'&&req.method==='POST'){const b=await body(req);
   const m=db.messages.find(x=>x.id===b.messageId&&x.kind==='poll');
   if(!m||!canAccess(me,m.conv))return send(res,404,{error:'الاستطلاع غير موجود'});
   const opt=String(b.option||'');if(!(m.meta.options||[]).includes(opt))return send(res,400,{error:'خيار غير صالح'});
   m.votes=m.votes||{};for(const k of Object.keys(m.votes))m.votes[k]=m.votes[k].filter(x=>x!==me.id);
   m.votes[opt]=[...(m.votes[opt]||[]),me.id];save();return send(res,200,{message:msgOut(m,me)})}
  if(p==='/api/star'&&req.method==='POST'){const b=await body(req);
   const m=db.messages.find(x=>x.id===b.messageId);if(!m||!canAccess(me,m.conv))return send(res,404,{error:'الرسالة غير موجودة'});
   me.starred=b.starred?[...new Set([...me.starred,m.id])]:me.starred.filter(x=>x!==m.id);save();
   return send(res,200,{starred:me.starred})}
  if(p==='/api/starred'){const list=db.messages.filter(m=>me.starred.includes(m.id)&&canAccess(me,m.conv))
   .map(m=>msgOut(m,me));return send(res,200,{messages:list})}
  if(p==='/api/read-all'&&req.method==='POST'){let n=0;
   for(const m of db.messages)if(canAccess(me,m.conv)&&m.from!==me.id&&!(m.readBy||[]).includes(me.id)){m.readBy=[...(m.readBy||[]),me.id];n++}
   save();return send(res,200,{ok:true,read:n})}
  if(p==='/api/groups'&&req.method==='POST'){const b=await body(req),name=String(b.name||'').trim();
   if(name.length<2)return send(res,400,{error:'اكتب اسم المجموعة'});
   let members=[...new Set([me.id,...(Array.isArray(b.members)?b.members:[])])]
    .filter(x=>{const u=db.users.find(y=>y.id===x);return u&&(x===me.id||ensure(u).privacy.groups!=='nobody')});
   const g={id:id(),name:name.slice(0,60),desc:String(b.desc||'').slice(0,300),owner:me.id,members,
    communityId:String(b.communityId||''),announcement:!!b.announcement,createdAt:now()};
   db.groups.push(g);save();return send(res,200,{group:g,conv:'g:'+g.id})}
  if(p==='/api/communities'&&req.method==='GET'){
   const list=db.communities.filter(c=>c.members.includes(me.id)).map(c=>({...c,
    groups:db.groups.filter(g=>g.communityId===c.id).map(g=>({id:g.id,name:g.name,members:g.members.length,announcement:!!g.announcement,conv:'g:'+g.id}))}));
   return send(res,200,{communities:list})}
  if(p==='/api/communities'&&req.method==='POST'){const b=await body(req),name=String(b.name||'').trim();
   if(name.length<2)return send(res,400,{error:'اكتب اسم المجتمع'});
   const members=[...new Set([me.id,...(Array.isArray(b.members)?b.members:[])])].filter(x=>db.users.some(u=>u.id===x));
   const c={id:id(),name:name.slice(0,60),desc:String(b.desc||'').slice(0,500),owner:me.id,members,createdAt:now()};
   db.communities.push(c);
   const ann={id:id(),name:'إعلانات '+c.name,desc:'إعلانات المشرف',owner:me.id,members:[...members],communityId:c.id,announcement:true,createdAt:now()};
   db.groups.push(ann);save();return send(res,200,{community:c,announcementConv:'g:'+ann.id})}
  if(p==='/api/communities/group'&&req.method==='POST'){const b=await body(req);
   const c=db.communities.find(x=>x.id===b.communityId&&x.members.includes(me.id));
   if(!c)return send(res,404,{error:'المجتمع غير موجود'});
   const name=String(b.name||'').trim();if(name.length<2)return send(res,400,{error:'اكتب اسم المجموعة'});
   const g={id:id(),name:name.slice(0,60),desc:String(b.desc||'').slice(0,300),owner:me.id,
    members:[...c.members],communityId:c.id,announcement:false,createdAt:now()};
   db.groups.push(g);save();return send(res,200,{group:g,conv:'g:'+g.id})}
  if(p==='/api/channels'&&req.method==='GET'){
   const list=db.channels.map(c=>{const o=db.users.find(u=>u.id===c.owner);
    const posts=db.channelPosts.filter(x=>x.channelId===c.id).sort((a,b)=>b.at-a.at);
    return{id:c.id,name:c.name,desc:c.desc,owner:c.owner,ownerName:o?o.name:'',followers:c.followers.length,
     following:c.followers.includes(me.id),mine:c.owner===me.id,lastPost:posts[0]||null,posts:posts.slice(0,50)}});
   return send(res,200,{channels:list})}
  if(p==='/api/channels'&&req.method==='POST'){const b=await body(req),name=String(b.name||'').trim();
   if(name.length<2)return send(res,400,{error:'اكتب اسم القناة'});
   const c={id:id(),name:name.slice(0,60),desc:String(b.desc||'').slice(0,500),owner:me.id,followers:[me.id],createdAt:now()};
   db.channels.push(c);save();return send(res,200,{channel:c})}
  if(p==='/api/channels/follow'&&req.method==='POST'){const b=await body(req);
   const c=db.channels.find(x=>x.id===b.channelId);if(!c)return send(res,404,{error:'القناة غير موجودة'});
   c.followers=b.follow?[...new Set([...c.followers,me.id])]:c.followers.filter(x=>x!==me.id);
   save();return send(res,200,{followers:c.followers.length,following:c.followers.includes(me.id)})}
  if(p==='/api/channels/post'&&req.method==='POST'){const b=await body(req);
   const c=db.channels.find(x=>x.id===b.channelId);if(!c)return send(res,404,{error:'القناة غير موجودة'});
   if(c.owner!==me.id)return send(res,403,{error:'النشر لصاحب القناة فقط'});
   const text=String(b.text||'').slice(0,4000),media=String(b.media||'');
   if(!text.trim()&&!media)return send(res,400,{error:'اكتب منشورًا'});
   if(media&&(!media.startsWith('data:image')||media.length>MAX_MEDIA))return send(res,400,{error:'الصورة كبيرة'});
   const post={id:id(),channelId:c.id,from:me.id,text,media,at:now()};db.channelPosts.push(post);save();
   return send(res,200,{post})}
  if(p==='/api/status'&&req.method==='POST'){const b=await body(req);
   const kind=['text','image','audio','music','layout'].includes(b.kind)?b.kind:'text';
   const text=String(b.text||'').slice(0,300),media=String(b.media||'');
   if(!text.trim()&&!media)return send(res,400,{error:'اكتب حالة أو اختر صورة/صوت'});
   if(media&&(!media.startsWith('data:')||media.length>MAX_MEDIA))return send(res,400,{error:'الملف كبير أو غير صالح'});
   const s={id:id(),from:me.id,kind,text,media,bg:String(b.bg||'#4f46e5').slice(0,20),at:now(),views:[],reactions:{}};
   db.statuses.push(s);save();return send(res,200,{status:s})}
  if(p==='/api/statuses'){db.statuses=db.statuses.filter(s=>now()-s.at<STATUS_TTL);
   const list=db.statuses.filter(s=>{const u=db.users.find(x=>x.id===s.from);
     return u&&(s.from===me.id||canSee(me,ensure(u),'status'))})
    .sort((a,b)=>b.at-a.at).map(s=>{const u=db.users.find(x=>x.id===s.from);
     return{...s,mine:s.from===me.id,user:pub(u,me),viewCount:(s.views||[]).length}});
   return send(res,200,{statuses:list})}
  if(p==='/api/status/view'&&req.method==='POST'){const b=await body(req);
   const s=db.statuses.find(x=>x.id===b.statusId);if(!s)return send(res,404,{error:'الحالة انتهت'});
   s.views=[...new Set([...(s.views||[]),me.id])];save();return send(res,200,{views:s.views.length})}
  if(p==='/api/status/react'&&req.method==='POST'){const b=await body(req);
   const s=db.statuses.find(x=>x.id===b.statusId);if(!s)return send(res,404,{error:'الحالة انتهت'});
   s.reactions=s.reactions||{};s.reactions[me.id]=String(b.emoji||'❤️').slice(0,4);save();
   if(s.from!==me.id){try{makeMsg(me,convKey(me.id,s.from),{kind:'text',text:(b.reply?String(b.reply).slice(0,500):'تفاعل مع حالتك '+s.reactions[me.id])})}catch{}}
   return send(res,200,{ok:true})}
  if(p==='/api/events'&&req.method==='GET'){
   const list=db.events.filter(e=>e.owner===me.id||e.guests.includes(me.id)).sort((a,b)=>a.at-b.at);
   return send(res,200,{events:list})}
  if(p==='/api/events'&&req.method==='POST'){const b=await body(req),title=String(b.title||'').trim();
   if(title.length<2)return send(res,400,{error:'اكتب اسم المناسبة'});
   const guests=[...new Set([me.id,...(Array.isArray(b.guests)?b.guests:[])])].filter(x=>db.users.some(u=>u.id===x));
   const e={id:id(),title:title.slice(0,80),desc:String(b.desc||'').slice(0,500),place:String(b.place||'').slice(0,120),
    at:+b.at||now()+864e5,owner:me.id,guests,rsvp:{},createdAt:now()};
   db.events.push(e);
   for(const g of guests)if(g!==me.id)try{makeMsg(me,convKey(me.id,g),{kind:'event',text:title,
    meta:{eventId:e.id,title,at:e.at,place:e.place,desc:e.desc}})}catch{}
   save();return send(res,200,{event:e})}
  if(p==='/api/events/rsvp'&&req.method==='POST'){const b=await body(req);
   const e=db.events.find(x=>x.id===b.eventId&&(x.owner===me.id||x.guests.includes(me.id)));
   if(!e)return send(res,404,{error:'المناسبة غير موجودة'});
   e.rsvp=e.rsvp||{};e.rsvp[me.id]=['yes','no','maybe'].includes(b.answer)?b.answer:'maybe';save();
   return send(res,200,{event:e})}
  if(p==='/api/broadcasts'&&req.method==='GET')
   return send(res,200,{broadcasts:db.broadcasts.filter(x=>x.owner===me.id)});
  if(p==='/api/broadcasts'&&req.method==='POST'){const b=await body(req);
   const recipients=[...new Set(Array.isArray(b.recipients)?b.recipients:[])].filter(x=>x!==me.id&&db.users.some(u=>u.id===x));
   if(!recipients.length)return send(res,400,{error:'اختر شخصًا واحدًا على الأقل'});
   const bc={id:id(),name:String(b.name||'قائمة جماعية').slice(0,60),owner:me.id,recipients,createdAt:now()};
   db.broadcasts.push(bc);save();return send(res,200,{broadcast:bc})}
  if(p==='/api/broadcasts/send'&&req.method==='POST'){const b=await body(req);
   const bc=db.broadcasts.find(x=>x.id===b.broadcastId&&x.owner===me.id);
   if(!bc)return send(res,404,{error:'القائمة غير موجودة'});let sent=0;
   for(const r of bc.recipients){const o=db.users.find(u=>u.id===r);
    if(o&&!ensure(o).blocked.includes(me.id)){try{makeMsg(me,convKey(me.id,r),b);sent++}catch{}}}
   return send(res,200,{ok:true,sent})}
  // مكالمات WebRTC: إشارة فقط عبر الخادم، الصوت/الفيديو مباشر بين الجهازين (STUN بلا TURN)
  if(p==='/api/call/signal'&&req.method==='POST'){const b=await body(req);
   const to=db.users.find(u=>u.id===b.to);if(!to)return send(res,404,{error:'الشخص غير موجود'});
   ensure(to);if(to.blocked.includes(me.id))return send(res,403,{error:'ما تقدر تتصل بهذا الشخص'});
   if(b.type==='offer'&&to.privacy.silenceUnknownCalls&&!isContact(me.id,to.id))
    return send(res,403,{error:'هذا الشخص يسكّت مكالمات المجهولين'});
   const sig={id:id(),from:me.id,fromName:me.name,to:to.id,type:String(b.type||''),
    callId:String(b.callId||''),video:!!b.video,data:JSON.stringify(b.data||null).slice(0,60000),at:now(),seen:false};
   db.signals.push(sig);db.signals=db.signals.filter(s=>now()-s.at<300000);
   if(['offer','end','reject'].includes(sig.type))
    db.calls.push({id:id(),from:me.id,to:to.id,video:sig.video,type:sig.type,callId:sig.callId,at:now()});
   save();return send(res,200,{ok:true})}
  if(p==='/api/call/signals'){const list=db.signals.filter(s=>s.to===me.id&&!s.seen);
   for(const s of list)s.seen=true;if(list.length)save();
   return send(res,200,{signals:list.map(s=>({...s,data:JSON.parse(s.data)}))})}
  if(p==='/api/calls'){const list=db.calls.filter(c=>c.from===me.id||c.to===me.id)
    .sort((a,b)=>b.at-a.at).slice(0,100).map(c=>{const oid=c.from===me.id?c.to:c.from;
     const o=db.users.find(u=>u.id===oid);return{...c,outgoing:c.from===me.id,other:o?pub(o,me):null}});
   const scheduled=db.scheduledCalls.filter(c=>c.owner===me.id||c.withId===me.id).sort((a,b)=>a.at-b.at);
   return send(res,200,{calls:list,scheduled})}
  if(p==='/api/calls/schedule'&&req.method==='POST'){const b=await body(req);
   const o=db.users.find(u=>u.id===b.withId);if(!o)return send(res,404,{error:'اختر شخصًا'});
   const c={id:id(),owner:me.id,withId:o.id,withName:o.name,at:+b.at||now()+36e5,video:!!b.video,title:String(b.title||'مكالمة').slice(0,80)};
   db.scheduledCalls.push(c);save();return send(res,200,{scheduled:c})}
  if(p==='/api/backup'){const convs=db.messages.filter(m=>canAccess(me,m.conv)).map(m=>msgOut(m,me));
   return send(res,200,{backup:{app:'دردشة محمد',version:VERSION,exportedAt:now(),
    user:{name:me.name,handle:me.handle,phone:me.phone},messages:convs,
    note:'نسخة احتياطية لرسائلك أنت فقط. الاستعادة الكاملة غير مبنية بعد.'}})}
  return send(res,404,{error:'غير موجود'});
 }catch(e){if(e.message==='too_large')return send(res,413,{error:'الملف كبير جدًا'});
  console.error(e);return send(res,400,{error:'طلب غير صالح'})}
}
module.exports={handleChatGh,chatGhHealth,flushChatGh:flush,smsConfigured};
