// Supabase Edge Function "push": sends the notifications that the database says are due.
// It holds no secrets: the signing key is made on first use and kept in a private table.
// Calling it does nothing except send what is already due, once.
const env=k=>globalThis.Deno?.env.get(k)||'';
const te=new TextEncoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const un64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const cat=(...a)=>{const o=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){o.set(x,i);i+=x.length}return o};
const hkdf=async(salt,ikm,info,len)=>new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info},await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']),len*8));

export const makeKeys=async()=>{
  const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  return{pub:b64(await crypto.subtle.exportKey('raw',k.publicKey)),jwk:await crypto.subtle.exportKey('jwk',k.privateKey)};
};
// RFC 8291 message encryption
export const seal=async(p256dh,auth,text)=>{
  const ua=un64(p256dh),me=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
  const pub=new Uint8Array(await crypto.subtle.exportKey('raw',me.publicKey));
  const secret=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:await crypto.subtle.importKey('raw',ua,{name:'ECDH',namedCurve:'P-256'},false,[])},me.privateKey,256));
  const ikm=await hkdf(un64(auth),secret,cat(te.encode('WebPush: info\0'),ua,pub),32),salt=crypto.getRandomValues(new Uint8Array(16));
  const key=await hkdf(salt,ikm,te.encode('Content-Encoding: aes128gcm\0'),16),iv=await hkdf(salt,ikm,te.encode('Content-Encoding: nonce\0'),12);
  const body=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},await crypto.subtle.importKey('raw',key,'AES-GCM',false,['encrypt']),cat(te.encode(text),new Uint8Array([2]))));
  return cat(salt,new Uint8Array([0,0,16,0,65]),pub,body);
};
export const vapid=async(endpoint,keys)=>{
  const j=o=>b64(te.encode(JSON.stringify(o))),m=j({typ:'JWT',alg:'ES256'})+'.'+j({aud:new URL(endpoint).origin,exp:Math.floor(Date.now()/1000)+3600,sub:'https://ahmedqasem139-sketch.github.io/my-tasks/'});
  const {kty,crv,x,y,d}=keys.jwk,k=await crypto.subtle.importKey('jwk',{kty,crv,x,y,d},{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
  return`vapid t=${m}.${b64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k,te.encode(m)))}, k=${keys.pub}`;
};
const secret=()=>{try{const v=Object.values(JSON.parse(env('SUPABASE_SECRET_KEYS')))[0];if(v)return v}catch{}return env('SUPABASE_SERVICE_ROLE_KEY')};
const rpc=async(name,args={})=>{
  const k=secret(),r=await fetch(env('SUPABASE_URL')+'/rest/v1/rpc/'+name,{method:'POST',headers:{apikey:k,...(k.startsWith('eyJ')&&{authorization:'Bearer '+k}),'content-type':'application/json'},body:JSON.stringify(args)});
  if(!r.ok)throw new Error(name+' '+r.status);
  const t=await r.text();return t?JSON.parse(t):null;
};
const getKeys=async()=>{
  const a=await rpc('push_key',{new_pub:null,new_jwk:null});if(a[0])return a[0];
  const n=await makeKeys();return(await rpc('push_key',{new_pub:n.pub,new_jwk:n.jwk}))[0];
};
const send=async(m,keys)=>{
  const body=await seal(m.p256dh,m.auth,JSON.stringify({title:m.title,body:m.body,tag:m.tag}));
  for(let i=0;i<2;i++){
    const r=await fetch(m.endpoint,{method:'POST',headers:{authorization:await vapid(m.endpoint,keys),'content-encoding':'aes128gcm','content-type':'application/octet-stream',ttl:'3600',urgency:'high'},body});
    await r.body?.cancel();
    if(r.status===404||r.status===410){await rpc('push_gone',{e:m.endpoint});return'gone'}
    if(r.status<500&&r.status!==429)return r.status;
    await new Promise(x=>setTimeout(x,1500));
  }
  return'failed';
};
const CORS={'access-control-allow-origin':'*','access-control-allow-headers':'authorization, apikey, content-type, x-client-info','access-control-allow-methods':'GET, POST, OPTIONS'};
export const handler=async q=>{
  if(q.method==='OPTIONS')return new Response(null,{headers:CORS});
  try{
    const keys=await getKeys();
    if(q.method==='GET')return Response.json({key:keys.pub},{headers:CORS});
    const l=await rpc('push_take'),out=await Promise.all(l.map(m=>send(m,keys).catch(()=>'failed')));
    for(const x of out)if(x!==201)console.log('push result',x);
    return Response.json({sent:out.filter(x=>x>=200&&x<300).length,of:out.length},{headers:CORS});
  }catch(e){console.error(String(e));return Response.json({error:'unavailable'},{status:500,headers:CORS})}
};
globalThis.Deno?.serve?.(handler);
