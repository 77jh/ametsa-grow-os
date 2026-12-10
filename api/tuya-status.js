const crypto=require('node:crypto');
module.exports=async function(req,res){
res.setHeader('Cache-Control','no-store');
if(req.method!=='POST')return res.status(405).json({message:'Método no permitido'});
const allowed=process.env.TUYA_OWNER_EMAIL;
if(!allowed)return res.status(503).json({message:'Falta configurar TUYA_OWNER_EMAIL en Vercel'});
try{
const auth=req.headers.authorization||'';
if(!/^Bearer [\w.-]+$/.test(auth))return res.status(401).json({message:'Inicia sesión'});
const u=await fetch('https://xenzesjlqefhxbdndecw.supabase.co/auth/v1/user',{headers:{Authorization:auth,apikey:'sb_publishable_FdkwBvKeuZhurV4wC3DorQ_m63aqKaz'},signal:AbortSignal.timeout(8000)});
if(!u.ok)return res.status(401).json({message:'Sesión no válida'});
const user=await u.json();
if(!user.email_confirmed_at||String(user.email).toLowerCase()!==allowed.trim().toLowerCase())return res.status(403).json({message:'Cuenta no autorizada'});
const id=process.env.TUYA_ACCESS_ID,secret=process.env.TUYA_ACCESS_SECRET,base=process.env.TUYA_BASE_URL;
if(!id||!secret||base!=='https://openapi.tuyaeu.com')return res.status(503).json({message:'Revisa las variables Tuya de Europa Central'});
const path='/v1.0/token?grant_type=1',t=String(Date.now()),hash=crypto.createHash('sha256').update('').digest('hex');
const sign=crypto.createHmac('sha256',secret).update(id+t+'GET\n'+hash+'\n\n'+path).digest('hex').toUpperCase();
const r=await fetch(base+path,{headers:{client_id:id,t,sign,sign_method:'HMAC-SHA256'},signal:AbortSignal.timeout(8000)});
const j=await r.json();
if(!r.ok||!j.success||!j.result?.access_token)return res.status(502).json({message:'Tuya rechazó la autenticación. Código: '+(Number.isInteger(Number(j.code))&&j.code!=null?String(Number(j.code)):'desconocido')+'. HTTP '+r.status+'. '+(typeof j.msg==='string'&&/^[a-zA-Z _.,:;()/-]{1,120}$/.test(j.msg)?j.msg:'Mensaje no disponible')});
return res.json({message:'Autenticación Tuya correcta. No se han consultado ni controlado dispositivos.'});
}catch{return res.status(502).json({message:'No se pudo completar la comprobación de conexión'});}
};