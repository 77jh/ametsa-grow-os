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
const token=j.result.access_token;
async function get(p){const time=String(Date.now()),signature=crypto.createHmac('sha256',secret).update(id+token+time+'GET\n'+hash+'\n\n'+p).digest('hex').toUpperCase();const response=await fetch(base+p,{headers:{client_id:id,access_token:token,t:time,sign:signature,sign_method:'HMAC-SHA256'},signal:AbortSignal.timeout(8000)});const result=await response.json();if(!response.ok||!result.success)throw Error('Tuya consulta: '+(Number.isInteger(result.code)?result.code:'error'));return result.result;}
if(req.body?.action!=='devices')return res.json({message:'Autenticación Tuya correcta. No se han consultado ni controlado dispositivos.'});
try{const result=await get('/v2.0/cloud/thing/device?page_size=20');const list=Array.isArray(result)?result:result?.list;if(!Array.isArray(list))throw Error('Formato de lista no reconocido');const devices=list.filter(d=>typeof d.id==='string'&&/^[a-zA-Z0-9_-]+$/.test(d.id)).slice(0,20).map(d=>({id:d.id,name:String(d.customName||d.name||'Dispositivo').slice(0,100),category:String(d.category||''),online:typeof d.online==='boolean'?d.online:null,status:[]}));let warning='';if(devices.length){try{const statuses=await get('/v1.0/iot-03/devices/status?device_ids='+devices.map(d=>d.id).join(','));if(!Array.isArray(statuses))throw Error();for(const d of devices){const x=statuses.find(v=>v.id===d.id);d.status=(Array.isArray(x?.status)?x.status:[]).filter(v=>/^(switch(_[0-9]+|_led)?|temp_current|va_temperature|humidity_value|va_humidity|cur_power|cur_voltage|cur_current|add_ele|water_level)$/.test(v.code)&&['number','boolean','string'].includes(typeof v.value)).map(v=>({code:v.code,value:v.value}));}}catch{warning='No se pudieron consultar las lecturas.';}}return res.json({message:devices.length?'Dispositivos encontrados (hasta 20).':'No hay dispositivos vinculados al proyecto.',devices,warning});}catch(e){return res.status(502).json({message:'Autenticación correcta; consulta de dispositivos fallida. '+(/^Tuya consulta: [0-9]+$/.test(e.message)?e.message:'Revisa permisos de consulta.')});}
}catch{return res.status(502).json({message:'No se pudo completar la comprobación de conexión'});}
};