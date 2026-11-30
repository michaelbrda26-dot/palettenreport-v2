import {createHmac,timingSafeEqual} from 'node:crypto';

export default async req=>{
 const out=(v,s=200)=>Response.json(v,{
 status:s,
 headers:{'Cache-Control':'no-store'}
 });

 if(req.method!=='POST')
 return out({error:'Methode'},405);

 const {
 SUPABASE_SECRET_KEY:key,
 SUPABASE_URL:url,
 SESSION_SECRET:secret
 }=process.env;

 if(!key||!url||!secret||secret.length<32)
 return out({error:'Server nicht eingerichtet'},503);

 const db=async(path,method='GET',body)=>{
 const r=await fetch(url.replace(/\/$/,'')+'/rest/v1/'+path,{
 method,
 headers:{
 apikey:key,
 'Content-Type':'application/json',
 Prefer:'return=representation'
 },
 body:body===undefined?undefined:JSON.stringify(body)
 });
 if(!r.ok){
 const err=await r.json().catch(()=>({}));
 console.error('Supabase HTTP:',r.status,
 'Fehlercode:',err.code||'unbekannt');
 throw Error('Datenbankfehler');
}
 return r.json();
 };

 const sign=p=>createHmac('sha256',secret).update(p).digest('hex');

  .map(s=>s.filialnummer);
 const pin=p=>typeof p==='string'&&/^\d{6}$/.test(p);
 const name=n=>typeof n==='string'&&n.trim().length>0&&n.length<=80;
 const id=s=>typeof s==='string'&&/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(s);
 const date=s=>typeof s==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s;
   try{
 const b=await req.json();
const stores=(await db('filialen?select=filialnummer'))
  .map(s=>s.filialnummer);
    if(b.action==='aktive_filialen'){
  return out(await db(
    'filialen?aktiv=eq.true&select=filialnummer&order=filialnummer'
  ));
}
 if(b.action==='register'){
 const f=Number(b.filiale);

 if(!stores.includes(f)||
 !name(b.vorname)||!name(b.nachname)||
 !pin(b.pin)||b.pin!==b.pin2||
 b.code!==String(f)+String(f))
 return out({error:'Eingaben prüfen'},400);

 const result=await db(
 'rpc/mitarbeiter_registrieren','POST',{
 p_filiale:f,
 p_vorname:b.vorname.trim(),
 p_nachname:b.nachname.trim(),
 p_code:b.code,
 p_pin:b.pin
 });

 if(result!=='Registrierung erfolgreich')
 return out({error:result},400);

 return out({message:result});
 }

 if(b.action==='login'){
 const f=b.filiale==null?null:Number(b.filiale);

 if((f!==null&&!stores.includes(f))||
 !name(b.vorname)||!name(b.nachname)||!pin(b.pin))
 return out({error:'Eingaben prüfen'},400);

 const result=await db(
 'rpc/benutzer_anmelden_v2','POST',{
 p_filiale:f,
 p_vorname:b.vorname.trim(),
 p_nachname:b.nachname.trim(),
 p_pin:b.pin
 });

 if(!result.ok)
 return out({error:result.meldung},401);

 const p=Buffer.from(JSON.stringify({
 id:result.id,
version:result.session_version,
exp:Date.now()+8*3600000
 })).toString('base64url');

 return out({
 token:p+'.'+sign(p),
 role:result.rolle,
  pin_aendern:result.pin_aendern,
 filiale:result.filialnummer,
 name:result.vorname+' '+result.nachname
 });
 }
      const parts=String(b.token||'').split('.');
 const [p,h]=parts;

 if(parts.length!==2||!p||!h||
 !/^[a-f0-9]{64}$/.test(h)||
 !timingSafeEqual(Buffer.from(h),Buffer.from(sign(p))))
 return out({error:'Bitte anmelden'},401);

 const session=JSON.parse(
 Buffer.from(p,'base64url').toString()
 );

 if(!id(session.id)||
 !Number.isFinite(session.exp)||
 session.exp<=Date.now())
 return out({error:'Sitzung abgelaufen'},401);

 const users=await db(
 'benutzer?id=eq.'+session.id+
 '&select=id,vorname,nachname,rolle,filialnummer,aktiv,pin_aendern,session_version,gesperrt_bis'
 );

 const u=users[0];

if(!u||!u.aktiv)
return out({error:'Zugang gesperrt'},403);

if(session.version!==u.session_version)
return out({error:'Bitte erneut anmelden'},401);

if(u.pin_aendern&&b.action!=='pin_aendern')
return out({error:'Bitte zuerst PIN ändern'},403);

if(u.gesperrt_bis&&
Date.parse(u.gesperrt_bis)>Date.now())
return out({error:'Zugang für 15 Minuten gesperrt'},403);

if(b.action==='pin_aendern'){
  if(!pin(b.alt)||!pin(b.neu)||
     b.alt===b.neu||b.neu!==b.neu2)
    return out({error:'PIN-Eingaben überprüfen'},400);

  const changed=await db(
    'rpc/pin_aendern_sicher','POST',{
      p_benutzer:u.id,
      p_alt:b.alt,
      p_neu:b.neu,
      p_version:session.version
    }
  );

  if(changed==='gesperrt')
    return out({error:'Zugang gesperrt'},403);

  if(changed==='falsch')
    return out({error:'Bisherige PIN falsch'},400);

  if(changed!=='ok')
    return out({error:'Bitte erneut anmelden'},401);

  return out({
    message:'PIN erfolgreich geändert',
    relogin:true
  });
}
 const admin=u.rolle==='admin';
 const vl=u.rolle==='vl';
 const fl=u.rolle==='filialleitung';
 const ma=u.rolle==='mitarbeiter';

 const username=u.vorname+' '+u.nachname;

 if(!admin&&!vl&&!fl&&!ma)
 return out({error:'Keine Berechtigung'},403);

 const filialliste=await db(
 'filialen?order=filialnummer'
 );

 if(!admin&&!vl&&!filialliste.some(
 s=>s.filialnummer===u.filialnummer&&s.aktiv
 ))
 return out({error:'Filiale nicht freigeschaltet'},403);

 if(b.action==='filialen'){
 return out(admin||vl?filialliste:
 filialliste.filter(
 s=>s.filialnummer===u.filialnummer
 ));
 }
      if(b.action==='dashboard'){
 if(!admin&&!vl)
 return out({error:'Keine Berechtigung'},403);

 if(!date(b.date))
 return out({error:'Datum ungültig'},400);

 const result=await Promise.all(
 filialliste.map(async s=>{
 const q='filialnummer=eq.'+s.filialnummer+
 '&report_datum=eq.'+b.date;

 const rows=await db(
 'paletten?'+q+'&select=status&limit=1000'
 );

 const vor=await db(
 'vorlieferungen?'+q+'&select=hu_nummer&limit=1000'
 );

 const erledigt=rows.filter(
 r=>r.status==='Erledigt'
 ).length;

 return {
 filialnummer:s.filialnummer,
 aktiv:s.aktiv,
 gesamt:rows.length,
 erledigt,
 offen:rows.length-erledigt,
 vorlieferungen:vor.length,
 prozent:rows.length?
 Math.round(erledigt/rows.length*100):0
 };
 })
 );

 return out(result);
 }

 if(b.action==='filiale_status'){
 if(!admin)
 return out({error:'Keine Berechtigung'},403);

 const f=Number(b.filiale);

 if(!stores.includes(f)||typeof b.aktiv!=='boolean')
 return out({error:'Eingaben prüfen'},400);

 await db(
 'filialen?filialnummer=eq.'+f,
 'PATCH',{aktiv:b.aktiv}
 );

 return out({message:'Filialstatus gespeichert'});
 }
if(b.action==='benutzer_loeschen'){
  if(!admin)
    return out({error:'Keine Berechtigung'},403);

  if(!id(b.id)||b.id===u.id)
    return out({error:'Benutzer ungültig'},400);

  const deleted=await db(
    'rpc/benutzer_loeschen','POST',{
      p_admin:u.id,
      p_benutzer:b.id
    }
  );

  if(!deleted)
    return out({error:'Löschen nicht möglich'},400);

  return out({message:'Benutzer gelöscht'});
}if(b.action==='benutzer_anlegen'){
  if(!admin&&!fl)
    return out({error:'Keine Berechtigung'},403);

  const r=b.rolle;
  const f=r==='vl'?null:Number(b.filiale);

  if(!['mitarbeiter','filialleitung','vl'].includes(r)||
     !name(b.vorname)||!name(b.nachname)||
     !pin(b.pin))
    return out({error:'Eingaben prüfen'},400);

  if(r!=='vl'&&!stores.includes(f))
    return out({error:'Filiale ungültig'},400);

  if(fl&&(r!=='mitarbeiter'||f!==u.filialnummer))
    return out({error:'Keine Berechtigung'},403);

  await db('rpc/benutzer_anlegen','POST',{
    p_filiale:f,
    p_vorname:b.vorname.trim(),
    p_nachname:b.nachname.trim(),
    p_rolle:r,
    p_pin:b.pin
  });

  return out({message:'Benutzer angelegt'});
}if(b.action==='pin_reset'){
  if(!admin&&!fl)
    return out({error:'Keine Berechtigung'},403);

  if(!id(b.id)||!pin(b.pin)||b.id===u.id)
    return out({error:'Eingaben prüfen'},400);

  const targets=await db(
    'benutzer?id=eq.'+b.id+
    '&select=id,rolle,filialnummer'
  );

  const t=targets[0];

  if(!t||t.rolle==='admin')
    return out({error:'Keine Berechtigung'},403);

  if(fl&&(t.rolle!=='mitarbeiter'||
    t.filialnummer!==u.filialnummer))
    return out({error:'Keine Berechtigung'},403);

  const reset=await db(
    'rpc/pin_zuruecksetzen','POST',{
      p_benutzer:t.id,
      p_pin:b.pin
    }
  );

  if(!reset)
    return out({error:'PIN-Reset fehlgeschlagen'},400);

  return out({message:'PIN zurückgesetzt'});
}if(b.action==='filiale_anlegen'){
  if(!admin)
    return out({error:'Keine Berechtigung'},403);

  const f=Number(b.filiale);

  if(!Number.isInteger(f)||f<100||f>999)
    return out({error:'Filialnummer ungültig'},400);

  if(stores.includes(f))
    return out({error:'Filiale existiert bereits'},400);

  await db('filialen','POST',{
    filialnummer:f,
    aktiv:false
  });

  return out({message:'Filiale angelegt'});
}
      if(b.action==='benutzer'){
 if(!admin&&!fl)
 return out({error:'Keine Berechtigung'},403);

 let q='benutzer?select=id,vorname,nachname,rolle,filialnummer,aktiv,letzter_login';

 if(fl)
 q+='&filialnummer=eq.'+u.filialnummer+
 '&rolle=eq.mitarbeiter';

 return out(await db(q+'&order=nachname'));
 }

 if(b.action==='benutzer_status'){
 if(!admin&&!fl)
 return out({error:'Keine Berechtigung'},403);

 if(!id(b.id)||
 typeof b.aktiv!=='boolean'||
 b.id===u.id)
 return out({error:'Eingaben prüfen'},400);

 let q='benutzer?id=eq.'+b.id+
'&rolle=neq.admin';

 if(fl)
 q+='&filialnummer=eq.'+u.filialnummer+
 '&rolle=eq.mitarbeiter';

 const changed=await db(q,'PATCH',{
 aktiv:b.aktiv,
 fehlversuche:0,
 gesperrt_bis:null
 });

 if(!changed.length)
 return out({error:'Benutzer nicht gefunden'},404);

 return out({message:'Benutzerstatus gespeichert'});
 }
      const f=admin||vl?Number(b.filiale):u.filialnummer;

 if(!stores.includes(f))
 return out({error:'Filiale ungültig'},400);

 if(!admin&&!vl&&b.filiale!=null&&Number(b.filiale)!==f)
 return out({error:'Keine Berechtigung'},403);

 const store=filialliste.find(s=>s.filialnummer===f);

 if(!store)
 return out({error:'Filiale nicht gefunden'},404);

 if(!date(b.date))
 return out({error:'Datum ungültig'},400);

 const filter='filialnummer=eq.'+f+
 '&report_datum=eq.'+b.date;

 const q='paletten?'+filter;

 if(b.action==='list')
 return out(await db(q+'&order=id&limit=1000'));

 if(b.action==='vorlieferungen')
 return out(await db(
 'vorlieferungen?'+filter+
 '&order=scan_zeit.desc&limit=1000'
 ));

 if(vl)
 return out({error:'Keine Berechtigung'},403);

 if(!store.aktiv)
 return out({error:'Filiale nicht freigeschaltet'},403);

 if(b.action==='scan'){
 let hu=String(b.hu||'').trim()
 .replace(/^\]C1/,'')
 .replace(/^\(00\)/,'').trim();

 if(/^00\d{18}$/.test(hu))
 hu=hu.slice(2);

 if(!/^\d{18}$/.test(hu))
 return out({error:'Ungültige HU'},400);

 const result=await db(
 'rpc/vorlieferung_scannen','POST',{
 p_filiale:f,
 p_datum:b.date,
 p_hu:hu,
 p_name:username
 });

 if(result==='kontrolliert')
 return out({
 message:'Palette kontrolliert',
 kind:'ok'
 });

 if(result==='bereits')
 return out({
 message:'Bereits kontrolliert',
 kind:'warn'
 });

 if(result==='gespeichert')
 return out({
 message:'Vorlieferung gespeichert',
 kind:'ok'
 });

 return out({error:'Scan nicht möglich'},400);
 }
      if(!admin&&!fl)
 return out({error:'Keine Berechtigung'},403);

 if(b.action==='import'){

 if(!Array.isArray(b.rows)||
 !b.rows.length||b.rows.length>1000)
 return out({error:'CSV-Größe ungültig'},400);

 const seen=new Set();

 const rows=b.rows.map(r=>{
 if(!r||typeof r.hu!=='string'||
 !/^\d{18}$/.test(r.hu)||
 r.barcode!=='00'+r.hu||
 typeof r.area!=='string'||
 !r.area.trim()||seen.has(r.hu))
 throw Error('CSV: ungültige oder doppelte HU');

 seen.add(r.hu);

 return {
 hu:r.hu,
 area:r.area.trim().slice(0,200),
 barcode:r.barcode
 };
 });

 const anzahl=await db(
 'rpc/report_importieren','POST',{
 p_filiale:f,
 p_datum:b.date,
 p_rows:rows
 });

 return out({
 message:'Import erfolgreich – Vorlieferungen abgeglichen',
 anzahl
 });
 }

 if(b.action==='undo'){
 if(typeof b.hu!=='string'||!/^\d{18}$/.test(b.hu))
 return out({error:'Ungültige HU'},400);

 const changed=await db(
 q+'&hu_nummer=eq.'+b.hu,'PATCH',{
 status:'Offen',
 gescannt_von:null,
 scan_zeit:null
 });

 if(!changed.length)
 return out({error:'Palette nicht gefunden'},404);

 return out({message:'Zurückgesetzt'});
 }

 return out({error:'Unbekannte Aktion'},400);

 }catch(e){
 return out({
 error:String(e.message).startsWith('CSV:')
 ?e.message
 :'Anfrage fehlgeschlagen'
 },400);
 }
};
