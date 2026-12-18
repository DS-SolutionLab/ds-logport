'use strict'
const $=id=>document.getElementById(id)
translatePage()
$('language').value=lang
$('language').onchange=()=>setLanguage($('language').value)
$('langToggle').textContent=languageNames[lang==='de'?'en':'de']
$('langToggle').lang=lang==='de'?'en':'de'
$('langToggle').onclick=()=>setLanguage(lang==='de'?'en':'de')
let paused=false,last=0,version=0,admin=false,authenticated=false
const reasons={'invalid destination':t('Adresse ungültig. Erlaubt sind vollständige https-Adressen ohne Benutzerdaten.'),'invalid sender range':t('Absender prüfen: IP-Adressen oder Netze wie 10.0.0.0/16.'),'backup from newer release':t('Die Sicherung stammt von einer neueren LogPort-Version. Zuerst LogPort aktualisieren.'),
 'webhook disabled':t('Kein Webhook eingerichtet.'),'missing':t('Kein Webhook eingerichtet.'),'queue full':t('Warteschlange voll. Später erneut versuchen.'),'failed incident with original event required':t('Nur fehlgeschlagene Alarme mit erhaltener Originalmeldung lassen sich erneut senden.'),
 'name unavailable':t('Name bereits vergeben'),'restore already pending':t('Wiederherstellung läuft bereits.'),'invalid backup archive':t('Sicherung ungültig.'),'restart unavailable':t('Neustart nicht möglich. Container manuell neu starten.'),
 'group name taken':t('Gruppenname bereits vergeben.'),'group limit reached':t('Höchstens 50 Gruppen.'),'fallback group cannot be deleted':t('Die Gruppe „Sonstige“ kann nicht gelöscht werden.'),'group not found':t('Gruppe nicht gefunden. Seite neu laden.'),
 'category rule limit':t('Höchstens 200 Erkennungsregeln.'),'category rule not found':t('Erkennungsregel nicht gefunden. Seite neu laden.'),'view name taken':t('Name bereits vergeben'),'view limit reached':t('Höchstens 50 gespeicherte Ansichten.'),
 'OIDC not configured':t('SSO ist nicht eingerichtet.'),'OIDC discovery failed':t('SSO-Anbieter nicht erreichbar. Issuer-URL prüfen.'),'OIDC provider unavailable':t('SSO-Anbieter nicht erreichbar. Issuer-URL prüfen.'),'invalid OIDC configuration':t('SSO-Angaben prüfen: Issuer und Rücksprungadresse brauchen HTTPS.'),'too many OIDC requests':t('Zu viele Versuche. Bitte eine Minute warten.'),
 'export too large':t('Export zu groß. Zeitraum oder Filter eingrenzen (maximal 10.000 Einträge oder 16 MiB).'),'authentication rate limit capacity exhausted':t('Zu viele Versuche. Bitte eine Minute warten.')}
async function api(path,method='GET',body){
 let res
 try{res=await fetch('/api/v1/'+path,{method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})}
 catch{
  connectionState(false)
  throw Error(t('Verbindung unterbrochen. Daten werden nach dem Verbinden erneut geladen.'))
 }
 connectionState(true)
 if(res.status===401&&authenticated&&!path.startsWith('auth/')){location.reload();throw Error(t('Sitzung abgelaufen'))}
 if(!res.ok){
  const detail=(await res.text().catch(()=>'')).trim()
  throw Error(reasons[detail]||({400:t('Eingaben oder Suchmuster prüfen.'),413:t('Zu viele Treffer. Zeitraum oder Filter eingrenzen (maximal 10.000).'),422:path==='keys'?t('Höchstens 50 aktive Schlüssel.'):path==='backups/restore'?t('Sicherung ungültig.'):t('Name bereits vergeben oder Regelgrenze erreicht.'),401:t('Zugangsdaten oder Code ungültig. Verwende einen frischen Code.'),429:t('Zu viele Versuche. Bitte eine Minute warten.'),403:t('Keine Berechtigung'),409:path==='auth/invite'?t('Name bereits vergeben'):path==='backups/restore'?t('Wiederherstellung läuft bereits.'):t('Kein Webhook eingerichtet.'),500:t('Speicherfehler. Bitte später erneut versuchen.'),502:t('Gegenstelle nicht erreichbar.'),503:t('Dienst vorübergehend nicht verfügbar. Bitte später erneut versuchen.')})[res.status]||t('Anfrage fehlgeschlagen · {0}',res.status))
 }
 return res.json()
}
// Alerts, operations problems and audit entries are stored in German and translated here.
const serverWords={'Wenig Speicherplatz':t('Wenig Speicherplatz'),'Datenbank fast voll':t('Datenbank fast voll'),'Meldungen werden verworfen':t('Meldungen werden verworfen'),'Benachrichtigungen werden nicht zugestellt':t('Benachrichtigungen werden nicht zugestellt'),'Sicherung fehlt oder fehlgeschlagen':t('Sicherung fehlt oder fehlgeschlagen'),
 'Die letzte automatische Sicherung ist fehlgeschlagen':t('Die letzte automatische Sicherung ist fehlgeschlagen'),'Seit über 26 Stunden keine neue Sicherung':t('Seit über 26 Stunden keine neue Sicherung'),'Wieder im Normalbereich':t('Wieder im Normalbereich'),
 'Keine Meldungen':t('Keine Meldungen'),'Wieder aktiv':t('Wieder aktiv'),'Administrator':t('Administrator'),'Lesezugriff':t('Lesezugriff')}
const decimal=n=>Number(String(n).replace(',','.')).toLocaleString(locale,{minimumFractionDigits:1,maximumFractionDigits:1})
const serverPatterns=[
 [/^Betrieb: (.+) · (.+)$/,(a,b)=>t('Betrieb: {0} · {1}',serverText(a),serverText(b))],
 [/^(.+) · behoben$/,a=>t('{0} · behoben',serverText(a))],
 [/^Noch ([\d.,]+) GiB frei$/,n=>t('Noch {0} GiB frei',decimal(n))],
 [/^(\d+) % der maximalen Größe belegt$/,n=>t('{0} % der maximalen Größe belegt',n)],
 [/^(\d+) seit Start, z\. B\. unbekannter Absender oder Überlast$/,n=>t('{0} seit Start, z. B. unbekannter Absender oder Überlast',n)],
 [/^(\d+) Benachrichtigungen warten auf Zustellung$/,n=>t('{0} Benachrichtigungen warten auf Zustellung',n)],
 [/^Benutzer eingeladen: (.+) \((Administrator|Lesezugriff)\)$/,(n,r)=>t('Benutzer eingeladen: {0} ({1})',n,serverWords[r])],
 [/^Benutzer gelöscht: (.+)$/,n=>t('Benutzer gelöscht: {0}',n)],
 [/^Regel #(\d+) „(.+)“ angelegt \(pausiert\)$/,(id,name)=>t('Regel #{0} „{1}“ angelegt (pausiert)',id,name)]]
function serverText(text){
 if(!text)return text
 if(Object.prototype.hasOwnProperty.call(serverWords,text))return serverWords[text]
 for(const [re,render] of serverPatterns){const m=re.exec(text);if(m)return render(...m.slice(1))}
 return text
}
let errorTimer
function fail(e){
 $('error').textContent=e.message
 clearTimeout(errorTimer)
 if(document.body.classList.contains('in'))errorTimer=setTimeout(()=>{$('error').textContent=''},10000)
}
function syncFail(e){
 fail(e)
 if(document.body.classList.contains('in')){$('sync').textContent=t('Verbindungsfehler');$('sync').className='failed'}
}
$('error').onclick=()=>{$('error').textContent=''}
function element(tag,value){const el=document.createElement(tag);el.textContent=value;return el}
function make(tag,cls,value=''){const el=element(tag,value);if(cls)el.className=cls;return el}
const levels=['Emergency','Alert','Critical','Error','Warning','Notice','Info','Debug']
const short=['EMERG','ALERT','CRIT','ERROR','WARN','NOTICE','INFO','DEBUG']
const groupDefaults={security:t('Sicherheit'),network:t('Netzwerk'),system:t('System'),application:t('Anwendungen'),other:t('Sonstige')}
const groupColors={amber:t('Gelb'),sky:t('Blau'),violet:t('Violett'),green:t('Grün'),red:t('Rot'),pink:t('Pink'),teal:t('Türkis'),gray:t('Grau')}
let groups=[['security','amber'],['network','sky'],['system','violet'],['application','green'],['other','gray']].map(([key,color])=>({key,label:'',color,rules:0}))
const findGroup=key=>groups.find(g=>g.key===key)||groups.find(g=>g.key==='other')||{key:'other',label:'',color:'gray'}
const groupName=key=>{const g=findGroup(key);return g.label||groupDefaults[g.key]||g.key}
const groupTag=key=>make('span','cat c-'+findGroup(key).color,groupName(key))
function fillGroupSelects(){
 const filter=$('category'),chosen=filter.value,rule=$('categoryRule').elements.category,ruleChoice=rule.value
 filter.replaceChildren(new Option(t('Alle Gruppen'),''),...groups.map(g=>new Option(groupName(g.key),g.key)))
 filter.value=groups.some(g=>g.key===chosen)?chosen:''
 rule.replaceChildren(...groups.filter(g=>g.key!=='other').map(g=>new Option(groupName(g.key),g.key)))
 if(ruleChoice&&groups.some(g=>g.key===ruleChoice))rule.value=ruleChoice
}
async function loadGroups(){groups=await api('groups');fillGroupSelects()}
levels.forEach((v,i)=>{$('level').add(new Option(v,i));$('ruleLevel').add(new Option(t('{0} oder höher',v),i))})
$('level').add(new Option('RAW',-1))
let visible=[],filterSource='',editing=0,snapshot,known=[],busy=false,lastStats
const number=n=>Number(n).toLocaleString(locale)
const stamp=ts=>new Date(ts*1000).toLocaleString(locale)
function when(ts){
 const d=new Date(ts*1000),time=d.toLocaleTimeString(locale)
 return d.toDateString()===new Date().toDateString()?time:d.toLocaleDateString(locale,{day:'2-digit',month:'2-digit'})+' '+d.toLocaleTimeString(locale,{hour:'2-digit',minute:'2-digit'})
}
function span(s){
 return s<3600?t('{0} min',Math.round(s/60)):s<86400?t('{0} h',Math.round(s/3600)):t('{0} d',Math.round(s/86400))
}
function ago(ts){
 const s=Math.max(0,Date.now()/1000-ts)
 if(s<60)return t('gerade eben')
 if(s<3600)return t('vor {0} min',Math.floor(s/60))
 if(s<86400)return t('vor {0} h',Math.floor(s/3600))
 const d=Math.floor(s/86400)
 return d<30?t(d===1?'vor {0} Tag':'vor {0} Tagen',d):new Date(ts*1000).toLocaleDateString(locale)
}
function action(label,fn,cls=''){
 const b=make('button',cls,label);b.type='button'
 b.onclick=async()=>{b.disabled=true;b.setAttribute('aria-busy','true');try{await fn(b)}catch(e){fail(e)}finally{b.disabled=false;b.removeAttribute('aria-busy')}}
 return b
}
async function copy(text,button){
 try{
  await navigator.clipboard.writeText(text)
  const old=button.textContent;button.textContent=t('Kopiert');setTimeout(()=>{button.textContent=old},1500)
  return true
 }catch{fail(Error(t('Kopieren nicht möglich. Bitte den Text manuell markieren.')));return false}
}
function ask({title,text='',label='',value='',type='text',ok='OK',danger=false,min,max,maxlength}){
 const dialog=$('modal'),input=$('modalInput')
 $('modalTitle').textContent=title;$('modalText').textContent=text
 $('modalField').hidden=input.disabled=!label;$('modalLabel').textContent=label
 input.type=type;input.value=value;input.required=type==='number'
 for(const [k,v] of [['min',min],['max',max],['maxlength',maxlength]])v==null?input.removeAttribute(k):input.setAttribute(k,v)
 $('modalOk').textContent=ok;$('modalOk').className='primary'+(danger?' danger':'')
 dialog.returnValue=''
 dialog.showModal()
 if(label)input.select();else $('modalOk').focus()
 return new Promise(resolve=>dialog.addEventListener('close',()=>{
  const confirmed=dialog.returnValue==='ok'
  resolve(label?(confirmed?input.value.trim():null):confirmed)
 },{once:true}))
}
$('modalInput').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();if($('modalInput').reportValidity())$('modal').close('ok')}}
function stored(key,fallback=''){
 try{return localStorage.getItem(key)??fallback}catch{return fallback}
}
function store(key,value){
 try{localStorage.setItem(key,value)}catch{}
}
function statusOutputs(){
 for(const output of document.querySelectorAll('output')){output.setAttribute('role','status');output.setAttribute('aria-live','polite')}
}
statusOutputs()

function display(e){
 const m=e.raw.replace(/^<\d{1,3}>/,'')
 let r=m.match(/^\d{1,3} \S+ \S+ (\S+) \S+ \S+ (?:-|(?:\[(?:[^\]\\]|\\.)*\])+) ?([\s\S]*)$/)
 if(r)return (r[1]==='-'?'':r[1]+': ')+r[2].replace(/^\ufeff/,'')
 r=m.match(/^(?:[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*) (\S+) ([\s\S]*)$/)
 if(r)return r[1]===e.device?r[2]:r[1]+' '+r[2]
 return m
}
function deviceClock(e){
 const m=e.raw.replace(/^<\d{1,3}>/,'').match(/^(?:\d{1,3} )?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) /)
 const ts=m?Date.parse(m[1])/1000:NaN
 if(!Number.isFinite(ts))return ''
 const skew=Math.round(ts-e.time)
 return t(' · Gerätezeit {0}',stamp(Math.floor(ts)))+(Math.abs(skew)>=60?t(skew>0?' (Uhr vor um {0})':' (Uhr nach um {0})',span(Math.abs(skew))):'')
}
function params(){
 const p=new URLSearchParams({q:$('query').value,device:$('device').value,limit:30,source:filterSource})
 if($('level').value)p.set('level',$('level').value)
 const custom=$('period').value==='custom'
 if(custom&&$('fromTime').value)p.set('since',Math.floor(new Date($('fromTime').value).getTime()/1000))
 else if($('period').value&&!custom)p.set('since',Math.floor(Date.now()/1000)-Number($('period').value))
 if(custom&&$('toTime').value)p.set('until',Math.floor(new Date($('toTime').value).getTime()/1000))
 if($('category').value)p.set('category',$('category').value)
 if($('sortOrder').value==='oldest')p.set('order','oldest')
 return p
}
function renderFilterChips(){
 const holder=$('activeFilters')
 holder.replaceChildren()
 const add=(label,clear)=>{
  const chip=make('button','filter-chip',label);chip.type='button'
  chip.setAttribute('aria-label',t('Filter entfernen: {0}',label))
  chip.append(make('span','filter-chip-remove','×'))
  chip.onclick=()=>{clear();update()}
  holder.append(chip)
 }
 if($('query').value)add(t('Suche: {0}',$('query').value),()=>$('query').value='')
 if($('device').value)add(t('Gerät: {0}',$('device').value),()=>$('device').value='')
 if(filterSource)add(t('Absender: {0}',filterSource),()=>filterSource='')
 if($('category').value)add(t('Gruppe: {0}',groupName($('category').value)),()=>$('category').value='')
 if($('level').value)add(t('Schweregrad: {0}',levels[Number($('level').value)]||'RAW'),()=>$('level').value='')
 if($('period').value){
  const period=$('period').value
  const label=period==='custom'
   ?t('Zeitraum: {0} bis {1}',$('fromTime').value?new Date($('fromTime').value).toLocaleString(locale):t('Anfang'),$('toTime').value?new Date($('toTime').value).toLocaleString(locale):t('jetzt'))
   :t('Zeitraum: {0}',$('period').selectedOptions[0].textContent)
  add(label,()=>{$('period').value='';customRange()})
 }
 if($('sortOrder').value==='oldest')add(t('Sortierung: Älteste zuerst'),()=>$('sortOrder').value='newest')
 holder.hidden=!holder.children.length
}
function addEvent(e){
 const card=make('article',e.level>=0&&e.level<=3?'urgent':e.level===4?'warn':'')
 card.setAttribute('role','listitem')
 const more=element('details',''),head=element('summary','')
 const time=element('time',when(e.time));time.dateTime=new Date(e.time*1000).toISOString();time.title=stamp(e.time)
 const device=make('span','dev',e.device);device.title=e.device
 const message=make('span','msg');message.append(groupTag(e.category),display(e))
 head.append(time,make('span','chip '+(e.level>=0?'sev'+e.level:'sevraw'),short[e.level]||'RAW'),device,message)
 const body=make('div','evbody'),row=make('div','row')
 row.append(action(t('Kopieren'),b=>copy(e.raw,b),'small'),action(t('Nur dieser Absender'),()=>useDevice(e.device,e.source),'small'))
 if(admin)row.append(action(t('Regel erstellen'),()=>{$('alerts').click();edit({device:e.device,match:e.raw.replace(/^<\d+>/,'').slice(0,200),cooldown:300,threshold:1,window:60,severity:-1})},'small'))
 body.append(element('p',t('Empfangen {0}',stamp(e.time))+deviceClock(e)+' · '+(levels[e.level]||t('RAW · ohne Syslog-Kopf'))+' · '+groupName(e.category)+' · '+t('Absender {0}',e.source)+' · #'+e.id),element('pre',e.raw),row)
 more.append(head,body);more.ontoggle=()=>{if(more.open)pause(true)}
 card.append(more)
 $('items').append(card);last=e.id
}
function emptyEvents(){
 const empty=make('div','empty-state')
 empty.setAttribute('role','status')
 empty.append(make('strong','',t('Keine passenden Ereignisse.')),element('p',t('Filter anpassen oder Syslog-Empfang und erlaubte Absender prüfen.')))
 $('items').replaceChildren(empty)
}
function signedIn(){
 $('login').hidden=$('authlayout').hidden=true
 $('consoleView').hidden=false
 document.body.classList.add('in')
}
async function refresh(older=false){
 const v=++version,p=params()
 if(older)p.set($('sortOrder').value==='oldest'?'after':'before',last)
 busy=true
 $('items').setAttribute('aria-busy','true')
 if(!older&&!visible.length)$('feedLoading').hidden=false
 try{
 const [stats,data]=await Promise.all([api('stats'),api('events?'+p)])
 if(v!==version)return
 $('error').textContent=''
 signedIn()
 $('total').textContent=number(stats.total)
 $('errors').textContent=number(stats.errors);$('errors').classList.toggle('none',!stats.errors)
 $('pending').textContent=stats.webhook?number(stats.pending):t('Aus')
 $('queueCard').classList.toggle('warn',stats.pending>0)
 $('queueCard').classList.toggle('off',!stats.webhook)
 dashboard(stats)
 const devices=Object.keys(stats.devices).sort(),device=$('device'),current=device.value
 $('count').textContent=devices.length
 if(current&&!devices.includes(current))devices.push(current)
 device.replaceChildren(new Option(t('Alle Geräte'),''),...devices.map(d=>new Option(d,d)))
 device.value=current
 $('known').replaceChildren(...devices.map(d=>new Option(d,d)))
 $('status').textContent=stats.webhook?t('Benachrichtigung aktiv · Zustellung im Alarmverlauf prüfen'):t('Nur lokaler Alarmverlauf · Benachrichtigung unter System einrichten')
 if(!older){$('items').replaceChildren();visible=[]}
 visible.push(...data)
 data.forEach(addEvent)
 if(!visible.length)emptyEvents()
 $('more').hidden=data.length<30
 $('more').textContent=$('sortOrder').value==='oldest'?t('Neuere laden'):t('Ältere laden')
 $('volume').textContent=t('{0} geladen',visible.length)
 $('csv').disabled=$('json').disabled=!visible.length
 syncState()
 $('clear').textContent=filterSource?t('Absenderfilter löschen'):t('Filter löschen')
 renderFilterChips()
 }finally{busy=false;$('feedLoading').hidden=true;$('items').removeAttribute('aria-busy')}
}
function syncState(){
 const time=new Date().toLocaleTimeString(locale)
 $('sync').className=paused?'paused':''
 $('sync').textContent=paused?t('Pausiert'):t('Live · {0}',time)
 if(!paused)$('stamp').textContent=t('Stand {0}',time)
}
function pause(on){
 paused=on;version++
 $('pause').textContent=on?t('Fortsetzen'):t('Pausieren')
 $('pause').setAttribute('aria-pressed',String(on))
 $('pause').classList.toggle('primary',on)
 $('stamp').textContent=on?t('Aktualisierung pausiert'):$('stamp').textContent
 syncState()
}
$('pause').onclick=()=>{pause(!paused);if(!paused)refresh().catch(syncFail)}
$('more').onclick=()=>{pause(true);refresh(true).catch(fail)}
let timer
function update(){renderFilterChips();clearTimeout(timer);version++;timer=setTimeout(()=>refresh().catch(syncFail),220)}
function customRange(){
 const custom=$('period').value==='custom'
 $('range').hidden=!custom
 if(!custom)$('fromTime').value=$('toTime').value=''
}
function backupLabel(name){const m=/^logport-(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)/.exec(name);return m?new Date(Date.UTC(m[1],m[2]-1,m[3],m[4],m[5],m[6])).toLocaleString(locale,{dateStyle:'medium',timeStyle:'short'}):name}
function localInput(seconds){const d=new Date(seconds*1000);return new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,16)}
$('period').onchange=()=>{
 customRange()
 if($('period').value==='custom'&&!$('fromTime').value){$('fromTime').value=localInput(Math.floor(Date.now()/1000)-86400);$('fromTime').focus()}
 update()
}
$('query').oninput=$('level').onchange=$('category').onchange=$('sortOrder').onchange=$('fromTime').onchange=$('toTime').onchange=update
$('device').onchange=()=>{filterSource='';update()}
function clearFilters(){for(const id of ['device','query','period','level','category','fromTime','toTime','savedViews'])$(id).value='';$('sortOrder').value='newest';$('deleteView').hidden=true;filterSource='';customRange();renderFilterChips()}
$('clear').onclick=()=>{clearFilters();update()}
let savedViews=[]
function viewQuery(){
 const q=new URLSearchParams({q:$('query').value,device:$('device').value,source:filterSource,category:$('category').value,level:$('level').value,order:$('sortOrder').value})
 const custom=$('period').value==='custom'
 if(custom&&$('fromTime').value)q.set('since',String(Math.floor(new Date($('fromTime').value).getTime()/1000)))
 else if($('period').value&&!custom)q.set('period',$('period').value)
 if(custom&&$('toTime').value)q.set('until',String(Math.floor(new Date($('toTime').value).getTime()/1000)))
 return q.toString()
}
async function loadViews(){
 savedViews=await api('views')
 const selected=$('savedViews').value
 $('savedViews').replaceChildren(new Option(t('Gespeicherte Ansichten'),''),...savedViews.map(v=>new Option(v.name,String(v.id))))
 $('savedViews').value=selected
 $('deleteView').hidden=!$('savedViews').value
}
$('saveView').onclick=async()=>{
 const name=await ask({title:t('Ansicht speichern'),label:t('Name der Ansicht'),maxlength:80,ok:t('Speichern')})
 if(!name)return
 try{await api('views','POST',{name,query:viewQuery()});await loadViews()}catch(err){fail(err)}
}
$('savedViews').onchange=()=>{
 const view=savedViews.find(v=>String(v.id)===$('savedViews').value)
 $('deleteView').hidden=!view
 if(!view)return
 const q=new URLSearchParams(view.query)
 clearFilters()
 for(const [field,key] of [['query','q'],['device','device'],['category','category'],['level','level'],['sortOrder','order'],['period','period']]){
  if(q.has(key))$(field).value=q.get(key)
 }
 const device=q.get('device')||''
 if(device&&$('device').value!==device){$('device').add(new Option(device,device));$('device').value=device}
 filterSource=q.get('source')||''
 if(q.has('since')||q.has('until'))$('period').value='custom'
 customRange()
 for(const [field,key] of [['fromTime','since'],['toTime','until']]){
  if(q.has(key))$(field).value=localInput(Number(q.get(key)))
 }
 update()
}
$('deleteView').onclick=async()=>{
 const view=savedViews.find(v=>String(v.id)===$('savedViews').value)
 if(!view||!await ask({title:t('Ansicht löschen?'),text:view.name,ok:t('Löschen'),danger:true}))return
 try{await api('views/'+view.id,'DELETE');$('savedViews').value='';await loadViews()}catch(err){fail(err)}
}
function useDevice(name,src=''){
 clearFilters();filterSource=src
 if(!Array.from($('device').options).some(o=>o.value===name))$('device').add(new Option(name,name))
 $('device').value=name
 openPanel('feed',{load:false,scroll:false})
 update()
 $('query').scrollIntoView({block:'center'})
}
function download(format){
 const fields=['id','time','device','source','level','raw']
 const quote=x=>'"'+String(x).replace(/^([\s]*[=+@-])/,"'$1").replaceAll('"','""')+'"'
 const text=format==='csv'?'\ufeff'+fields.join(';')+'\r\n'+visible.map(e=>fields.map(k=>quote(k==='time'?new Date(e.time*1000).toISOString():e[k])).join(';')).join('\r\n'):JSON.stringify(visible,null,2)
 const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([text],{type:format==='csv'?'text/csv;charset=utf-8':'application/json'}))
 link.download='LogPort-'+new Date().toISOString().slice(0,10)+'.'+format;link.click();setTimeout(()=>URL.revokeObjectURL(link.href),30000)
}
for(const f of ['csv','json'])$(f).onclick=()=>{download(f);$('exportMenu').open=false}
document.addEventListener('click',e=>{if($('exportMenu').open&&!$('exportMenu').contains(e.target))$('exportMenu').open=false})
let systemJumpLockUntil=0
function systemJump(id,scroll=true){
 if(!['groupReceive','groupData','groupAccess'].includes(id))id='groupReceive'
 for(const button of document.querySelectorAll('[data-jump]')){
  const current=button.dataset.jump===id
  button.classList.toggle('selected',current)
  current?button.setAttribute('aria-current','true'):button.removeAttribute('aria-current')
 }
 store('logport-system-section',id)
 if(scroll){
  systemJumpLockUntil=Date.now()+800
  $(id).scrollIntoView({behavior:'smooth',block:'start'})
 }
}
for(const b of document.querySelectorAll('[data-jump]'))b.onclick=()=>systemJump(b.dataset.jump)
let systemScrollFrame=0
function updateSystemJump(){
 if($('system').hidden||Date.now()<systemJumpLockUntil)return
 const sections=[...document.querySelectorAll('#system [data-settings-section]')]
 let current=sections[0]?.id
 for(const section of sections)if(section.getBoundingClientRect().top<=110)current=section.id
 if(current)systemJump(current,false)
}
function restoreSystemSection(){
 const id=stored('logport-system-section','')
 if(!id)return
 systemJumpLockUntil=Date.now()+500
 systemJump(id,false)
 requestAnimationFrame(()=>$(id).scrollIntoView({behavior:'auto',block:'start'}))
}
window.addEventListener('scroll',()=>{
 if(systemScrollFrame)return
 systemScrollFrame=requestAnimationFrame(()=>{systemScrollFrame=0;updateSystemJump()})
},{passive:true})
for(const format of ['csv','json'])$('all'+format.toUpperCase()[0]+format.slice(1)).onclick=async()=>{
 const button=$('all'+format.toUpperCase()[0]+format.slice(1))
 button.disabled=true
 try{
  const q=params();q.delete('limit');q.set('format',format)
  const response=await fetch('/api/v1/events/export?'+q)
  if(!response.ok){const detail=(await response.text()).trim();throw Error(reasons[detail]||(response.status===400?t('Eingaben oder Suchmuster prüfen.'):t('Anfrage fehlgeschlagen · {0}',response.status)))}
  const link=document.createElement('a')
  link.href=URL.createObjectURL(await response.blob())
  link.download='LogPort-export-'+new Date().toISOString().slice(0,10)+'.'+format
  link.click();setTimeout(()=>URL.revokeObjectURL(link.href),30000)
 }catch(err){fail(err)}
 finally{button.disabled=false;$('exportMenu').open=false}
}
function compact(enabled){
 $('items').classList.toggle('compact',enabled)
 $('compact').setAttribute('aria-pressed',String(enabled))
}
$('compact').onclick=()=>{
 const enabled=!$('items').classList.contains('compact')
 compact(enabled)
 store('logport-compact',String(enabled))
}
compact(stored('logport-compact')==='true')
function collapseDashboard(collapsed,persist=true){
 $('dashboardContent').hidden=collapsed
 $('dashboardToggle').setAttribute('aria-expanded',String(!collapsed))
 $('dashboardToggle').textContent=collapsed?t('Übersicht anzeigen'):t('Übersicht einklappen')
 $('live').classList.toggle('dashboard-collapsed',collapsed)
 if(persist)store('logport-dashboard-collapsed',String(collapsed))
 if(!collapsed&&lastStats)requestAnimationFrame(()=>draw(lastStats,chartIndex))
}
$('dashboardToggle').onclick=()=>collapseDashboard(!$('dashboardContent').hidden)
const dashboardPreference=stored('logport-dashboard-collapsed','')
collapseDashboard(dashboardPreference===''?matchMedia('(max-width:800px)').matches:dashboardPreference==='true',false)

let chartIndex=-1
function dashboard(stats){
 lastStats=stats
 const h=stats.hours,peak=Math.max(...h)
 $('severity').textContent=t('{0} Fehler · {1} RAW',stats.errors,stats.unknown)
 draw(stats)
 const fmt=ts=>new Date(ts*1000).toLocaleTimeString(locale,{hour:'2-digit',minute:'2-digit'})
 const start=stats.window_end-86400
 $('hours').replaceChildren(...h.map((v,i)=>element('p',fmt(start+i*3600)+' – '+fmt(start+(i+1)*3600)+' · '+t('{0} Logs · {1} Fehler',v,stats.hour_errors[i]))))
 $('peak').textContent=t('Stundenwerte · Maximum {0}',peak)
 const top=Object.entries(stats.devices).sort((a,b)=>b[1]-a[1]).slice(0,10),max=top.length?top[0][1]:1
 $('sources').replaceChildren()
 for(const [name,n] of top){
  const button=element('button',name);button.type='button';button.title=name+' · '+t('{0} Logs',number(n))
  button.append(element('span',number(n)))
  button.style.setProperty('--w',(n/max*100).toFixed(1)+'%')
  button.onclick=()=>useDevice(name)
  $('sources').append(button)
 }
 if(!top.length)$('sources').append(make('p','hint',t('Keine Meldungen in den letzten 24 Stunden.')))
}
function draw(stats,selected=-1){
 const canvas=$('chart'),box=canvas.getBoundingClientRect()
 if(!box.width)return
 const ratio=window.devicePixelRatio||1,w=box.width,h=box.height
 canvas.width=Math.round(w*ratio);canvas.height=Math.round(h*ratio)
 const ctx=canvas.getContext('2d');ctx.scale(ratio,ratio)
 const peak=Math.max(1,...stats.hours),slot=w/24,bar=Math.max(2,slot*.7),top=h-4
 ctx.strokeStyle='#1c2a40';ctx.lineWidth=1
 ctx.beginPath();ctx.moveTo(0,h-.5);ctx.lineTo(w,h-.5);ctx.stroke()
 ctx.setLineDash([2,5]);ctx.beginPath();ctx.moveTo(0,Math.round(h-top/2)+.5);ctx.lineTo(w,Math.round(h-top/2)+.5);ctx.stroke();ctx.setLineDash([])
 const column=(i,value,color)=>{
  const height=Math.max(3,value/peak*top),x=i*slot+(slot-bar)/2
  ctx.fillStyle=color;ctx.beginPath()
  if(ctx.roundRect)ctx.roundRect(x,h-height,bar,height,[3,3,0,0]);else ctx.rect(x,h-height,bar,height)
  ctx.fill()
 }
 stats.hours.forEach((v,i)=>{
  if(!v)return
  column(i,v,i===23?'#67e8f9':'#0ea5e9')
  if(stats.hour_errors[i])column(i,stats.hour_errors[i],'#fb7185')
 })
 if(selected>=0&&selected<24){
  ctx.fillStyle='#f8fafc22';ctx.fillRect(selected*slot,0,slot,h)
  ctx.strokeStyle='#e2e8f0';ctx.lineWidth=1;ctx.beginPath()
  ctx.moveTo(selected*slot+.5,0);ctx.lineTo(selected*slot+.5,h);ctx.stroke()
 }
}
function chartIndexAt(clientX){
 const box=$('chart').getBoundingClientRect()
 return Math.max(0,Math.min(23,Math.floor((clientX-box.left)/box.width*24)))
}
function showChartPoint(index){
 if(!lastStats)return
 chartIndex=Math.max(0,Math.min(23,index))
 const start=lastStats.window_end-86400,from=start+chartIndex*3600,to=from+3600
 const fmt=ts=>new Date(ts*1000).toLocaleTimeString(locale,{hour:'2-digit',minute:'2-digit'})
 $('chartTooltip').textContent=t('{0}–{1} · {2} Logs · {3} Fehler',fmt(from),fmt(to),number(lastStats.hours[chartIndex]),number(lastStats.hour_errors[chartIndex]))
 $('chartTooltip').hidden=false
 $('chartTooltip').style.setProperty('--chart-x',((chartIndex+.5)/24*100)+'%')
 $('chart').setAttribute('aria-label',$('chartTooltip').textContent+'. '+t('Klicken oder Enter drücken, um diese Stunde zu filtern.'))
 draw(lastStats,chartIndex)
}
function hideChartPoint(){
 chartIndex=-1;$('chartTooltip').hidden=true
 $('chart').setAttribute('aria-label',t('Ereignisse pro Stunde. Pfeiltasten wählen eine Stunde, Enter filtert sie.'))
 if(lastStats)draw(lastStats)
}
function selectChartHour(index){
 if(!lastStats)return
 const start=lastStats.window_end-86400
 $('period').value='custom'
 customRange()
 $('fromTime').value=localInput(start+index*3600)
 $('toTime').value=localInput(start+(index+1)*3600)
 $('savedViews').value='';$('deleteView').hidden=true
 update()
 $('query').scrollIntoView({block:'center',behavior:'smooth'})
}
$('chart').addEventListener('pointermove',e=>showChartPoint(chartIndexAt(e.clientX)))
$('chart').addEventListener('pointerleave',hideChartPoint)
$('chart').onclick=e=>selectChartHour(chartIndexAt(e.clientX))
$('chart').onfocus=()=>showChartPoint(chartIndex<0?23:chartIndex)
$('chart').onblur=hideChartPoint
$('chart').onkeydown=e=>{
 if(e.key==='ArrowLeft'||e.key==='ArrowRight'){
  e.preventDefault();showChartPoint((chartIndex<0?23:chartIndex)+(e.key==='ArrowLeft'?-1:1))
 }
 else if(e.key==='Enter'||e.key===' '){e.preventDefault();selectChartHour(chartIndex<0?23:chartIndex)}
 else if(e.key==='Escape'){hideChartPoint();$('chart').blur()}
}
let resizeTimer
window.addEventListener('resize',()=>{clearTimeout(resizeTimer);resizeTimer=setTimeout(()=>{if(lastStats&&!$('live').hidden&&!$('dashboardContent').hidden)draw(lastStats,chartIndex)},100)})

function ruleMode(){
 const f=$('newRule').elements, quiet=f.quiet.checked
 if(quiet)f.threshold.value='1'
 f.threshold.readOnly=f.window.readOnly=quiet
 $('quietHint').hidden=!quiet
 $('cooldownLabel').textContent=quiet?t('Ruhephase in Sekunden'):t('Alarmabstand in Sekunden')
}
$('newRule').elements.quiet.onchange=ruleMode
$('loginRule').onclick=()=>edit({
 name:t('Fehlgeschlagene Anmeldung'),regex:true,shared:true,quiet:true,cooldown:300,
 match:'failed to sign in|ADMIN-LOGIN_ALERT:.*(failed|failure|denied|invalid)|Bad password attempt for user|(dropbear|sshd).*(bad password|bad public key|login attempt for nonexistent user|authentication failure|failed password|invalid user|login failed)'
})
function edit(a={}){
 const form=$('newRule');form.reset();editing=a.id||0
 for(const [k,v] of Object.entries(a)){const field=form.elements.namedItem(k);if(field){if(field.type==='checkbox')field.checked=!!v;else field.value=v??''}}
 ruleMode()
 form.dataset.paused=a.paused?'1':'0'
 $('editorTitle').textContent=editing?t('Regel bearbeiten'):t('Neue Regel')
 $('result').textContent='';form.hidden=false;form.scrollIntoView({block:'start'})
}
$('addRule').onclick=()=>edit()
$('cancelRule').onclick=()=>{$('newRule').hidden=true}
function proposal(){
 const f=$('newRule');if(!f.reportValidity())return
 const a=Object.fromEntries(new FormData(f))
 for(const k of ['cooldown','threshold','window','severity'])a[k]=Number(a[k])
 for(const k of ['regex','shared','quiet','device_regex'])a[k]=!!a[k]
 a.paused=f.dataset.paused==='1'
 if(!a.match.trim()&&a.severity===-1)throw Error(t('Suchmuster oder Schweregrad angeben.'))
 return a
}
$('newRule').oninput=()=>{$('result').textContent=''}
$('preview').onclick=async()=>{try{const p=proposal();if(!p)return
 const d=await api('rules/preview','POST',p)
 $('result').textContent=t('{0} Treffer · {1} Geräte · {2} mögliche Alarme in 24 h',d.hits_24h,Object.keys(d.by_device).length,d.alerts_24h)
}catch(e){$('result').textContent=e.message}}
const statusNames={local:[t('Lokal'),''],pending:[t('Ausstehend'),'warn-chip'],sent:[t('Gesendet'),'ok'],failed:[t('Fehlgeschlagen'),'bad'],full:[t('Warteschlange voll'),'bad']}
async function rules(){
 const [all,log]=await Promise.all([api('rules'),api('incidents')])
 $('list').replaceChildren();$('history').replaceChildren()
 if(!all.length)$('list').append(element('p',t('Noch keine Regeln. Erstelle eine Regel direkt aus einer Logmeldung oder über „Neue Regel“.')))
 for(const a of all){
  const card=make('article',a.paused?'paused':''),head=make('div','rulehead'),row=make('div','row')
  card.setAttribute('role','listitem')
  head.append(make('span','chip'+(a.paused?'':' ok'),a.paused?t('PAUSIERT'):t('AKTIV')),make('h3','',a.name))
  row.append(action(t('Bearbeiten'),()=>edit(a),'small'),action(a.paused?t('Aktivieren'):t('Pausieren'),async()=>{await api('rules/'+a.id,'PUT',{...a,paused:!a.paused});$('newRule').hidden=true;await rules()},'small'),action(t('Löschen'),async()=>{
   if(!await ask({title:t('Regel löschen?'),text:t('„{0}“ wird dauerhaft entfernt. Der bisherige Alarmverlauf bleibt erhalten.',a.name),ok:t('Löschen'),danger:true}))return
   await api('rules/'+a.id,'DELETE');$('newRule').hidden=true;await rules()
  },'small danger'))
  if(admin)row.append(action(a.mute_until>Date.now()/1000?t('Stummschaltung beenden'):t('1 Stunde stummschalten'),async()=>{
   try{await api('rules/'+a.id+'/mute','POST',{minutes:a.mute_until>Date.now()/1000?0:60});await rules()}catch(err){fail(err)}
  },'small'))
  card.append(head,element('p',[a.device||t('Alle Geräte'),a.match||t('Alle Texte'),a.severity>=0?t('{0} oder höher',levels[a.severity]):t('Alle Stufen'),a.shared?t('Geräte zusammen'):t('Pro Gerät'),a.mute_until>Date.now()/1000?t('Stumm bis {0}',stamp(a.mute_until)):'',a.quiet?t('Ruhephase {0} s',a.cooldown):t('{0} in {1} s · Abstand {2} s',a.threshold,a.window,a.cooldown)].filter(Boolean).join(' · ')),row)
  $('list').append(card)
 }
 if(!log.length)$('history').append(element('p',t('Noch keine Alarme.')))
 for(const item of log){
  const el=element('article',''),time=element('time',when(item.time)),[label,cls]=statusNames[item.status]||[item.status,'']
  el.setAttribute('role','listitem')
  const chip=make('span','chip '+cls,label);time.title=stamp(item.time)
  if(item.tries)chip.title=t('{0} Zustellversuche',item.tries)
  el.append(time,chip,element('b',serverText(item.rule)),element('span',item.device+(item.count?' · '+t('{0} Treffer',item.count):'')),element('pre',item.raw))
  if(admin){
   const ops=make('div','ops')
   if(!item.acknowledged)ops.append(action(t('Quittieren'),async()=>{try{await api('incidents/'+item.id+'/ack','POST');await rules()}catch(err){fail(err)}},'small'))
   else ops.append(make('span','chip',t('Quittiert')))
   if(item.status==='failed')ops.append(action(t('Erneut senden'),async()=>{try{await api('incidents/'+item.id+'/retry','POST');await rules()}catch(err){fail(err)}},'small'))
   el.append(ops)
  }
  $('history').append(el)
 }
}
$('reloadAlerts').onclick=()=>rules().catch(fail)
$('newRule').onsubmit=async e=>{e.preventDefault();try{const a=proposal();if(!a)return;await api(editing?'rules/'+editing:'rules',editing?'PUT':'POST',a);e.target.hidden=true;await rules()}catch(e){$('result').textContent=e.message}}

let watches=[]
function inventory(){
 const q=$('findDevice').value.toLowerCase()
 $('inventory').replaceChildren()
 $('deviceTable').classList.toggle('reader',!admin)
 for(const d of known){
  if(![d.device,d.source,d.alias].join(' ').toLowerCase().includes(q))continue
  const row=element('article',''),name=make('div','name')
  row.setAttribute('role','row')
  name.append(action(d.device,()=>useDevice(d.device,d.source),'linkish'))
  if(d.alias){const chip=make('span','chip info-chip',d.alias===d.device?t('Eigener Name'):t('Künftig: {0}',d.alias));chip.title=t('Gerätename für neue Meldungen von {0}',d.source);name.append(chip)}
  const cell=(cls,label,value)=>{const el=make('span',cls,value);el.dataset.label=label;el.setAttribute('role','cell');return el}
  name.setAttribute('role','cell')
  const source=make('code','ip',d.source);source.setAttribute('role','cell')
  const age=cell('when',t('Zuletzt'),ago(d.last));age.title=stamp(d.last)
  row.append(name,source,cell('num',t('Logs'),number(d.count)),cell('num'+(d.errors?' errs':''),t('Fehler'),number(d.errors)),age)
  if(admin){
   const watch=watches.find(w=>w.device===d.device),state=make('span','watch')
   state.setAttribute('role','cell')
   state.append(watch?make('span','chip '+(watch.silent?'bad':'ok'),watch.silent?t('Keine Meldung'):t('Nach {0} min',watch.minutes)):make('span','when','–'))
   const ops=make('div','ops')
   ops.setAttribute('role','cell')
   ops.append(action(t('Umbenennen'),()=>rename(d),'small'),action(t('Überwachen'),()=>setWatch(d.device,watch?.minutes),'small'))
   row.append(state,ops)
  }
  $('inventory').append(row)
 }
 if(!$('inventory').children.length)$('inventory').append(element('p',known.length?t('Keine Geräte gefunden.'):t('Noch keine Meldungen empfangen.')))
}
async function rename(d){
 const alias=await ask({title:t('Gerät umbenennen'),text:t('Gilt für neue Meldungen von {0}. Leer lassen, um wieder den Namen aus der Meldung zu verwenden.',d.source),label:t('Gerätename'),value:d.alias,maxlength:80,ok:t('Speichern')})
 if(alias===null)return
 await api('alias','POST',{source:d.source,alias});await devices()
}
async function setWatch(device,minutes){
 const n=await ask({title:t('Stille überwachen'),text:t('Alarm, wenn {0} so lange keine Meldung sendet. 0 schaltet die Überwachung aus.',device),label:t('Minuten ohne Meldung'),type:'number',min:0,max:10080,value:String(minutes||60),ok:t('Speichern')})
 if(n===null)return
 await api('watch','POST',{device,minutes:Number(n)});await devices()
}
async function devices(){
 ;[known,watches]=await Promise.all([api('devices'),admin?api('watch'):Promise.resolve([])])
 const orphans=watches.filter(w=>!known.some(d=>d.device===w.device))
 $('watches').replaceChildren()
 if(orphans.length){
  const list=make('div','table')
  for(const w of orphans){
   const row=element('article',''),info=make('div','name')
   info.append(element('b',w.device),make('span','chip '+(w.silent?'bad':'ok'),w.silent?t('Keine Meldung'):t('Nach {0} min',w.minutes)))
   row.append(info,action(t('Ändern'),()=>setWatch(w.device,w.minutes),'small'))
   list.append(row)
  }
  $('watches').append(element('h2',t('Überwachte Geräte ohne gespeicherte Meldungen')),list)
 }
 inventory()
}
$('findDevice').oninput=inventory

let pendingID=''
let generatedKeyPending=false
const scopeNames={read:[t('Lesen'),'info-chip'],write:[t('Lesen + Regeln (MCP)'),'warn-chip'],ingest:[t('Einliefern'),'ok']}
function tiles(d){
 $('details').replaceChildren()
 for(const [label,value] of [[t('Version'),d.version],[t('Gespeicherte Meldungen'),number(d.events)],[t('Datenbank'),decimal(d.size/1048576)+' MiB'],[t('Webhook-Warteschlange'),d.webhook.kind?number(d.pending):t('Aus')],[t('Empfangsfehler seit Start'),number(d.dropped)]]){
  const el=element('article',label);el.className='system-metric';el.append(element('b',String(value)));$('details').append(el)
 }
 $('listen').textContent=t('Syslog über UDP und TCP auf {0}',d.syslog)+(d.tls?t(' · TLS auf {0}',d.tls):'')
}
function renderHealth(health,backups){
 const available=health.free_bytes??0
 const problems=health.problems||[]
 const healthy=health.ok&&available>=512*1048576&&health.pending<100
 $('systemHealthBadge').textContent=healthy?t('Bereit'):t('Prüfung erforderlich')
 $('systemHealthBadge').className='health-badge '+(healthy?'ok':'failed')
 $('healthState').textContent=(healthy?t('Bereit'):t('Prüfung erforderlich'))+' · '+(health.database?t('Datenbank OK'):t('Datenbank Fehler'))+' · '+(health.storage?t('Speicher {0} GiB frei',decimal(available/1073741824)):t('Speicher Fehler'))+' · '+t('Empfangsfehler seit Start {0}',health.dropped)+' · '+t('Warteschlange {0}',health.pending)
 $('healthState').className='health-summary'+(healthy?'':' failed')
 $('opsProblems').replaceChildren(...problems.map(p=>element('li',t(p.title)+' · '+serverText(p.detail)+' · '+t('seit {0}',stamp(p.since)))))
 $('opsProblems').hidden=!problems.length
 $('backupList').replaceChildren()
 if(!backups.length)$('backupList').append(element('p',t('Noch keine lokalen Sicherungen.')))
 for(const b of backups){
  const row=make('div','row'),link=element('a',t('Herunterladen'))
  link.href='/api/v1/backups/'+encodeURIComponent(b.name)
  const name=element('span',backupLabel(b.name)+' · '+decimal(b.size/1048576)+' MiB');name.title=b.name
  row.append(name,link,action(t('Wiederherstellen'),async()=>{
   if(!await ask({title:t('Sicherung wiederherstellen?'),text:t('Alle Änderungen seit {0} gehen verloren. Der Container wird neu gestartet und die Anmeldung kann ungültig werden. Fortfahren?',backupLabel(b.name)),ok:t('Wiederherstellen'),danger:true}))return
   try{$('backupFeedback').textContent=t('Wiederherstellung vorbereitet. Container startet neu …');await api('backups/restore','POST',{name:b.name});setTimeout(()=>location.reload(),5000)}
   catch(err){$('backupFeedback').textContent=err.message}
  },'small'))
  $('backupList').append(row)
 }
}
let systemStatusBusy=false
async function refreshSystemStatus(){
 if(systemStatusBusy||$('system').hidden)return
 systemStatusBusy=true
 $('systemHealthBadge').setAttribute('aria-busy','true')
 try{
  const [d,health,backups]=await Promise.all([api('settings'),api('health'),api('backups')])
  snapshot=d
  tiles(d)
  renderHealth(health,backups)
 }catch(err){
  $('systemHealthBadge').textContent=t('Aktualisierung fehlgeschlagen')
  $('systemHealthBadge').className='health-badge failed'
  $('healthState').textContent=t('Aktualisierung fehlgeschlagen. Erneut versuchen.')
  $('healthState').className='health-summary failed'
  if(!document.hidden)console.warn('System status refresh failed',err)
 }finally{
  systemStatusBusy=false
  $('systemHealthBadge').removeAttribute('aria-busy')
 }
}
async function systemInfo(){
 const dirtySystemRoots=new Set(systemDraftRoots().filter(systemRootHasDrafts))
 const [d,list,oidc,identities,categoryRules,health,backups]=await Promise.all([api('settings'),api('keys'),api('oidc/config'),api('oidc/users'),api('categories'),api('health'),api('backups')])
 snapshot=d
 tiles(d)
 renderHealth(health,backups)
 if(!dirtySystemRoots.has($('receive'))){
  $('receive').elements.senders.value=d.senders
  $('senderWarn').hidden=!!d.senders
 }
 if(!dirtySystemRoots.has($('notify')))notifyState(d)
 if(!dirtySystemRoots.has($('settings')))$('settings').elements.days.value=d.days
 if(!dirtySystemRoots.has($('sessionSettings')))$('sessionSettings').elements.minutes.value=d.sessionMinutes
 const o=$('oidcSettings').elements
 if(!dirtySystemRoots.has($('oidcSettings'))){
  o.issuer.value=oidc.issuer;o.clientId.value=oidc.clientId;o.clientSecret.value=''
  o.clientSecret.placeholder=oidc.hasSecret?t('Gespeichert · leer lassen zum Beibehalten'):t('Noch kein Client-Secret gespeichert')
  $('oidcDiscovery').hidden=!oidc.issuer
  $('oidcDiscovery').textContent=oidc.issuer?t('Gespeicherte Discovery-Adresse: {0}',oidc.issuer.replace(/\/$/,'')+'/.well-known/openid-configuration'):''
  o.redirectUrl.value=oidc.redirectUrl||location.origin+'/api/v1/oidc/callback'
  $('oidcDisable').hidden=!oidc.issuer
 }
 $('oidcUsers').replaceChildren()
 for(const identity of identities){
  const row=element('article','')
  row.setAttribute('role','listitem')
  row.append(element('b',identity.name),make('span','chip',identity.role==='admin'?t('Administrator'):t('Lesezugriff')),element('code',identity.subject))
  row.append(action(t('Entfernen'),async()=>{
   if(!await ask({title:t('Identität entfernen?'),text:t('Die SSO-Anmeldung von {0} wird sofort beendet.',identity.name),ok:t('Entfernen'),danger:true}))return
   await api('oidc/users','DELETE',{subject:identity.subject});await systemInfo()
  },'small danger'))
  $('oidcUsers').append(row)
 }
 $('backupNow').onclick=async()=>{
  $('backupNow').disabled=true
  try{await api('backups','POST',{});$('backupFeedback').textContent=t('Sicherung erstellt. Kopie außerhalb der NAS aufbewahren.');await systemInfo()}
  catch(err){$('backupFeedback').textContent=err.message}
  finally{$('backupNow').disabled=false}
 }
 keyList(list)
 if(!dirtySystemRoots.has($('groupList')))groupList()
 if(!dirtySystemRoots.has($('categoryRules'))){
  $('categoryRules').replaceChildren()
  for(const rule of categoryRules){
  const row=make('div','row'),pattern=document.createElement('input'),group=document.createElement('select')
  pattern.value=rule.pattern;pattern.setAttribute('aria-label',t('Suchtext für {0}',rule.pattern));pattern.maxLength=120
  for(const g of groups)if(g.key!=='other')group.add(new Option(groupName(g.key),g.key))
  group.value=rule.category;group.setAttribute('aria-label',t('Gruppe für {0}',rule.pattern))
  row.append(pattern,group,action(t('Speichern'),async()=>{
   await api('categories/'+rule.id,'PUT',{pattern:pattern.value,category:group.value})
   captureSystemBaseline($('categoryRules'),[pattern,group])
   await systemInfo();if(!paused)await refresh()
  },'small'),action(t('Entfernen'),async()=>{
   if(!await ask({title:t('Gruppenregel entfernen?'),text:t('Die Einordnung vorhandener Meldungen wird neu berechnet.'),ok:t('Entfernen'),danger:true}))return
   await api('categories/'+rule.id,'DELETE');await systemInfo();if(!paused)await refresh()
  },'small danger'))
  $('categoryRules').append(row)
  }
 }
 await Promise.all([showSessions(),showAudit()])
 for(const root of systemDraftRoots())if(!dirtySystemRoots.has(root))captureSystemBaseline(root)
}
function groupList(){
 $('groupList').replaceChildren()
 for(const g of groups){
  const row=make('div','row'),name=document.createElement('input'),color=document.createElement('select'),swatch=make('span','swatch c-'+g.color)
  name.value=g.label||groupDefaults[g.key]||'';name.maxLength=40;name.setAttribute('aria-label',t('Name der Gruppe {0}',groupName(g.key)))
  for(const [key,label] of Object.entries(groupColors))color.add(new Option(label,key))
  color.value=g.color;color.setAttribute('aria-label',t('Farbe der Gruppe {0}',groupName(g.key)))
  color.onchange=()=>{swatch.className='swatch c-'+color.value}
  const label=make('div','groupname');label.append(swatch,name)
  const count=make('span','when',g.key==='other'?t('Ohne Treffer'):g.rules===1?t('1 Regel'):t('{0} Regeln',g.rules))
  const save=action(t('Speichern'),async()=>{
   const typed=name.value.trim(),label=typed===groupDefaults[g.key]?'':typed
   try{await api('groups/'+g.key,'PUT',{label,color:color.value});captureSystemBaseline($('groupList'),[name,color]);$('groupFeedback').textContent=t('Gruppe gespeichert.');await afterGroupChange()}
   catch(err){$('groupFeedback').textContent=err.message}
  },'small')
  const ops=make('div','ops');ops.append(save)
  if(g.key!=='other')ops.append(action(t('Löschen'),async()=>{
   const text=g.rules?(g.rules===1?t('Auch die zugehörige Regel wird gelöscht. Betroffene Meldungen werden neu zugeordnet, ohne Treffer landen sie bei „{0}“.',groupName('other')):t('Auch die {0} zugehörigen Regeln werden gelöscht. Betroffene Meldungen werden neu zugeordnet, ohne Treffer landen sie bei „{1}“.',g.rules,groupName('other'))):t('Betroffene Meldungen werden neu zugeordnet.')
   if(!await ask({title:t('Gruppe „{0}“ löschen?',groupName(g.key)),text,ok:t('Löschen'),danger:true}))return
   try{await api('groups/'+g.key,'DELETE');$('groupFeedback').textContent=t('Gruppe gelöscht.');await afterGroupChange()}
   catch(err){$('groupFeedback').textContent=err.message}
  },'small danger'))
  row.append(label,color,count,ops)
  $('groupList').append(row)
 }
}
async function afterGroupChange(){await loadGroups();await systemInfo();if(!paused)await refresh()}
for(const [key,label] of Object.entries(groupColors))$('groupForm').elements.color.add(new Option(label,key))
$('groupForm').elements.color.value='teal'
$('groupForm').onsubmit=async e=>{
 e.preventDefault()
 const f=e.target.elements
 try{
  await api('groups','POST',{label:f.label.value.trim(),color:f.color.value})
  e.target.reset();f.color.value='teal'
  $('groupFeedback').textContent=t('Gruppe angelegt. Jetzt unten eine Erkennungsregel zuordnen.')
  await afterGroupChange()
 }catch(err){$('groupFeedback').textContent=err.message}
}
async function showSessions(){
 const list=await api('sessions')
 $('sessionList').replaceChildren()
 for(const s of list){
  const row=make('div','row')
  row.setAttribute('role','listitem')
  row.append(element('span',displayAccount(s.user)+' · '+(s.oidc?'SSO':t('Lokal'))+' · '+(s.role==='admin'?t('Administrator'):t('Lesezugriff'))+' · '+stamp(s.activity)),action(t('Abmelden'),async()=>{
   if(!await ask({title:t('Sitzung beenden?'),text:t('Die ausgewählte Anmeldung wird sofort ungültig.'),ok:t('Beenden'),danger:true}))return
   try{await api('sessions/'+s.id,'DELETE');await showSessions()}catch(err){fail(err)}
  },'small danger'))
  $('sessionList').append(row)
 }
 if(!list.length)$('sessionList').append(element('p',t('Keine aktiven Sitzungen.')))
}
function displayAccount(name){
 return name.startsWith('oidc:')?decodeURIComponent(name.slice(name.lastIndexOf(':')+1)):name
}
const auditNames=[['POST alias',t('Gerät umbenannt')],['POST backups',t('Sicherung erstellt')],['POST backups/restore',t('Sicherung wiederhergestellt')],['POST categories',t('Kategorieregel angelegt')],['PUT categories/#',t('Kategorieregel #$1 geändert')],['DELETE categories/#',t('Kategorieregel #$1 gelöscht')],['POST groups',t('Log-Gruppe angelegt')],['PUT groups/#',t('Log-Gruppe geändert')],['DELETE groups/#',t('Log-Gruppe gelöscht')],['POST incidents/#/ack',t('Alarm #$1 quittiert')],['POST incidents/#/retry',t('Alarm #$1 erneut gesendet')],['POST keys',t('API-Schlüssel erstellt')],['DELETE keys/#',t('API-Schlüssel #$1 widerrufen')],['POST oidc/config',t('OIDC-Anmeldung geändert')],['POST oidc/users',t('OIDC-Identität freigegeben')],['DELETE oidc/users',t('OIDC-Identität entfernt')],['POST rules',t('Regel angelegt')],['PUT rules/#',t('Regel #$1 geändert')],['DELETE rules/#',t('Regel #$1 gelöscht')],['POST rules/#/mute',t('Regel #$1 stummgeschaltet')],['POST settings',t('Einstellungen geändert')],['POST test',t('Testbenachrichtigung gesendet')],['POST views',t('Ansicht gespeichert')],['DELETE views/#',t('Ansicht gelöscht')],['POST watch',t('Geräteüberwachung geändert')],['DELETE sessions/#',t('Sitzung abgemeldet')]].map(([k,v])=>{const [m,path]=k.split(' ');return [new RegExp('^'+m+' /api/v1/'+path.replace('#','([^/]+)')+'$'),v]})
function auditText(action){
 for(const [re,text] of auditNames)if(re.test(action))return action.replace(re,text)
 return serverText(action)
}
async function showAudit(){
 const list=await api('audit')
 $('auditList').replaceChildren(...list.map(a=>{const el=element('p',stamp(a.time)+' · '+displayAccount(a.user)+' · '+auditText(a.action));el.setAttribute('role','listitem');el.title=a.action;return el}))
 if(!list.length)$('auditList').append(element('p',t('Noch keine Einträge.')))
}
$('reloadSessions').onclick=()=>showSessions().catch(fail)
$('reloadAudit').onclick=()=>showAudit().catch(fail)
$('categoryRule').onsubmit=async e=>{
 e.preventDefault()
 const f=e.target.elements
 try{
  await api('categories','POST',{pattern:f.pattern.value,category:f.category.value})
  e.target.reset();await systemInfo();if(!paused)await refresh()
  $('categoryFeedback').textContent=t('Regel gespeichert und Meldungen neu zugeordnet.')
 }catch(err){$('categoryFeedback').textContent=err.message}
}
function notifyState(d){
 const f=$('notify').elements,hook=d.webhook
 for(const radio of f.mode)radio.checked=radio.value===hook.kind
 f.origin.value=hook.kind==='ha'?hook.origin:''
 f.url.value=''
 f.url.placeholder=hook.kind==='custom'?t('Gespeichert: {0}/… · leer lassen zum Beibehalten',hook.origin):'https://example.org/webhook'
 f.full.checked=!d.redact
 f.notifyLang.value=d.notifyLang||'de'
 pendingID='';$('yaml').textContent='';$('haPreview').hidden=true;$('haWizard').open=hook.kind!=='ha'
 $('endpoint').textContent=hook.kind==='ha'?t('Aktiv · Home Assistant unter {0}',hook.origin):hook.kind==='custom'?t('Aktiv · Eigene Adresse bei {0}',hook.origin):t('Aus · Alarme erscheinen nur im Alarmverlauf.')
 $('notificationState').textContent=hook.kind?t('Aktiv'):t('Aus')
 $('notificationState').classList.toggle('on',!!hook.kind)
 $('testHook').hidden=!hook.kind
 notifyMode()
}
function notifyMode(){
 const f=$('notify').elements,mode=f.mode.value
 $('haField').hidden=mode!=='ha';$('customField').hidden=mode!=='custom';$('fullField').hidden=!mode;$('offHint').hidden=!!mode
 f.origin.required=mode==='ha'
 f.url.required=mode==='custom'&&snapshot.webhook.kind!=='custom'
 $('notifyFeedback').textContent=''
}
for(const radio of $('notify').elements.mode)radio.onchange=notifyMode
$('receive').onsubmit=async e=>{
 e.preventDefault()
 try{
  await api('settings','POST',{senders:e.target.elements.senders.value})
  snapshot=await api('settings');tiles(snapshot)
  e.target.elements.senders.value=snapshot.senders
  $('senderWarn').hidden=!!snapshot.senders
  $('receiveFeedback').textContent=snapshot.senders?t('Gespeichert. Nur diese Absender werden angenommen.'):t('Gespeichert. Alle Absender werden angenommen.')
  captureSystemBaseline(e.target)
 }catch(err){$('receiveFeedback').textContent=err.message}
}
$('adoptSenders').onclick=async()=>{
 try{
  const list=await api('devices'),field=$('receive').elements.senders
  const ips=[...new Set([...field.value.split(/[\s,]+/).filter(Boolean),...list.map(d=>d.source)])]
  if(!ips.length){$('receiveFeedback').textContent=t('Noch keine Absender bekannt.');return}
  field.value=ips.join('\n')
  $('receiveFeedback').textContent=t('{0} Absender eingetragen. Prüfen und speichern.',ips.length)
 }catch(err){$('receiveFeedback').textContent=err.message}
}
$('sessionSettings').onsubmit=async e=>{
 e.preventDefault()
 try{
  await api('settings','POST',{sessionMinutes:Number(e.target.elements.minutes.value)})
  $('sessionFeedback').textContent=t('Gespeichert.')
  captureSystemBaseline(e.target)
  await checkExpiry()
 }catch(err){$('sessionFeedback').textContent=err.message}
}
$('oidcSettings').onsubmit=async e=>{
 e.preventDefault()
 const f=e.target.elements
 try{
  await api('oidc/config','POST',{issuer:f.issuer.value,clientId:f.clientId.value,clientSecret:f.clientSecret.value,redirectUrl:f.redirectUrl.value})
  captureSystemBaseline(e.target)
  await systemInfo();$('oidcFeedback').textContent=t('SSO gespeichert.')
 }catch(err){$('oidcFeedback').textContent=err.message}
}
$('oidcDisable').onclick=async()=>{
 if(!await ask({title:t('SSO ausschalten?'),text:t('Alle SSO-Sitzungen werden beendet. Lokale Konten bleiben nutzbar.'),ok:t('Ausschalten'),danger:true}))return
 try{await api('oidc/config','POST',{disable:true});await systemInfo();$('oidcFeedback').textContent=t('SSO ausgeschaltet.')}catch(err){$('oidcFeedback').textContent=err.message}
}
$('oidcUser').onsubmit=async e=>{
 e.preventDefault()
 const f=e.target.elements
 try{await api('oidc/users','POST',{subject:f.subject.value,name:f.name.value,role:f.role.value});e.target.reset();await systemInfo();$('oidcUserFeedback').textContent=t('Identität freigegeben.')}catch(err){$('oidcUserFeedback').textContent=err.message}
}
$('notify').onsubmit=async e=>{
 e.preventDefault()
 const f=e.target.elements,mode=f.mode.value,current=snapshot.webhook,body={redact:!f.full.checked,notifyLang:f.notifyLang.value}
 try{
  if(!mode){
   if(current.kind){
    if(!await ask({title:t('Benachrichtigung ausschalten?'),text:t('Alarme erscheinen danach nur noch im Alarmverlauf. Noch nicht zugestellte Benachrichtigungen werden verworfen.'),ok:t('Ausschalten'),danger:true}))return
    body.webhook=''
   }
  }else if(mode==='ha'){
   let origin
   try{
    const u=new URL(f.origin.value.trim())
    if(u.protocol!=='https:'&&!(snapshot.insecure&&u.protocol==='http:'))throw 0
    origin=u.origin
   }catch{throw Error(t('Adresse von Home Assistant prüfen, z. B. https://homeassistant.example:8123'))}
   if(pendingID)body.webhook=origin+'/api/webhook/'+pendingID
   else if(current.kind!=='ha'||current.origin!==origin){$('haWizard').open=true;throw Error(t('Zuerst die Vorlage erzeugen und in Home Assistant als Automation speichern.'))}
  }else{
   const url=f.url.value.trim()
   if(url)body.webhook=url
   else if(current.kind!=='custom')throw Error(t('Webhook-Adresse eingeben.'))
  }
  await api('settings','POST',body)
  snapshot=await api('settings');tiles(snapshot);notifyState(snapshot)
  $('notifyFeedback').textContent=t('Gespeichert.')
  captureSystemBaseline(e.target)
 }catch(err){$('notifyFeedback').textContent=err.message}
}
$('testHook').onclick=async()=>{
 try{await api('test','POST',{});$('notifyFeedback').textContent=t('Testnachricht eingereiht. Sie wird in wenigen Sekunden zugestellt.')}
 catch(e){$('notifyFeedback').textContent=e.message}
}
$('generate').onclick=async()=>{
 if(snapshot.webhook.kind==='ha'&&!pendingID&&!await ask({title:t('Neue Webhook-ID erzeugen?'),text:t('Nach dem Speichern sendet LogPort an die neue ID. Eine bestehende Automation mit der alten ID erhält dann nichts mehr.'),ok:t('Neue ID erzeugen')}))return
 pendingID=Array.from(crypto.getRandomValues(new Uint8Array(32)),n=>n.toString(16).padStart(2,'0')).join('')
 $('yaml').textContent=[
 'alias: '+t('DS LogPort – Alarme'),
 'triggers:',
 '  - trigger: webhook',
 '    webhook_id: "'+pendingID+'"',
 '    allowed_methods: [POST]',
 '    local_only: true',
 'actions:',
 '  - action: persistent_notification.create',
 '    data:',
 '      title: "DS LogPort · {{ trigger.json.rule }}"',
 '      message: "{{ trigger.json.device }} · {{ trigger.json.message | truncate(300) }}"',
 'mode: queued',
 'max: 20'].join('\n')
 $('haPreview').hidden=false
 $('notifyFeedback').textContent=t('Vorlage in Home Assistant einfügen, dort speichern und danach hier speichern.')
}
$('copyYaml').onclick=()=>copy($('yaml').textContent,$('copyYaml'))
function keyList(list){
 $('keyList').replaceChildren()
 if(!list.length)$('keyList').append(make('p','hint',t('Noch keine Schlüssel. Für die Weboberfläche wird keiner benötigt.')))
 for(const k of list){
  const row=element('article',''),who=make('div','who'),title=make('div','rulehead'),[label,cls]=scopeNames[k.scope]||[k.scope,'']
  row.setAttribute('role','listitem')
  title.append(element('b',k.name),make('span','chip '+cls,label))
  who.append(title,element('span',t('Erstellt am {0}',new Date(k.created*1000).toLocaleDateString(locale))+' · '+(k.used?t('zuletzt genutzt {0}',ago(k.used)):t('noch nicht genutzt'))))
  row.append(who,action(t('Widerrufen'),async()=>{
   if(!await ask({title:t('Schlüssel widerrufen?'),text:t('„{0}“ funktioniert sofort nicht mehr. Das lässt sich nicht rückgängig machen.',k.name),ok:t('Widerrufen'),danger:true}))return
   await api('keys/'+k.id,'DELETE')
   $('keyResult').hidden=true;$('newKeyValue').textContent=$('keyUsage').textContent=''
   keyList(await api('keys'))
  },'small danger'))
  $('keyList').append(row)
 }
}
$('newKey').onsubmit=async e=>{
 e.preventDefault()
 const form=e.target,b=form.querySelector('button'),p=Object.fromEntries(new FormData(form)),base=location.origin
 b.disabled=true
 try{
  const created=(await api('keys','POST',p)).key,auth='Authorization: Bearer '+created
  form.reset()
  $('newKeyValue').textContent=created
  $('keyUsage').textContent=p.scope==='ingest'
   ?'curl -X POST '+base+'/api/v1/ingest \\\n  -H "'+auth+'" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"device":"Backup","severity":6,"message":"'+t('Sicherung abgeschlossen')+'"}\''
   :(p.scope==='read'?'curl -H "'+auth+'" "'+base+'/api/v1/events?limit=20"\n\n':'')+t('MCP-Server (Streamable HTTP): {0}',base+'/mcp')+'\nHeader: '+auth
  $('keyResult').hidden=false
  generatedKeyPending=true
  captureSystemBaseline(e.target)
  keyList(await api('keys'))
 }catch(err){fail(err)}finally{b.disabled=false}
}
$('copyKey').onclick=async()=>{if(await copy($('newKeyValue').textContent,$('copyKey')))generatedKeyPending=false}
$('settings').onsubmit=async e=>{
 e.preventDefault();const days=Number(e.target.elements.days.value)
 if(days<snapshot.days&&!await ask({title:t('Aufbewahrung verkürzen?'),text:t('Meldungen und Alarme, die älter als {0} Tage sind, werden bei der nächsten stündlichen Bereinigung dauerhaft gelöscht.',days),ok:t('Verkürzen'),danger:true}))return
 try{await api('settings','POST',{days});snapshot.days=days;$('feedback').textContent=t('Gespeichert.');captureSystemBaseline(e.target)}catch(err){$('feedback').textContent=err.message}
}
const systemControlBaselines=new WeakMap()
function systemControls(root){
 return [...root.querySelectorAll('input,select,textarea')]
}
function systemControlValue(control){
 return control.type==='checkbox'||control.type==='radio'?String(control.checked):control.value
}
function systemDraftRoots(){
 return [...$('system').querySelectorAll('form'),$('groupList'),$('categoryRules')].filter(Boolean)
}
function captureSystemBaseline(root,controls=systemControls(root)){
 if(!root?.isConnected)return
 for(const control of controls)systemControlBaselines.set(control,systemControlValue(control))
}
function systemRootHasDrafts(root){
 return systemControls(root).some(control=>systemControlBaselines.has(control)&&systemControlBaselines.get(control)!==systemControlValue(control))
}
function captureSystemBaselines(force=false){
 for(const root of systemDraftRoots()){
  const controls=systemControls(root)
  captureSystemBaseline(root,controls.filter(control=>force||!systemControlBaselines.has(control)||systemControlBaselines.get(control)===systemControlValue(control)))
 }
}
function hasSystemDrafts(){
 return pendingID||generatedKeyPending||systemDraftRoots().some(systemRootHasDrafts)
}
async function confirmSystemDiscard(){
 if(activePanel!=='config'||!hasSystemDrafts())return true
 return !!await ask({title:t('Ungespeicherte Änderungen verwerfen?'),text:t('Im Systembereich sind noch nicht gespeicherte Eingaben vorhanden. Beim Verlassen gehen sie verloren.'),ok:t('Verwerfen'),danger:true})
}
function resetSystem(){
 pendingID='';$('yaml').textContent='';$('haPreview').hidden=true
 $('newKey').reset();$('keyResult').hidden=true;$('newKeyValue').textContent=$('keyUsage').textContent=''
 generatedKeyPending=false
 $('inviteResult').hidden=true;$('invitation').textContent=''
 for(const id of ['feedback','notifyFeedback','receiveFeedback','error'])$(id).textContent=''
}
const panels={feed:'live',hosts:'devices',alerts:'rules',members:'management',config:'system'}
let activePanel='feed'
function availablePanel(id){
 if(!panels[id])return 'feed'
 if(!admin&&['alerts','members','config'].includes(id))return 'feed'
 return id
}
async function openPanel(id,{persist=true,load=true,scroll=true}={}){
 id=availablePanel(id)
 if(id===activePanel&&id==='config'){
  if(scroll)restoreSystemSection()
  if(load)refreshSystemStatus()
  return
 }
 if(activePanel==='config'&&id!=='config'){
  if(hasSystemDrafts()&&!await confirmSystemDiscard())return
  resetSystem()
  captureSystemBaselines(true)
 }
 activePanel=id
 clearTimeout(timer);version++
 if(authenticated)signedIn()
 for(const name of Object.keys(panels)){
  $(name).classList.toggle('selected',name===id)
  name===id?$(name).setAttribute('aria-current','page'):$(name).removeAttribute('aria-current')
  $(panels[name]).hidden=name!==id
 }
 if(persist)store('logport-panel',id)
 $('account').open=false
 resetSystem()
 if(scroll)window.scrollTo(0,0)
 if(!load)return
 const panel=$(panels[id]);panel.setAttribute('aria-busy','true')
 try{
  await sessionReady
  if(id==='members')await users()
  else if(id==='alerts')await rules()
  else if(id==='hosts')await devices()
  else if(id==='config'){await systemInfo();restoreSystemSection()}
  else await refresh()
 }catch(err){id==='feed'?syncFail(err):fail(err)}
 finally{panel.removeAttribute('aria-busy')}
}
function lastPanel(){
 return availablePanel(stored('logport-panel','feed'))
}
for(const id of Object.keys(panels)){
 $(id).onclick=()=>openPanel(id)
}
setInterval(()=>{if(!busy&&!paused&&!document.hidden&&!$('live').hidden&&$('login').hidden)refresh().catch(syncFail)},4000)
setInterval(()=>{if(authenticated&&!document.hidden&&!$('system').hidden)refreshSystemStatus()},30000)
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(err=>console.warn('Service worker registration failed',err))
function connectionState(online=navigator.onLine){
 const offline=!online
 $('connectionBanner').hidden=!offline
 document.body.classList.toggle('offline',offline)
}
window.addEventListener('online',()=>connectionState(true))
window.addEventListener('offline',()=>connectionState(false))
connectionState()

let setup={},user='',sessionReady=Promise.resolve()
const auth=(path,data)=>api('auth/'+path,'POST',data)
function show(id){
 for(const el of $('login').children){
  el.hidden=el.id!==id
  for(const field of el.querySelectorAll('input')){
   if(field.closest('#inviteLabel') && $('inviteLabel').hidden)continue
   field.disabled=el.hidden
  }
 }
 $('error').textContent=''
}
function submit(id,action){
 $(id).onsubmit=async e=>{
  e.preventDefault()
  const b=e.submitter||$(id).querySelector('button')
  b.disabled=true;b.setAttribute('aria-busy','true')
  $('notice').textContent=$('error').textContent=''
  try{await action(Object.fromEntries(new FormData($(id))))}
  catch(err){fail(err)}
  finally{b.disabled=false;b.removeAttribute('aria-busy')}
 }
}
$('start').onclick=()=>show('enroll')
document.querySelectorAll('.cancel').forEach(b=>b.onclick=()=>location.reload())
function session(data){
 user=data.name;authenticated=true
 admin=data.role==='admin'
 $('config').hidden=$('alerts').hidden=$('members').hidden=!admin
 $('who').textContent=user
 $('avatar').textContent=user.slice(0,1)
 $('role').textContent=t('Angemeldet als {0}',user)+' · '+(admin?t('Administrator'):t('Lesezugriff'))
 $('change').hidden=!!data.oidcSession
 sessionReady=loadGroups().then(()=>loadViews()).catch(fail)
 if(data.expires)scheduleExpiry(data.expires)
 else auth('status',{}).then(s=>scheduleExpiry(s.expires)).catch(fail)
}
document.addEventListener('click',e=>{if($('account').open&&!$('account').contains(e.target))$('account').open=false})
async function begin(p){
 const data=await auth('begin',p)
 setup={name:p.name,ticket:data.ticket}
 $('qr').src='data:image/png;base64,'+data.qr
 $('seed').textContent=data.secret
 $('enroll').reset()
 show('verify')
}
$('forgotLink').onclick=()=>show('forgot')
$('lostLink').onclick=()=>show('lost')
let challengeTimeout
function backToLogin(){
 clearTimeout(challengeTimeout)
 $('challenge').reset()
 $('password').value=''
 show('signin')
 $('password').focus()
}
$('backToLogin').onclick=backToLogin
$('signin').onsubmit=e=>{
 e.preventDefault()
 show('challenge')
 $('totp').focus()
 challengeTimeout=setTimeout(backToLogin,120000)
}
submit('challenge',async p=>{
 const name=$('username').value,password=$('password').value
 $('totp').value=''
 const data=await auth('login',{name,password,code:p.totp})
 clearTimeout(challengeTimeout)
 $('signin').reset()
 session(data);await openPanel(lastPanel())
})
submit('forgot',async p=>{
 if(p.newPassword!==p.repeat)throw Error(t('Passwörter stimmen nicht überein.'))
 const data=await auth('forgot',{name:p.name,code:p.code,recovery:p.recovery,newPassword:p.newPassword})
 $('forgot').reset();$('signin').reset()
 session(data)
 $('recovery').textContent=data.recovery
 show('backup')
})
submit('lost',async p=>{
 const data=await auth('replace-authenticator',p)
 $('lost').reset();$('signin').reset()
 await begin({name:p.name,invitation:data.reset})
})
submit('enroll',begin)
submit('verify',async p=>{
 if(p.password!==p.repeat)throw Error(t('Passwörter stimmen nicht überein.'))
 const data=await auth('finish',{...setup,password:p.password,code:p.code,lang})
 session(data);setup={};$('verify').reset()
 $('seed').textContent='';$('qr').removeAttribute('src')
 $('recovery').textContent=data.recovery
 show('backup')
})
$('saved').onclick=()=>{$('recovery').textContent='';openPanel(lastPanel())}
$('logout').onclick=$('logoutMenu').onclick=async()=>{
 if(hasSystemDrafts()&&!await confirmSystemDiscard())return
 resetSystem()
 captureSystemBaselines(true)
 try{await auth('logout',{})}finally{location.reload()}
}
submit('change',async p=>{
 session(await auth('password',p));$('change').reset();$('notice').textContent=t('Passwort geändert. Andere Sitzungen wurden beendet.')
})
submit('invite',async p=>{
 const data=await auth('invite',p)
 $('inviteInfo').textContent=t('Einladung für {0} · 15 Minuten gültig. In LogPort „Einladung einlösen“ wählen und diesen Code eingeben.',p.name)
 $('invitation').textContent=data.invitation
 $('inviteResult').hidden=false
 $('invite').elements.name.value=''
})
$('copyInvite').onclick=()=>copy($('invitation').textContent,$('copyInvite'))
async function users(){
 const list=await auth('users',{})
 $('users').replaceChildren()
 for(const u of list){
  const card=element('article',''),who=make('div','who')
  card.setAttribute('role','listitem')
  who.append(make('span','avatar',u.name.slice(0,1)),element('b',u.name),make('span','chip'+(u.role==='admin'?' info-chip':''),u.role==='admin'?t('Administrator'):t('Lesezugriff')))
  if(u.name===user)who.append(make('span','me',t('Du')))
  card.append(who)
  if(u.name!==user)card.append(action(t('Löschen'),async()=>{
   if(!await ask({title:t('Konto löschen?'),text:t('Das Konto „{0}“ wird dauerhaft gelöscht und sofort abgemeldet.',u.name),ok:t('Löschen'),danger:true}))return
   await auth('delete',{name:u.name});await users()
  },'small danger'))
  $('users').append(card)
 }
}
function ssoMessage(){
 const q=new URLSearchParams(location.search),code=q.get('sso')
 if(!code)return ''
 history.replaceState(null,'',location.pathname)
 return ({state:t('SSO-Anmeldung abgebrochen oder in einem anderen Tab gestartet. Bitte erneut versuchen.'),expired:t('SSO-Anmeldung abgelaufen oder abgelehnt. Bitte erneut versuchen.'),changed:t('Die SSO-Einstellungen wurden während der Anmeldung geändert. Bitte erneut versuchen.'),
  unavailable:t('SSO-Anbieter nicht erreichbar. Issuer-URL prüfen.'),failed:t('SSO-Anmeldung fehlgeschlagen ({0}). Client-ID, Client-Secret und Rücksprungadresse beim Anbieter prüfen.',q.get('detail')||'?'),
  token:t('Der SSO-Anbieter hat kein ID-Token geliefert.'),verify:t('Die Identität vom SSO-Anbieter konnte nicht bestätigt werden.'),
  unapproved:t('Diese SSO-Identität ist noch nicht freigegeben. Ein Administrator kann sie unter „Single Sign-on (OIDC)“ freigeben. Subject (sub): {0}',q.get('sub')||'?'),
  storage:t('Dienst vorübergehend nicht verfügbar. Bitte später erneut versuchen.')})[code]||t('SSO-Anmeldung fehlgeschlagen.')
}
async function initialScreen(){
 const state=await auth('status',{}),sso=ssoMessage()
 $('oidcLogin').hidden=!state.oidc
 if(state.name){session(state);await openPanel(lastPanel());return}
 if(!state.first){show('signin');if(sso)$('error').textContent=sso;return}
 if(!state.allowed)throw Error(t('Die Ersteinrichtung ist von diesem Gerät aus gesperrt.'))
 $('phase').textContent=t('DS LOGPORT · WILLKOMMEN')
 $('heading').textContent=t('Admin-Konto anlegen')
 $('welcome').hidden=false
 $('inviteLabel').hidden=true
 $('enroll').elements.invitation.disabled=true
 $('enroll').querySelector('.cancel').hidden=true
 $('enroll').querySelector('.primary').textContent=t('Weiter')
 show('enroll')
}
$('oidcLogin').onclick=()=>{location.href='/api/v1/oidc/login'}
let lastActivity=0,expiryTimer
function scheduleExpiry(expires){
 clearTimeout(expiryTimer)
 if(!expires)return
 expiryTimer=setTimeout(()=>checkExpiry().catch(fail),Math.max(1000,expires*1000-Date.now()+1000))
}
async function checkExpiry(){
 const state=await auth('status',{})
 if(!state.name){location.reload();return}
 scheduleExpiry(state.expires)
}
setInterval(()=>{if(authenticated&&!document.hidden)checkExpiry().catch(fail)},30000)
window.addEventListener('beforeunload',event=>{
 if(activePanel==='config'&&hasSystemDrafts()){
  event.preventDefault()
  event.returnValue=''
 }
})
for(const name of ['pointerdown','keydown','touchstart','wheel'])document.addEventListener(name,()=>{
 if(!authenticated||Date.now()-lastActivity<60000)return
 lastActivity=Date.now()
 auth('activity',{}).then(s=>scheduleExpiry(s.expires)).catch(err=>{lastActivity=0;fail(err)})
},{passive:true})
initialScreen().catch(fail)
