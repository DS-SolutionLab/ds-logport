// Checks the German/English UI dictionary in web/i18n.js against web/app.js and web/index.html.
// Usage from the repository root: node test/i18n/check.mjs  (Node >= 20, no dependencies)
import {readFileSync,existsSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import path from 'node:path'
import vm from 'node:vm'

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..')
const read=file=>readFileSync(path.join(root,file),'utf8')
const i18nSource=read('web/i18n.js'),appSource=read('web/app.js'),htmlSource=read('web/index.html')
const problems=[],warnings=[]
const problem=(section,text)=>problems.push(`[${section}] ${text}`)
const show=s=>JSON.stringify(s)

// Intentional German-looking literals in app.js that must stay untranslated (exact values).
// The server stores alert and audit texts in German; serverText() in app.js recognises them by these keys and patterns.
const LEFTOVER_ALLOW=new Set(['Wenig Speicherplatz','Datenbank fast voll','Meldungen werden verworfen','Benachrichtigungen werden nicht zugestellt','Sicherung fehlt oder fehlgeschlagen',
 'Die letzte automatische Sicherung ist fehlgeschlagen','Seit über 26 Stunden keine neue Sicherung','Keine Meldungen',
 String.raw`^(\d+) % der maximalen Größe belegt$`,String.raw`^(\d+) seit Start, z\. B\. unbekannter Absender oder Überlast$`,String.raw`^Benutzer gelöscht: (.+)$`])
// Visible texts in index.html that are brand names or technical terms and stay as they are.
const KEEP=new Set(['DS','LogPort','DS LogPort','DS-SolutionLab','DS-SOLUTIONLAB / SYSLOG','CSV','JSON','OK','Home Assistant','Syslog','OIDC','TOTP','MCP','API','RAW','SSO','Deutsch','English'])

// ---------- Load web/i18n.js in a sandbox ----------
function load(stored,languages){
 const context=vm.createContext({
  localStorage:{getItem:()=>stored,setItem(){}},
  navigator:{languages,language:languages[0]},
  document:{documentElement:{},title:''},
  location:{reload(){}},
 })
 vm.runInContext(i18nSource,context,{filename:'web/i18n.js'})
 return vm.runInContext('({EN,t,lang,locale,languageNames,documentLang:document.documentElement.lang})',context)
}
let EN={}
try{
 const en=load('en',['en-GB'])
 EN=en.EN
 const cases=[
  [null,['de-AT','en'],'de','de-AT'],[null,['en-US'],'en','en-US'],[null,['fr-FR'],'en','en-GB'],
  ['de',['en-US'],'de','de-DE'],['en',['de-DE'],'en','en-GB'],['xx',['de-CH'],'de','de-CH'],[null,[],'en','en-GB'],
 ]
 for(const [stored,languages,lang,locale] of cases){
  const r=load(stored,languages)
  if(r.lang!==lang||r.locale!==locale||r.documentLang!==lang)problem('detection',`stored=${stored} languages=${show(languages)} → lang=${r.lang} locale=${r.locale}, expected ${lang}/${locale}`)
 }
 const de=load('de',['de-DE'])
 if(de.t('Angemeldet als {0}','anna')!=='Angemeldet als anna')problem('t()','German lookup does not return the source text')
 if(en.t('Angemeldet als {0}','anna')!=='Signed in as anna')problem('t()','English lookup or placeholder replacement fails')
 if(en.t('nicht im Wörterbuch {0}',1)!=='nicht im Wörterbuch 1')problem('t()','unknown keys must fall back to the source text')
}catch(err){
 problem('load',`web/i18n.js could not be evaluated: ${err.message}`)
}

// ---------- Small JavaScript lexer ----------
const PUNCT=['>>>=','...','===','!==','**=','<<=','>>=','>>>','&&=','||=','??=','=>','==','!=','<=','>=','&&','||','??','?.','++','--','+=','-=','*=','/=','%=','&=','|=','^=','**','<<','>>']
const REGEX_KEYWORDS=new Set(['return','typeof','case','do','else','in','of','new','delete','void','throw','instanceof','yield','await'])
function cook(raw){
 return raw.replace(/\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|\r\n|[\s\S])/g,(m,e)=>{
  if(e[0]==='u'&&e[1]==='{')return String.fromCodePoint(parseInt(e.slice(2,-1),16))
  if(e.length>1&&(e[0]==='u'||e[0]==='x'))return String.fromCharCode(parseInt(e.slice(1),16))
  return {n:'\n',t:'\t',r:'\r',b:'\b',f:'\f',v:'\v','0':'\0','\n':'','\r\n':'','\r':''}[e]??e
 })
}
function lex(src,offset=0){
 const tokens=[]
 let i=0,line=1,scanned=0
 const lineAt=pos=>{for(;scanned<pos;scanned++)if(src[scanned]==='\n')line++;return line+offset}
 const push=(type,value,start)=>tokens.push({type,value,line:lineAt(start)})
 while(i<src.length){
  const c=src[i],start=i
  if(/\s/.test(c)){i++;continue}
  if(c==='/'&&src[i+1]==='/'){const e=src.indexOf('\n',i);i=e<0?src.length:e;continue}
  if(c==='/'&&src[i+1]==='*'){const e=src.indexOf('*/',i+2);i=e<0?src.length:e+2;continue}
  if(c==='\''||c==='"'){
   i++
   while(i<src.length&&src[i]!==c){if(src[i]==='\\')i++;i++}
   push('str',cook(src.slice(start+1,i)),start);i++;continue
  }
  if(c==='`'){
   i++
   let text='',chunk=i
   const inner=[]
   while(i<src.length&&src[i]!=='`'){
    if(src[i]==='\\'){i+=2;continue}
    if(src[i]==='$'&&src[i+1]==='{'){
     text+=cook(src.slice(chunk,i))+'${…}'
     let depth=1,j=i+2
     while(j<src.length&&depth){
      const ch=src[j]
      if(ch==='\''||ch==='"'||ch==='`'){j++;while(j<src.length&&src[j]!==ch){if(src[j]==='\\')j++;j++}}
      else if(ch==='{')depth++
      else if(ch==='}')depth--
      j++
     }
     inner.push([i+2,j-1])
     i=j;chunk=i;continue
    }
    i++
   }
   text+=cook(src.slice(chunk,i))
   push('tpl',text,start)
   for(const [from,to] of inner){
    push('punct','(',from)
    tokens.push(...lex(src.slice(from,to),lineAt(from)-1))
    push('punct',')',to)
   }
   i++;continue
  }
  if(/[A-Za-z_$]/.test(c)){while(i<src.length&&/[\w$]/.test(src[i]))i++;push('name',src.slice(start,i),start);continue}
  if(/\d/.test(c)||(c==='.'&&/\d/.test(src[i+1]))){while(i<src.length&&/[\w.]/.test(src[i]))i++;push('num',src.slice(start,i),start);continue}
  if(c==='/'){
   const prev=tokens.at(-1)
   const regex=!prev||(prev.type==='punct'&&!/^[)\]]$/.test(prev.value)&&prev.value!=='++'&&prev.value!=='--')||(prev.type==='name'&&REGEX_KEYWORDS.has(prev.value))
   if(regex){
    i++
    let inClass=false
    while(i<src.length){
     const ch=src[i]
     if(ch==='\\'){i+=2;continue}
     if(ch==='\n')throw Error(`unterminated regular expression at line ${lineAt(start)}`)
     if(ch==='[')inClass=true
     else if(ch===']')inClass=false
     else if(ch==='/'&&!inClass)break
     i++
    }
    const body=src.slice(start+1,i)
    i++
    while(/[a-z]/.test(src[i]??''))i++
    push('regex',body,start);continue
   }
  }
  const op=PUNCT.find(p=>src.startsWith(p,i))||c
  i+=op.length
  push('punct',op,start)
 }
 return tokens
}

// ---------- web/app.js: t() keys and leftovers ----------
const GERMAN=/[äöüÄÖÜß„“]|\b(?:und|der|die|das|den|dem|des|nicht|wird|werden|wurde|mit|für|oder|kein|keine|noch|bitte|vor|seit|nach|bei|zum|zur|ein|eine|einen|ist|sind|Tage|Tagen)\b|Gerät|Meldung|Sicherung|Regel|Alarm|Fehler|Absender|Gruppe|Ansicht|Konto|Schlüssel|Passwort|Anmeld|Sitzung|Gespeichert|Speicher|Abbrechen|[Ll]öschen|Entfernen|Lokal|Weiter|Zurück|Einstellung|Benutzer|Ereignis|Zeitraum|Verbindung|Stunde|Minute|Treffer|Anfrage|Quittier|Bearbeiten|Aktivier|Umbenennen|Überwach|Widerruf|Herunterladen|Wiederherstell|Gesendet|Ausstehend|Prüf|geladen|Datenbank|Warteschlange|Empfang|Benachrichtigung|Vorlage|Eigene|Zuletzt|Künftig|Pausier|Fortsetzen|Kopier|^Aus$|^Lesen$|^Einliefern$|^Bereit$/
const appKeys=new Map(),leftovers=[]
let dynamicCalls=0
try{
 const tokens=lex(appSource)
 const stack=[]
 for(let k=0;k<tokens.length;k++){
  const tok=tokens[k],prev=tokens[k-1],before=tokens[k-2]
  if(tok.type==='punct'){
   if(tok.value==='('||tok.value==='['||tok.value==='{'){
    const isT=tok.value==='('&&prev?.type==='name'&&prev.value==='t'&&!(before?.type==='punct'&&(before.value==='.'||before.value==='?.'))
    stack.push({isT,arg:0})
    if(isT&&!['str','tpl'].includes(tokens[k+1]?.type))dynamicCalls++
   }else if(tok.value===')'||tok.value===']'||tok.value==='}')stack.pop()
   else if(tok.value===','&&stack.length)stack.at(-1).arg++
   continue
  }
  if(tok.type==='str'||tok.type==='tpl'){
   const top=stack.at(-1)
   if(top?.isT&&top.arg===0){
    if(tok.type==='tpl'&&tok.value.includes('${…}'))problem('app.js',`line ${tok.line}: t() with an interpolated template literal cannot be translated: ${show(tok.value)}`)
    else if(!appKeys.has(tok.value))appKeys.set(tok.value,tok.line)
    continue
   }
   const covered=stack.some(f=>f.isT&&f.arg===0)
   if(/^[a-z]{2}-[A-Z]{2}$/.test(tok.value))problem('leftover',`web/app.js line ${tok.line}: hard-coded locale ${show(tok.value)}, use locale`)
   else if(!covered&&GERMAN.test(tok.value)&&!LEFTOVER_ALLOW.has(tok.value))leftovers.push(`web/app.js line ${tok.line}: ${show(tok.value)}`)
  }
  if(tok.type==='regex'&&/[äöüÄÖÜß]/.test(tok.value)&&!LEFTOVER_ALLOW.has(tok.value))leftovers.push(`web/app.js line ${tok.line}: regular expression /${tok.value}/`)
 }
}catch(err){
 problem('app.js',`could not be scanned: ${err.message}`)
}
for(const [key,line] of appKeys)if(!Object.hasOwn(EN,key))problem('missing',`web/app.js line ${line}: t(${show(key)})`)
for(const item of leftovers)problem('leftover',item)

// ---------- web/index.html: visible texts and attributes ----------
const decode=s=>s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi,(m,e)=>{
 if(e[0]==='#')return String.fromCodePoint(e[1]==='x'||e[1]==='X'?parseInt(e.slice(2),16):parseInt(e.slice(1),10))
 return {amp:'&',lt:'<',gt:'>',quot:'"',apos:'\'',nbsp:'\u00a0',middot:'·',ndash:'–',mdash:'—',hellip:'…',rsaquo:'›',copy:'©'}[e.toLowerCase()]??m
})
const needsText=s=>{
 const v=s.replace(/\s+/g,' ').trim()
 return /\p{L}{2,}/u.test(v)&&!KEEP.has(v)&&!/^(https?:\/\/|\/)\S*$/.test(v)
}
let html=htmlSource.replace(/<!--[\s\S]*?-->/g,'').replace(/<(script|style|svg)\b[\s\S]*?<\/\1>/gi,'')
for(let previous;previous!==html;){
 previous=html
 html=html.replace(/<(\w+)\b[^>]*\stranslate="no"[^>]*>(?:(?!<\1\b)[\s\S])*?<\/\1>/gi,'')
}
const htmlTexts=new Map()
const addHtml=(value,where)=>{if(needsText(value)&&!htmlTexts.has(value))htmlTexts.set(value,where)}
for(const m of html.matchAll(/>([^<]+)</g))addHtml(decode(m[1]).trim(),'text')
for(const m of html.matchAll(/<[^>]+>/g)){
 for(const a of m[0].matchAll(/\s(placeholder|title|aria-label|alt)="([^"]*)"/g))addHtml(decode(a[2]).trim(),a[1])
 if(/^<meta\b/i.test(m[0])&&/\sname="description"/i.test(m[0])){const c=m[0].match(/\scontent="([^"]*)"/i);if(c)addHtml(decode(c[1]).trim(),'meta description')}
}
const titleTag=htmlSource.match(/<title>([^<]*)<\/title>/i)
if(titleTag)addHtml(decode(titleTag[1]).trim(),'title')
for(const [text,where] of htmlTexts)if(!Object.hasOwn(EN,text))problem('missing',`web/index.html ${where}: ${show(text)}`)

// ---------- Operational problem titles sent by the server ----------
const opsTitles=[]
const goFile='internal/app/opsalerts.go'
if(existsSync(path.join(root,goFile))){
 const block=read(goFile).match(/opsTitles\s*=\s*map\[string\]string\{([\s\S]*?)\n\}/)
 if(block)for(const m of block[1].matchAll(/"[^"]*"\s*:\s*"((?:[^"\\]|\\.)*)"/g))opsTitles.push(JSON.parse('"'+m[1]+'"'))
 if(!opsTitles.length)warnings.push(`could not read opsTitles from ${goFile}`)
}else warnings.push(`${goFile} not found, operational titles not checked`)
for(const title of opsTitles)if(!Object.hasOwn(EN,title))problem('missing',`${goFile} opsTitles: ${show(title)}`)

// ---------- Texts the server stores in German, shown through serverText() ----------
// Builds every stored alert, problem and audit text the way the Go code does and checks that the
// English UI shows exactly the English webhook text from internal/app/language.go.
let serverCases=0
try{
 const goRead=file=>existsSync(path.join(root,file))?read(file):''
 const goString=s=>JSON.parse('"'+s+'"')
 const english=new Map([...goRead('internal/app/language.go').matchAll(/^\s*"((?:[^"\\]|\\.)*)":\s*"((?:[^"\\]|\\.)*)",$/gm)].map(m=>[goString(m[1]),goString(m[2])]))
 if(!english.size)throw Error('englishText not found in internal/app/language.go')
 const sprintf=(format,args,comma)=>{let i=0;return format.replace(/%(%|d|s|\.1f)/g,(m,v)=>v==='%'?'%':v==='.1f'&&comma?String(args[i++]).replace('.',','):String(args[i++]))}
 const sample={'%d':7,'%.1f':'0.4','%s':'anna'}
 const argsOf=format=>[...format.matchAll(/%(d|s|\.1f)/g)].map(m=>sample[m[0]])
 const say=(format,args=argsOf(format))=>{
  if(!english.has(format))problem('server',`say(${show(format)}) has no entry in englishText`)
  return {de:sprintf(format,args.map(a=>a?.de??a),true),en:sprintf(english.get(format)??format,args.map(a=>a?.en??a))}
 }
 const ops=goRead(goFile),monitors=goRead('internal/app/monitors.go')
 const titles=[...(ops.match(/opsTitles\s*=\s*map\[string\]string\{([\s\S]*?)\n\}/)?.[1]??'').matchAll(/"((?:[^"\\]|\\.)*)"\s*:\s*"((?:[^"\\]|\\.)*)"/g)].map(m=>[m[1],say(goString(m[2]))])
 const details=[...ops.matchAll(/found\["(\w+)"\]\s*=\s*say\("((?:[^"\\]|\\.)*)"/g)].map(m=>[m[1],say(goString(m[2]))])
 const watchNames=[...monitors.matchAll(/kind, name, msg :?= "\w+", say\("((?:[^"\\]|\\.)*)"\)/g)].map(m=>say(goString(m[1])))
 if(!titles.length||!details.length||watchNames.length<2)throw Error('stored server texts not found in opsalerts.go/monitors.go')
 const cases=[]
 for(const [key,detail] of details){
  const title=titles.find(([k])=>k===key)?.[1]
  if(!title){problem('server',`${goFile}: problem ${show(key)} has no opsTitles entry`);continue}
  const rule=say('Betrieb: %s',[title])
  cases.push([detail.de,detail.en],[rule.de+' · '+detail.de,rule.en+' · '+detail.en])
  const fixed=say('Betrieb: %s',[say('%s · behoben',[title])]),normal=say('Wieder im Normalbereich')
  cases.push([fixed.de+' · '+normal.de,fixed.en+' · '+normal.en])
 }
 for(const name of watchNames)cases.push([name.de,name.en])
 const start=appSource.indexOf('const serverWords='),end=appSource.indexOf('\n}\n',appSource.indexOf('function serverText('))
 if(start<0||end<0)throw Error('serverWords/serverText not found in web/app.js')
 const ui=(stored,languages)=>{
  const app=vm.createContext({localStorage:{getItem:()=>stored,setItem(){}},navigator:{languages,language:languages[0]},document:{documentElement:{},title:''},location:{reload(){}}})
  vm.runInContext(i18nSource,app,{filename:'web/i18n.js'})
  vm.runInContext(appSource.slice(start,end+3),app,{filename:'web/app.js'})
  return vm.runInContext('({serverText,t})',app)
 }
 const {serverText,t}=ui('en',['en-GB']),german=ui('de',['de-DE']).serverText
 const role=goRead('internal/app/accounts.go').match(/"admin": "([^"]+)", "reader": "([^"]+)"/)
 const ruleAudit=goRead('internal/app/writer.go').match(/fmt\.Sprintf\("(Regel[^"]+)"/)
 if(!role||!ruleAudit||!/"Benutzer eingeladen: "\+p\.Name\+" \("/.test(goRead('internal/app/accounts.go'))||!/"Benutzer gelöscht: "\+p\.Name/.test(goRead('internal/app/accounts.go')))throw Error('audit texts changed in accounts.go/writer.go; update this check')
 for(const r of [role[1],role[2]])cases.push([`Benutzer eingeladen: anna (${r})`,t('Benutzer eingeladen: {0} ({1})','anna',t(r))])
 cases.push(['Benutzer gelöscht: anna',t('Benutzer gelöscht: {0}','anna')],[sprintf(goString(ruleAudit[1]),[3,'Link']),t('Regel #{0} „{1}“ angelegt (pausiert)',3,'Link')])
 // Entries stored before 1.0.3 use a decimal point.
 cases.push([sprintf('Noch %.1f GiB frei',['0.4']),sprintf(english.get('Noch %.1f GiB frei'),['0.4']),sprintf('Noch %.1f GiB frei',['0.4'],true)])
 for(const [de,en,deShown=de] of cases){
  serverCases++
  const shown=serverText(de)
  if(shown!==en||shown===de)problem('server',`stored ${show(de)} is shown as ${show(shown)}, expected ${show(en)}`)
  if(german(de)!==deShown)problem('server',`stored ${show(de)} is shown in German as ${show(german(de))}, expected ${show(deShown)}`)
 }
}catch(err){
 problem('server',`server texts could not be checked: ${err.message}`)
}

// ---------- Dictionary quality ----------
const marks=s=>(s.match(/\{\d+\}|\$\d/g)||[]).sort().join(' ')
for(const [key,value] of Object.entries(EN)){
 if(typeof value!=='string'||!value.trim()){problem('dictionary',`empty or non-string value for ${show(key)}`);continue}
 if(marks(key)!==marks(value))problem('dictionary',`placeholders differ: ${show(key)} → ${show(value)}`)
 if(key.match(/^\s*/)[0]!==value.match(/^\s*/)[0]||key.match(/\s*$/)[0]!==value.match(/\s*$/)[0])problem('dictionary',`leading/trailing spaces differ: ${show(key)} → ${show(value)}`)
}
try{
 const tokens=lex(i18nSource)
 const startIndex=tokens.findIndex((tok,k)=>tok.type==='name'&&tok.value==='EN'&&tokens[k+1]?.value==='='&&tokens[k+2]?.value==='{')
 if(startIndex<0)throw Error('const EN={…} not found')
 const seen=new Set()
 for(let k=startIndex+3,depth=1;k<tokens.length&&depth;k++){
  const tok=tokens[k]
  if(tok.type==='punct'&&tok.value==='{')depth++
  else if(tok.type==='punct'&&tok.value==='}')depth--
  else if(depth===1&&tok.type==='str'&&tokens[k+1]?.value===':'){
   if(seen.has(tok.value))problem('dictionary',`web/i18n.js line ${tok.line}: duplicate key ${show(tok.value)}`)
   seen.add(tok.value)
  }
 }
}catch(err){
 problem('dictionary',`web/i18n.js could not be scanned: ${err.message}`)
}
const used=new Set([...appKeys.keys(),...htmlTexts.keys(),...opsTitles])
const unused=Object.keys(EN).filter(key=>!used.has(key))
if(unused.length)warnings.push(`${unused.length} dictionary entries are not referenced statically: ${unused.map(show).join(', ')}`)

// ---------- Report ----------
for(const w of warnings)console.warn('warning: '+w)
console.log(`EN entries: ${Object.keys(EN).length} · app.js t() keys: ${appKeys.size} (+${dynamicCalls} dynamic calls) · index.html texts: ${htmlTexts.size} · server titles: ${opsTitles.length} · stored server texts: ${serverCases}`)
if(problems.length){
 for(const p of problems)console.error(p)
 console.error(`${problems.length} problem(s) found.`)
 process.exit(1)
}
console.log('OK: no missing translations, no German leftovers.')
