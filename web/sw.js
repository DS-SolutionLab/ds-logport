'use strict'

const CACHE='logport-app-shell-v3'
const APP_SHELL=[
 '/',
 '/192.png',
 '/512.png',
 '/app.css',
 '/app.js',
 '/brand.svg',
 '/i18n.js',
 '/inter.woff2',
 '/manifest.webmanifest'
]

self.addEventListener('install',event=>{
 event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(APP_SHELL)).then(()=>self.skipWaiting()))
})

self.addEventListener('activate',event=>{
 event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key!==CACHE&&key.startsWith('logport-app-shell-')).map(key=>caches.delete(key)))).then(()=>self.clients.claim()))
})

self.addEventListener('fetch',event=>{
 const request=event.request
 const url=new URL(request.url)
 if(request.method!=='GET'||url.origin!==self.location.origin||url.pathname.startsWith('/api/')||url.pathname==='/mcp')return
 if(request.mode==='navigate'){
  event.respondWith((async()=>{
   try{
    const response=await fetch(request)
    if(response.ok)await (await caches.open(CACHE)).put('/',response.clone())
    return response
   }catch{
    return caches.match('/')
   }
  })())
  return
 }
 if(APP_SHELL.includes(url.pathname)){
  event.respondWith((async()=>{
   try{
    const response=await fetch(request)
    if(response.ok)await (await caches.open(CACHE)).put(request,response.clone())
    return response
   }catch{
    return caches.match(request)
   }
  })())
 }
})
