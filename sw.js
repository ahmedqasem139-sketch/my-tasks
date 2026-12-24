self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('push',e=>{
  let d={};try{d=e.data.json()}catch{}
  e.waitUntil(self.registration.showNotification(d.title||'إدارة المهام',{body:d.body||'',tag:d.tag,lang:'ar',dir:'rtl',icon:'icon-192.png',badge:'icon-192.png'}));
});
self.addEventListener('notificationclick',e=>{
  e.notification.close();
  e.waitUntil((async()=>{
    const l=await self.clients.matchAll({type:'window',includeUncontrolled:true}),c=l.find(x=>x.url.startsWith(self.registration.scope));
    return c?c.focus():self.clients.openWindow('./');
  })());
});
