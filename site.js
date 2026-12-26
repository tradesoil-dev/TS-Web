// Shared by every page: phone menu, and the one safe way to send a form.
(function(){
  var b=document.getElementById('burger'),m=document.getElementById('menu');
  function set(open){m.hidden=!open;b.setAttribute('aria-expanded',open);b.firstElementChild.className='ti ti-'+(open?'x':'menu-2')}
  b.addEventListener('click',function(){set(m.hidden)});
  m.addEventListener('click',function(e){if(e.target.closest('a'))set(false)});
  document.addEventListener('keydown',function(e){if(e.key==='Escape'&&!m.hidden){set(false);b.focus()}});

  // Publishable key, safe in the browser. All checks happen on the server.
  var API='https://gsllwoyolnglbimjufjb.supabase.co/functions/v1',KEY='sb_publishable_JzRTclMqjmhFoG-lEjJUBA_V191MEuI';
  var token=null,pending=null;
  function getToken(){
    // The server rejects tokens older than an hour, so refresh well before that.
    if(token&&Date.now()-token.at<45*60*1000)return Promise.resolve(token);
    if(!pending)pending=fetch(API+'/form-token',{method:'POST',headers:{apikey:KEY}})
      .then(function(r){if(!r.ok)throw Error('token');return r.json()})
      .then(function(d){token={ts:d.ts,sig:d.sig,at:Date.now()};return token})
      .finally(function(){pending=null});
    return pending;
  }
  window.TS={
    prime:function(form){form.addEventListener('focusin',function(){getToken().catch(function(){})},{once:true})},
    // Resolves to '' on success, or to a message to show the visitor.
    send:async function(data){
      try{
        var t=await getToken(),wait=3500-(Date.now()-t.at);   // the server silently drops anything sent within 3 seconds
        if(wait>0)await new Promise(function(r){setTimeout(r,wait)});
        var res=await fetch(API+'/submit-rfq',{method:'POST',headers:{'Content-Type':'application/json',apikey:KEY},body:JSON.stringify(Object.assign({},data,{ts:t.ts,sig:t.sig}))});
        token=null;
        if(res.ok)return '';
        if(res.status===429)return 'Too many attempts. Please try again in a little while.';
      }catch(e){}
      return 'That did not send. Please try again, or email us at info@tradesoil.com.';
    }
  };
})();
