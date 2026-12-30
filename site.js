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
  function pause(ms){return new Promise(function(r){setTimeout(r,ms)})}
  function call(path,o){   // give up on a stuck connection after 25 seconds
    var c=new AbortController(),k=setTimeout(function(){c.abort()},25000);
    return fetch(API+path,Object.assign({signal:c.signal},o)).finally(function(){clearTimeout(k)});
  }
  function getToken(){
    // The server rejects tokens older than an hour, so refresh well before that.
    if(token&&Date.now()-token.at<45*60*1000)return Promise.resolve(token);
    if(!pending)pending=call('/form-token',{method:'POST',headers:{apikey:KEY}})
      .then(function(r){if(!r.ok)throw Error('token');return r.json()})
      .then(function(d){token={ts:d.ts,sig:d.sig,at:Date.now()};return token})
      .finally(function(){pending=null});
    return pending;
  }
  window.TS={
    prime:function(form){form.addEventListener('focusin',function(){getToken().catch(function(){})},{once:true})},
    // Resolves to '' on success, or to a message to show the visitor.
    // A dropped connection or an expired token is retried; a real refusal from the server is not.
    send:async function(data,path,onOk){
      for(var n=0;n<3;n++){
        if(n)await pause(1500*n);
        try{
          var t=await getToken(),wait=3500-(Date.now()-t.at);   // the server silently drops anything sent within 3 seconds
          if(wait>0)await pause(wait);
          var res=await call(path||'/submit-rfq',{method:'POST',headers:{'Content-Type':'application/json',apikey:KEY},body:JSON.stringify(Object.assign({},data,{ts:t.ts,sig:t.sig}))});
          token=null;
          if(res.ok){
            if(onOk)await onOk(res);
            return '';
          }
          if(res.status===429)return 'Too many attempts. Please try again in a little while.';
          if(res.status===422)return (await res.json()).error;   // something the visitor can correct
          var why=await res.text().catch(function(){return ''});
          if(res.status===400&&/reload/i.test(why))continue;
          return 'That did not send. Please try again, or email us at info@tradesoil.com.';
        }catch(e){}
      }
      return 'Your internet connection dropped, so this did not send. Your answers are still here, please try again.';
    }
  };
})();
