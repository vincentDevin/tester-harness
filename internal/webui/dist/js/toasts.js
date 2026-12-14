  // ---------- toasts ----------
  function toast(title, msg, sev){
    var c=$("toasts"); if(!c) return;
    var el=document.createElement("div"); el.className="toast "+(sev||"info");
    el.innerHTML='<div class="tt">'+esc(title)+'</div>'+esc(msg||"");
    c.appendChild(el);
    setTimeout(function(){ el.style.transition="opacity .3s"; el.style.opacity="0"; setTimeout(function(){ if(el.parentNode) el.parentNode.removeChild(el); },300); }, 6500);
    while(c.children.length>5) c.removeChild(c.firstChild);
  }

