  var TK = "harness_token";
  function token(){ try { return localStorage.getItem(TK) || ""; } catch(e){ return ""; } }
  function setToken(v){ try { v ? localStorage.setItem(TK,v) : localStorage.removeItem(TK); } catch(e){} }
  function headers(){ var h={}; var t=token(); if(t) h["Authorization"]="Bearer "+t; return h; }
  var $=function(id){return document.getElementById(id);};
  function esc(s){ return String(s==null?"":s).replace(/[&<>"']/g,function(c){return ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c];}); }
  function fmtTime(ts){ try { return new Date(ts).toLocaleTimeString(); } catch(e){ return ""; } }
  function fmtDate(ts){ try { return new Date(ts).toLocaleString(); } catch(e){ return ""; } }
  function num(v){ return v==null?"—":v; }
  function int(v){ return v==null?0:(+v||0); }

  function fetchJSON(path){
    return fetch(path,{headers:headers()}).then(function(r){
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      if(!r.ok) throw new Error("http "+r.status);
      return r.json();
    });
  }

  // ---------- event bus ----------
  // The one activity stream publishes every event here; "*" hears them all.
  var handlers={};
  var bus={
    on:function(type,fn){ (handlers[type]=handlers[type]||[]).push(fn); },
    off:function(type,fn){ var l=handlers[type]; if(l){ var i=l.indexOf(fn); if(i>=0) l.splice(i,1); } },
    emit:function(ev){ [ev.type,"*"].forEach(function(t){ (handlers[t]||[]).slice().forEach(function(fn){ fn(ev); }); }); }
  };

  // ---------- client store ----------
  // Each read is fetched once and then served from memory, until an event
  // says it changed or the operator changes something. Reads of what moves
  // without telling us (connections, the audit chain, live counts, jobs) are
  // never cached.
  var VOLATILE=["/api/mcp-","/api/audit","/api/analytics","/api/jobs","/api/activity"];
  // Which cached reads an event makes stale, by its type. An event that
  // names its engagement drops only that engagement and the engagement
  // lists; one that does not drops them all.
  var STALE_ON=[
    [/^(vulnerability_recorded|finding_)/, ["/api/vulnerabilities"], true],
    [/^(engagement|objective|opsec|beacon_test|capture|discovery|osint|approval|scope_violation|tool_acl|tool_call)/, [], true],
    [/^roe_/, ["/api/intercept-rules"], true],
    [/^authorization_/, ["/api/authorizations"], true],
    // An agent's alert-destination request waits as a disabled target, which
    // its approval enables or its refusal removes.
    [/^approval_/, ["/api/approvals","/api/alerts"], true],
    [/^checkpoint_/, ["/api/checkpoints"], true],
    [/^(exploit|proof)_/, ["/api/exploits","/api/vulnerabilities"], true],
    [/^payload_/, ["/api/payloads"], false],
    [/^operator_(created|disabled|key_)/, ["/api/operators"], false],
    [/^retest_/, ["/api/retests"], true],
    [/^screenshot_/, [], true],
    [/^(cve_|discovery_sweep)/, ["/api/cve"], true],
    [/^ticket_/, ["/api/vulnerabilities"], false],
    [/^detection_/, ["/api/detections"], true],
    [/^capability_/, ["/api/capabilities"], false]
  ];
  var cache={};
  // A key is under a path if it is the path or continues it with / or ?.
  function under(key, path){ return key===path||key.indexOf(path+"/")===0||key.indexOf(path+"?")===0; }
  var store={
    get:function(path){
      if(VOLATILE.some(function(p){ return path.indexOf(p)===0; })) return fetchJSON(path);
      if(!cache[path]) cache[path]=fetchJSON(path).catch(function(e){ delete cache[path]; throw e; });
      return cache[path];
    },
    // invalidate drops every cached read under path ("" drops them all).
    invalidate:function(path){ Object.keys(cache).forEach(function(k){ if(!path||under(k,path)) delete cache[k]; }); },
    // invalidateList drops the list reads of a collection, not its members.
    invalidateList:function(path){ Object.keys(cache).forEach(function(k){ if(k===path||k.indexOf(path+"?")===0) delete cache[k]; }); }
  };
  // publish drops what an event made stale before anyone hears of it, so a
  // view that reads again on the event reads fresh.
  function publish(ev){
    STALE_ON.forEach(function(rule){
      if(!rule[0].test(ev.type||"")) return;
      rule[1].forEach(store.invalidate);
      if(!rule[2]) return;
      if(ev.engagement_id){ store.invalidateList("/api/engagements"); store.invalidate("/api/engagements/"+ev.engagement_id); }
      else store.invalidate("/api/engagements");
    });
    // A retest event names the retest engagement; its baseline's reads of it
    // are stale too.
    var base=/^retest_/.test(ev.type||"")&&ev.payload&&ev.payload.baseline_engagement_id;
    if(base) store.invalidate("/api/engagements/"+base);
    bus.emit(ev);
  }

  // ---------- view lifecycle ----------
  // The router mounts one view at a time. What a view reads or subscribes to
  // through its mount belongs to it: a response that arrives after it has
  // unmounted is dropped rather than written into the view that replaced it,
  // and its subscriptions end with it. What it opens itself, such as a
  // stream, it closes in a function given to leave, run as it unmounts.
  var mounted=null;
  function mount(){
    if(mounted) mounted.unmount();
    var alive=true, subs=[], leaving=[];
    var never=function(){ return new Promise(function(){}); };
    mounted={
      get:function(path){ return store.get(path).then(function(d){ return alive?d:never(); }, function(e){ return alive?Promise.reject(e):never(); }); },
      on:function(type,fn){ var w=function(ev){ if(alive) fn(ev); }; bus.on(type,w); subs.push([type,w]); },
      leave:function(fn){ if(alive) leaving.push(fn); else fn(); },
      alive:function(){ return alive; },
      unmount:function(){ alive=false; subs.forEach(function(s){ bus.off(s[0],s[1]); }); leaving.forEach(function(fn){ fn(); }); }
    };
    return mounted;
  }
  // current is the mounted view. A view takes it once, as it starts, and
  // subscribes through it; api reads through it, so a result is dropped once
  // the operator has moved on.
  function current(){ return mounted||mount(); }
  function api(path){ return current().get(path); }

  // keyedRows brings a container's rows in line with items, by key: a row
  // whose item is unchanged stays, a changed one is replaced, a new one is
  // inserted where it belongs, and one whose item is gone is removed. Nothing
  // else is rebuilt, so what the operator opened stays open. Anything in the
  // container without a key (an empty-state line) goes.
  var rowHTML=new WeakMap();
  function keyedRows(container, items, keyOf, html){
    var have={};
    Array.prototype.slice.call(container.children).forEach(function(el){
      var k=el.getAttribute("data-key"); if(k!=null) have[k]=el; else container.removeChild(el);
    });
    var keep={}, prev=null;
    items.forEach(function(it){
      var k=String(keyOf(it)), h=html(it), el=have[k];
      if(!el||rowHTML.get(el)!==h){
        var t=document.createElement("template"); t.innerHTML=h.trim();
        var fresh=t.content.firstElementChild; fresh.setAttribute("data-key",k); rowHTML.set(fresh,h);
        if(el) container.replaceChild(fresh,el);
        el=fresh;
      }
      var want=prev?prev.nextElementSibling:container.firstElementChild;
      if(want!==el) container.insertBefore(el,want);
      keep[k]=1; prev=el;
    });
    Object.keys(have).forEach(function(k){ if(!keep[k]&&have[k].parentNode===container) container.removeChild(have[k]); });
  }
  // probe POSTs a question that changes nothing, such as whether a draft
  // scope fits the authorization, so unlike send it leaves the store alone.
  function probe(path, body){
    return fetch(path,{ method:"POST", headers:Object.assign({ "Content-Type":"application/json" }, headers()), body:JSON.stringify(body) }).then(function(r){
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      return r.json().catch(function(){ return {}; }).then(function(j){ if(!r.ok) throw new Error(j.error||("http "+r.status)); return j; });
    });
  }
  // send is the mutating twin of api() — POST/PUT/DELETE with a JSON body.
  // Whatever it changes, the next read of anything fetches it fresh.
  function send(method, path, body){
    var opts={ method:method, headers:Object.assign({}, headers()) };
    if(body!==undefined){ opts.headers["Content-Type"]="application/json"; opts.body=JSON.stringify(body); }
    return fetch(path,opts).then(function(r){
      store.invalidate("");
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      return r.text().then(function(t){
        var j={}; try{ j=t?JSON.parse(t):{}; }catch(e){}
        if(!r.ok) throw new Error(j.error||("http "+r.status));
        return j;
      });
    });
  }

  // sendForm is send() for multipart uploads; errors carry the HTTP status and body.
  function sendForm(path, form){
    return fetch(path,{ method:"POST", headers:headers(), body:form }).then(function(r){
      store.invalidate("");
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      return r.text().then(function(t){
        var j={}; try{ j=t?JSON.parse(t):{}; }catch(e){}
        if(!r.ok){ var err=new Error(j.error||("http "+r.status)); err.status=r.status; throw err; }
        return j;
      });
    });
  }
  // download saves a bearer-gated file without rendering it on this origin,
  // fetched with method (GET unless given), and resolves with the response's
  // headers. Errors carry the server's message and the HTTP status.
  function download(path, fallback, method){
    return fetch(path,{method:method||"GET", headers:headers()}).then(function(r){
      if(r.status===401){ showModal(true); throw new Error("unauthorized"); }
      if(!r.ok) return r.json().catch(function(){ return {}; }).then(function(j){ var err=new Error(j.error||("http "+r.status)); err.status=r.status; throw err; });
      var m=/filename\*?=(?:utf-8'')?"?([^";]+)"?/i.exec(r.headers.get("Content-Disposition")||"");
      var name=fallback; if(m){ try{ name=decodeURIComponent(m[1]); }catch(e){ name=m[1]; } }
      return r.blob().then(function(b){
        var u=URL.createObjectURL(b), a=document.createElement("a");
        a.href=u; a.download=name; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function(){ URL.revokeObjectURL(u); }, 1000);
        return r.headers;
      });
    });
  }

