  // ---------- operator keys held in this browser ----------
  // An operator's signing key can live in the browser: an Ed25519 pair made by
  // WebCrypto with a non-extractable private half, kept in IndexedDB. Script
  // on this page can use it while the page is open but cannot read it out.
  // Nothing is composed here: the server prepares a statement, the key signs
  // the DSSE pre-authentication encoding of exactly those bytes, and the
  // envelope carries them back unchanged.
  var KEY_DB = "harness-operator-keys", KEY_STORE = "keys";
  function b64(buf){ var b=new Uint8Array(buf), s=""; for(var i=0;i<b.length;i++) s+=String.fromCharCode(b[i]); return btoa(s); }
  function unb64(s){ var bin=atob(s), out=new Uint8Array(bin.length); for(var i=0;i<bin.length;i++) out[i]=bin.charCodeAt(i); return out; }
  function hex(buf){ return Array.prototype.map.call(new Uint8Array(buf),function(x){ return ("0"+x.toString(16)).slice(-2); }).join(""); }
  function shortKey(id){ return String(id||"").slice(0,12)+"…"; }

  function keyStore(mode, fn){
    return new Promise(function(ok, no){
      var open=indexedDB.open(KEY_DB, 1);
      open.onupgradeneeded=function(){ open.result.createObjectStore(KEY_STORE, { keyPath:"key_id" }); };
      open.onerror=function(){ no(open.error); };
      open.onsuccess=function(){
        var tx=open.result.transaction(KEY_STORE, mode), req=fn(tx.objectStore(KEY_STORE));
        tx.oncomplete=function(){ open.result.close(); ok(req.result); };
        tx.onerror=function(){ open.result.close(); no(tx.error); };
      };
    });
  }
  // browserKeys lists the keys held here: { key_id, operator, created_at, privateKey }.
  function browserKeys(){ return keyStore("readonly", function(s){ return s.getAll(); }); }
  function forgetBrowserKey(keyID){ return keyStore("readwrite", function(s){ return s.delete(keyID); }); }

  // ed25519Ready resolves whether this browser can make an Ed25519 key. No
  // signature algorithm is ever emulated in page script.
  var ed25519Probe=null;
  function ed25519Ready(){
    if(!ed25519Probe) ed25519Probe = (window.isSecureContext && window.crypto && crypto.subtle && window.indexedDB)
      ? crypto.subtle.generateKey({ name:"Ed25519" }, false, ["sign"]).then(function(){ return true; }, function(){ return false; })
      : Promise.resolve(false);
    return ed25519Probe;
  }

  // newBrowserKey makes a key pair and returns it with its public key (base64)
  // and key id (hex SHA-256 of the public key, as the server computes it).
  function newBrowserKey(){
    return crypto.subtle.generateKey({ name:"Ed25519" }, false, ["sign"]).then(function(pair){
      return crypto.subtle.exportKey("raw", pair.publicKey).then(function(raw){
        return crypto.subtle.digest("SHA-256", raw).then(function(sum){
          return { privateKey:pair.privateKey, publicKey:b64(raw), keyID:hex(sum) };
        });
      });
    });
  }
  function keepBrowserKey(k, operator){
    return keyStore("readwrite", function(s){
      return s.put({ key_id:k.keyID, operator:operator, created_at:new Date().toISOString(), privateKey:k.privateKey });
    });
  }

  // pae is DSSE's pre-authentication encoding: the bytes that are signed.
  function pae(type, payload){
    var head=new TextEncoder().encode("DSSEv1 "+new TextEncoder().encode(type).length+" "+type+" "+payload.length+" ");
    var out=new Uint8Array(head.length+payload.length); out.set(head); out.set(payload, head.length);
    return out;
  }
  // signPrepared signs a prepare response ({ statement, payload_type }) and
  // returns the DSSE envelope to submit.
  function signPrepared(prep, keyID, privateKey){
    return crypto.subtle.sign({ name:"Ed25519" }, privateKey, pae(prep.payload_type, unb64(prep.statement))).then(function(sig){
      return { payloadType:prep.payload_type, payload:prep.statement, signatures:[{ keyid:keyID, sig:b64(sig) }] };
    });
  }

  // enrolBrowserKey makes a key here, has the server prepare its proof of
  // possession for the operator, signs it, enrols the key, and keeps it here
  // only once the server has accepted it.
  function enrolBrowserKey(op, label){
    var base="/api/operators/"+encodeURIComponent(op.id)+"/keys";
    return newBrowserKey().then(function(k){
      return send("POST", base+"/prepare", { public_key:k.publicKey }).then(function(prep){
        if(prep.key_id!==k.keyID) throw new Error("the server named a different key");
        return signPrepared(prep, k.keyID, k.privateKey);
      }).then(function(proof){
        return send("POST", base, { alg:"ed25519", public_key:k.publicKey, label:label, proof:proof });
      }).then(function(key){ return keepBrowserKey(k, op.handle).then(function(){ return key; }); });
    });
  }

  // assuranceHTML states how a sign-off was made: signed with an enrolled key,
  // or attested by a typed name with no signature.
  function assuranceHTML(v){
    return v.assurance==="signed"
      ? '<span class="chip enabled">signed</span> <span class="t-dim mono" title="'+esc(v.key_id||"")+'">key '+esc(shortKey(v.key_id))+'</span>'
      : '<span class="chip planned">attested</span> <span class="t-faint">typed name, no signature</span>';
  }

  // signForm is the one sign-off form: sign with a key held here, sign with
  // harness-signoff and paste the envelope, or attest by name.
  function signForm(kind, label, placeholder){
    return '<div class="form" data-sign="'+esc(kind)+'">'+
        '<select class="f" data-sign-how></select>'+
        '<input class="f" data-sign-att placeholder="'+esc(placeholder||"attestation, e.g. reviewed against the client authorization")+'" style="width:340px"/>'+
        '<input class="f" data-sign-by placeholder="your name" style="width:150px" hidden/>'+
        '<input class="f" data-sign-op placeholder="operator" style="width:120px" hidden/>'+
        '<input class="f mono" data-sign-key placeholder="key id" style="width:200px" hidden/>'+
        '<button class="btn go" data-sign-go>'+esc(label)+'</button></div>'+
      '<div class="form" data-sign-paste="'+esc(kind)+'" style="flex-direction:column; align-items:stretch" hidden>'+
        '<div class="hint">Save this as prep.json, run <span class="mono">harness-signoff sign -key &lt;your key&gt; -in prep.json</span> and paste the envelope it prints.</div>'+
        '<textarea class="f mono" data-sign-prep rows="4" readonly></textarea>'+
        '<textarea class="f mono" data-sign-env rows="4" placeholder="envelope from harness-signoff sign"></textarea>'+
        '<div><button class="btn go" data-sign-submit>Submit envelope</button></div></div>';
  }

  // wireSignForm binds a signForm. o: prepare and submit URLs; check() runs
  // before anything is sent; confirm (text, or a func returning it) is asked
  // before a sign-off is submitted; done(result) runs on success;
  // body(operator, keyID, text) (a value or a promise) and attest(name, text)
  // shape the requests when the defaults do not fit; post(body) submits when a
  // plain JSON POST does not; optional lets the text field stay empty;
  // signedOnly leaves out the typed-name path; failTitle heads a refusal.
  function wireSignForm(kind, o){
    var box=document.querySelector('[data-sign="'+kind+'"]'), paste=document.querySelector('[data-sign-paste="'+kind+'"]');
    if(!box) return;
    box.setAttribute("data-wired","");
    function q(sel, root){ return (root||box).querySelector(sel); }
    function ask(){ return typeof o.confirm==="function"?o.confirm():o.confirm; }
    var how=q("[data-sign-how]"), go=q("[data-sign-go]"), keys={};
    function show(){
      var v=how.value;
      q("[data-sign-by]").hidden=v!=="attest";
      q("[data-sign-op]").hidden=q("[data-sign-key]").hidden=v!=="paste";
      if(v!=="paste") paste.hidden=true;
    }
    Promise.all([browserKeys().catch(function(){ return []; }), ed25519Ready()]).then(function(r){
      how.innerHTML=(r[1]?r[0]:[]).map(function(k){
        keys[k.key_id]=k;
        return '<option value="key:'+esc(k.key_id)+'">'+esc(k.operator)+' · key '+esc(shortKey(k.key_id))+' (this browser)</option>';
      }).join("")+'<option value="paste">an envelope from harness-signoff</option>'+
        (o.signedOnly?'':'<option value="attest">attest by name (no signature)</option>');
      show();
    });
    how.onchange=show;
    function prepare(op, kid, att){
      return Promise.resolve(o.body?o.body(op, kid, att):{ operator:op, key_id:kid, attestation:att })
        .then(function(b){ return send("POST", o.prepare, b); });
    }
    function post(b){ return o.post?o.post(b):send("POST", o.submit, b); }
    function failed(err){ if(err&&err.cancelled) return; toast(o.failTitle||"Not signed", err.message||String(err), "crit"); }
    function finish(p){ go.disabled=true; p.then(function(res){ go.disabled=false; if(res) o.done(res); }, function(err){ go.disabled=false; failed(err); }); }
    go.onclick=function(){
      var v=how.value, att=q("[data-sign-att]").value.trim();
      if(!att && !o.optional){ toast("Missing attestation","say what you checked before signing","med"); return; }
      if(!o.check()) return;
      if(v.indexOf("key:")===0){
        var k=keys[v.slice(4)];
        finish(prepare(k.operator, k.key_id, att).then(function(prep){
          if(!confirm(ask()+"\n\nSigning with "+k.operator+"'s key "+shortKey(k.key_id)+":\n"+(prep.summary||""))) throw { cancelled:true };
          return signPrepared(prep, k.key_id, k.privateKey);
        }).then(function(env){ return post({ envelope:env }); }));
      } else if(v==="paste"){
        var op=q("[data-sign-op]").value.trim(), kid=q("[data-sign-key]").value.trim();
        if(!op||!kid){ toast("Missing fields","the operator and the key id that will sign","med"); return; }
        finish(prepare(op, kid, att).then(function(prep){
          q("[data-sign-prep]", paste).value=JSON.stringify(prep); paste.hidden=false; return null;
        }));
      } else {
        var by=q("[data-sign-by]").value.trim();
        if(!by){ toast("Missing name","who is attesting","med"); return; }
        if(!confirm(ask()+"\n\nAttested by "+by+", with no signature.")) return;
        finish(post(o.attest?o.attest(by, att):{ signed_by:by, attestation:att }));
      }
    };
    q("[data-sign-submit]", paste).onclick=function(){
      var env; try { env=JSON.parse(q("[data-sign-env]", paste).value); } catch(e){ toast("Not JSON","paste the envelope harness-signoff printed","med"); return; }
      if(!confirm(ask())) return;
      post({ envelope:env }).then(o.done, failed);
    };
  }
