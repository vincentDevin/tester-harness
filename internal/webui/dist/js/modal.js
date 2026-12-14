  // ---------- token modal ----------
  function showModal(s){ $("modal").className="modal"+(s?" show":""); if(s) $("tokenInput").focus(); }
  $("tokenBtn").onclick=function(){ $("tokenInput").value=token(); showModal(true); };
  $("tokenCancel").onclick=function(){ showModal(false); };
  $("tokenSave").onclick=function(){ setToken($("tokenInput").value.trim()); showModal(false); streaming=false; activity=[]; stream(); router(); };
  $("tokenInput").onkeydown=function(e){ if(e.key==="Enter") $("tokenSave").click(); if(e.key==="Escape") showModal(false); };
  $("refreshBtn").onclick=router;

