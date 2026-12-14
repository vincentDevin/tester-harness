  // ---------- router ----------
  function setCrumb(h){ $("crumb").innerHTML=h; }
  function setActive(route){ Array.prototype.forEach.call(document.querySelectorAll(".nav"),function(n){ n.classList.toggle("active", n.getAttribute("data-route")===route); }); }
  window.go=function(path){ location.hash="#"+path; };
  // Navigation targets travel in data-go (HTML-escaped) rather than inline
  // onclick JS, so data never lands in a script context.
  document.addEventListener("click",function(ev){
    var el=ev.target&&ev.target.closest?ev.target.closest("[data-go]"):null;
    if(el){ ev.preventDefault(); window.go(el.getAttribute("data-go")); }
  });
  function router(){
    mount();
    var h=(location.hash||"#/").replace(/^#/,""); var parts=h.split("/").filter(Boolean);
    var base="/"+(parts[0]||"");
    setActive(parts[0]?base:"/");
    window.scrollTo(0,0);
    if(!parts[0]) return viewDashboard();
    switch(parts[0]){
      case "engagements": return parts[1]?viewEngagement(parts[1]):viewEngagements();
      case "authorizations": return viewAuthorizations();
      case "inbox": return viewInbox();
      case "findings": return parts[1]?viewFinding(parts[1]):viewFindings();
      case "payloads": return parts[1]?viewPayload(parts[1]):viewPayloads();
      case "exploits":
        if(parts[1]==="attempt") return viewAttempt(parts[2]);
        if(parts[1]==="poc") return viewExploitEntry(decodeURIComponent(parts.slice(2).join("/")));
        return viewExploits();
      case "report": return viewReport(parts[1]);
      case "connections": return viewConnections();
      case "clients": return viewClients();
      case "operators": return viewOperators();
      case "alerts": return viewAlerts();
      case "rules": return viewRules();
      case "activity": return viewActivity();
      case "coverage": return viewCoverage(parts[1]);
      case "detection": return viewDetection(parts[1], parts[2]);
      case "jobs": return viewJobs(parts[1]);
      case "benchmarks": return parts[1]?viewBenchmark(parts[1]):viewBenchmarks();
      case "lessons": return viewLessons();
      case "pocs": return parts[1]?viewPoc(parts[1]):viewPocs();
      case "audit": return viewAudit();
      case "accountability": return viewAccountability();
      default: return viewDashboard();
    }
  }
  Array.prototype.forEach.call(document.querySelectorAll(".nav"),function(n){ var rt=n.getAttribute("data-route"); if(rt) n.onclick=function(){ go(rt); }; });
  window.addEventListener("hashchange", router);

