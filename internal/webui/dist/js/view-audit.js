  // ---------- Audit (honest hash-chain integrity) ----------
  function viewAudit(){
    setCrumb("<b>Audit</b>"); loading();
    api("/api/audit/verify").then(function(v){
      var broken = !!v.break;
      var checked = int(v.checked), unsealed = int(v.unsealed);
      // VerifyChain reports intact=true even when 0 rows are sealed, so decide
      // the operator-facing verdict from what was actually checked.
      var kind, title, exp;
      if(broken){
        kind="bad"; title="Chain broken";
        exp="A sealed row no longer matches its hash — the audit log was altered or truncated after sealing. Details below.";
      } else if(checked>0){
        kind="ok"; title="Verified — "+checked+" rows intact";
        exp="Every sealed row's hash matches the one before it, so the audit log has not been altered since it was sealed."+(unsealed>0?" "+unsealed+" newer row(s) are not sealed yet.":"");
      } else if(unsealed>0){
        kind="wait"; title="Awaiting seal";
        exp=unsealed+" activity row(s) are recorded but none are sealed yet, so there is nothing to verify. The hash-chain sealing job has not run — until it does, tamper-evidence is not in effect.";
      } else {
        kind="wait"; title="No activity to verify";
        exp="The audit log is empty. Once the harness records activity and seals it, its integrity is verified here.";
      }
      var seals = {
        ok:'<svg viewBox="0 0 24 24" fill="none" stroke="var(--ok)" stroke-width="2"><path d="M12 2l8 3.4V12c0 4.6-3.3 7.8-8 9.5C7.3 19.8 4 16.6 4 12V5.4L12 2z"/><path d="M8.5 12l2.5 2.5L15.8 9"/></svg>',
        wait:'<svg viewBox="0 0 24 24" fill="none" stroke="var(--warn)" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
        bad:'<svg viewBox="0 0 24 24" fill="none" stroke="var(--danger)" stroke-width="2"><path d="M12 2l8 3.4V12c0 4.6-3.3 7.8-8 9.5C7.3 19.8 4 16.6 4 12V5.4L12 2z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/></svg>'
      };
      var diff = broken ? '<div class="diff"><div class="dh">Break at row #'+esc(v.break.row_id)+' — '+esc(v.break.reason)+'</div><div class="kv"><div class="k">Expected hash</div><div class="v mono" style="word-break:break-all">'+esc(v.break.expected||"—")+'</div><div class="k">Found hash</div><div class="v mono" style="word-break:break-all">'+esc(v.break.actual||"—")+'</div></div></div>' : '';
      view().innerHTML=panel('Activity hash-chain','<span class="chip '+(kind==="ok"?"ok":kind==="bad"?"broken":"planned")+'">'+(kind==="ok"?"verified":kind==="bad"?"broken":"awaiting seal")+'</span>',
        '<div class="verdict '+kind+'"><div class="seal">'+seals[kind]+'</div><div><div class="ttl">'+esc(title)+'</div><div class="exp">'+esc(exp)+'</div></div></div>'+
        diff+
        '<div class="kv">'+
        '<div class="k">Rows sealed &amp; checked</div><div class="v mono">'+checked+'</div>'+
        '<div class="k">Rows awaiting seal</div><div class="v mono"'+(unsealed>0?' style="color:var(--warn)"':'')+'>'+unsealed+'</div>'+
        (v.first_row_id?'<div class="k">First sealed row</div><div class="v mono">#'+esc(v.first_row_id)+'</div>':'')+
        (v.last_row_id?'<div class="k">Last sealed row</div><div class="v mono">#'+esc(v.last_row_id)+'</div>':'')+
        (v.head_hash?'<div class="k">Head hash</div><div class="v mono" style="word-break:break-all">'+esc(v.head_hash)+'</div>':'')+
        (v.prefix_truncated?'<div class="k">Prefix</div><div class="v" style="color:var(--warn)">truncated — the earliest rows were pruned before this point</div>':'')+
        '</div>')+signoffsPanel(v.signoffs);
    }).catch(fail);
  }

  // signoffsPanel reports re-checking every stored sign-off: its statement,
  // signature, the key's state when it signed, what it approved, and its
  // anchor in the chain above.
  function signoffsPanel(sv){
    if(!sv) return panel('Operator sign-offs','<span class="chip planned">unavailable</span>','<div class="empty">Sign-off verification needs Postgres.</div>');
    var checked=int(sv.checked), bad=sv.invalid||[];
    if(!checked) return panel('Operator sign-offs','<span class="chip planned">none</span>',
      '<div class="empty">No sign-offs are recorded. Sign-offs made with an operator key are verified here. Attested sign-offs carry no signature, so they have nothing to verify.</div>');
    var body=sv.valid
      ? '<div class="verdict ok"><div><div class="ttl">'+checked+' sign-off'+(checked===1?'':'s')+' verified</div><div class="exp">Each signature matches its statement and an enrolled key that was valid when it signed. Each statement matches what it approved, and its anchor matches the chain.</div></div></div>'
      : '<div class="verdict bad"><div><div class="ttl">'+bad.length+' of '+checked+' sign-offs failed verification</div><div class="exp">A failed sign-off does not prove what it claims. Check which parts failed below.</div></div></div>'+
        '<table><thead><tr><th>Sign-off</th><th>Kind</th><th>Failed checks</th></tr></thead><tbody>'+
        bad.map(function(b){ return '<tr><td class="mono">#'+esc(b.id)+'</td><td>'+esc(b.kind)+'</td><td class="mono">'+esc((b.failed||[]).join(", "))+'</td></tr>'; }).join("")+'</tbody></table>';
    return panel('Operator sign-offs','<span class="chip '+(sv.valid?'ok':'broken')+'">'+(sv.valid?'signed · verified':'failed')+'</span>', body);
  }

