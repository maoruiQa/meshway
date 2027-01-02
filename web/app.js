const tokenKey = "meshway-session";
let token = sessionStorage.getItem(tokenKey) || "";
let me = null;
let regMode = "closed";
const byId = (id) => document.getElementById(id);
const escapeHTML = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const post = (body) => ({method:"POST",body:JSON.stringify(body)});
async function api(path, options = {}) {
  const headers = {"Content-Type":"application/json",...(options.headers||{})};
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch("/api/v1" + path,{...options,headers,redirect:"error"});
  const v = await r.json().catch(() => ({}));
  if (r.status === 401 && token) {
    token="";sessionStorage.removeItem(tokenKey);me=null;
    byId("identity").textContent="";byId("logout").hidden=true;
    show("login-view");byId("login-form").hidden=false;byId("register-form").hidden=true;
    byId("login-error").textContent="登录已失效，请重新登录";
    const reg=await fetch("/api/v1/registration").then(x=>x.json()).catch(()=>({mode:"closed"}));
    regMode=reg.mode;byId("show-register").hidden=regMode==="closed";byId("invite-field").hidden=regMode!=="invite";
  }
  if (!r.ok) throw new Error(v.error || "请求失败 (" + r.status + ")");
  return v;
}
function show(id) { for (const v of ["login-view","password-view","app-view"]) byId(v).hidden = v !== id; }
function notice(text, error=false) { byId("notice").textContent=text; byId("notice").className=error?"error":"muted"; }
function openRegister() {
  byId("login-form").hidden=true;byId("register-form").hidden=false;byId("show-register").hidden=true;byId("login-error").textContent="";
  if(location.hash.startsWith("#invite=")){const raw=location.hash.slice(8);try{byId("register-form").elements.invite.value=decodeURIComponent(raw);}catch{byId("register-form").elements.invite.value=raw;}history.replaceState(null,"",location.pathname);}
}
async function start() {
  if (!token) { show("login-view"); byId("login-form").hidden=false; byId("register-form").hidden=true; byId("logout").hidden=true; const r=await api("/registration").catch(()=>({mode:"closed"})); regMode=r.mode; byId("show-register").hidden=regMode==="closed"; byId("invite-field").hidden=regMode!=="invite"; if(regMode!=="closed"&&location.hash.startsWith("#invite="))openRegister(); return; }
  try { me=await api("/me"); } catch { token="";sessionStorage.removeItem(tokenKey);me=null;await start();return; }
  byId("identity").textContent=me.name;byId("logout").hidden=false;
  if(me.must_change_password){byId("password-form").reset();byId("password-error").textContent="";byId("cancel-password").hidden=true;show("password-view");return;}
  show("app-view");byId("admin").hidden=!me.admin;await refresh();
}
function table(headers,rows,empty="暂无记录"){return `<table><thead><tr>${headers.map(x=>`<th>${x}</th>`).join("")}</tr></thead><tbody>${rows||`<tr><td colspan="${headers.length}" class="muted">${empty}</td></tr>`}</tbody></table>`;}
async function refresh(){
 notice("");
 const nodes=await api("/nodes");const byNode=Object.fromEntries(nodes.map(n=>[n.id,n]));
 byId("nodes").innerHTML=table(["设备","类型","状态","出口权限","操作"],nodes.map(n=>{
  const own=me.admin||n.user_id===me.id;
  const note=n.role==="exit"&&me.admin?`<input aria-label="${escapeHTML(n.name)} 的出口备注" data-note="${n.id}" value="${escapeHTML(n.note)}" maxlength="160" placeholder="出口显示名"> `:"";
  const shown=n.role==="exit"&&n.note&&!me.admin?`<span class="muted">${escapeHTML(n.note)}</span> `:"";
  const approve=me.admin&&n.role==="exit"&&!n.approved?`<button data-approve="${n.id}">批准</button> `:"";
  const save=n.role==="exit"&&me.admin?`<button data-save-note="${n.id}">保存备注</button> `:"";
  const revoke=own?`<button data-revoke="${n.id}">撤销</button>`:(shown?"":`<span class="muted">-</span>`);
  return `<tr class="${n.online?"online":""}"><td><span class="state"></span>${escapeHTML(n.name)}</td><td>${n.role==="exit"?"出口":"客户端"}</td><td>${n.online?"在线":"离线"}</td><td>${n.role==="exit"?(n.approved?"已批准":"待批准"):"-"}</td><td>${note}${shown}${approve}${save}${revoke}</td></tr>`;
 }).join(""));
 if(me.admin)await adminRefresh(byNode);
}
function limitsFields(v={}) {return `<label>并发数<input type="number" min="0" max="16000" name="online" value="${v.online||0}"></label><label>上行 KB/s<input type="number" min="0" max="100000000" name="up_kbps" value="${v.up_kbps||0}"></label><label>下行 KB/s<input type="number" min="0" max="100000000" name="down_kbps" value="${v.down_kbps||0}"></label>`;}
function formValues(form){return Object.fromEntries(new FormData(form));}
function meter(n){return `${n.transport||"-"} · ↑${Math.round((n.upload_bytes||0)/1024)} KB / ↓${Math.round((n.download_bytes||0)/1024)} KB`;}
async function adminRefresh(byNode={}){
 const d=await api("/admin");byId("mode").elements.mode.value=d.mode;byId("exit-approval").elements.require_approval.checked=d.require_exit_approval!==false;
 const groups=Object.entries(d.groups||{});byId("groups").innerHTML=table(["分组","并发","上行 KB/s","下行 KB/s"],groups.map(([n,v])=>`<tr><td>${escapeHTML(n)}</td><td>${v.online||"不限"}</td><td>${v.up_kbps||"不限"}</td><td>${v.down_kbps||"不限"}</td></tr>`).join(""));
 const users=d.users||[];const normal=users.filter(u=>!u.admin);byId("users").innerHTML=table(["用户","状态","分组","单独限额","操作"],users.map(u=>`<tr><td>${escapeHTML(u.name)}${u.admin?" · 管理员":""}</td><td>${u.disabled?"停用":"正常"}</td><td>${escapeHTML(u.group||"default")}</td><td>${u.override?"已设置":"继承"}</td><td>${!u.admin?`<button data-user="${escapeHTML(u.name)}" data-action="${u.disabled?"enable":"disable"}">${u.disabled?"启用":"停用"}</button> <button data-user="${escapeHTML(u.name)}" data-action="delete">删除</button>`:"不可停用"}</td></tr>`).join(""));
 const sel=byId("assign").elements.name, rsel=byId("reset-name"), gs=byId("assign").elements.group;
 const prevSel=sel.value, prevReset=rsel.value, prevGroup=gs.value;
 sel.innerHTML=normal.map(u=>`<option>${escapeHTML(u.name)}</option>`).join("");
 rsel.innerHTML=normal.map(u=>`<option>${escapeHTML(u.name)}</option>`).join("");
 gs.innerHTML=groups.map(([n])=>`<option>${escapeHTML(n)}</option>`).join("");
 if([...sel.options].some(o=>o.value===prevSel))sel.value=prevSel;
 if([...rsel.options].some(o=>o.value===prevReset))rsel.value=prevReset;
 if([...gs.options].some(o=>o.value===prevGroup))gs.value=prevGroup;
 const inv=d.invites||[];byId("invites").innerHTML=table(["邀请码 ID","使用","到期","状态","操作"],inv.map(i=>{const expired=!!i.expires_at&&i.expires_at*1000<=Date.now();const usedUp=!!i.max&&i.used>=i.max;const inactive=i.revoked||expired||usedUp;return `<tr><td>${escapeHTML(i.id)}</td><td>${i.used}/${i.max||"不限"}</td><td>${i.expires_at?new Date(i.expires_at*1000).toLocaleString():"不限"}</td><td>${i.revoked?"已撤销":expired?"已过期":usedUp?"已用完":"有效"}</td><td>${inactive?"-":`<button data-invite="${escapeHTML(i.id)}">撤销</button>`}</td></tr>`;}).join(""));
 const sessions=Object.entries(d.sessions||{});byId("sessions").innerHTML=table(["客户端","出口","中继","流量","连接时间"],sessions.map(([id,x])=>`<tr><td>${escapeHTML(byNode[id]?.name||id)}</td><td>${escapeHTML(byNode[x.exit]?.name||x.exit)}</td><td>${escapeHTML(x.stats?.transport||"等待")}</td><td>${escapeHTML(meter(x.stats||{}))}</td><td>${new Date(x.started).toLocaleString()}</td></tr>`).join(""));
}
async function downloadExitScript(){const platform=byId("exit-platform").value;try{const r=await fetch("/api/v1/exit-script",{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+token},body:JSON.stringify({server_url:location.origin,platform}),redirect:"error"});if(!r.ok)throw new Error((await r.json().catch(()=>({}))).error||"脚本生成失败");const url=URL.createObjectURL(await r.blob());const a=document.createElement("a");a.href=url;a.download=`meshway-exit-${platform}.${platform==="windows"?"ps1":"sh"}`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);notice("出口脚本已下载。设备需要所有者同意；是否还需管理员批准取决于服务器设置。");}catch(e){notice(e.message,true);}}
byId("login-form").addEventListener("submit",async e=>{e.preventDefault();try{const r=await api("/auth/login",post(formValues(e.currentTarget)));token=r.access_token;sessionStorage.setItem(tokenKey,token);await start();}catch(x){byId("login-error").textContent=x.message;}});
byId("show-register").onclick=openRegister;
byId("back").onclick=()=>{byId("register-form").hidden=true;byId("login-form").hidden=false;byId("show-register").hidden=regMode==="closed";byId("invite-field").hidden=regMode!=="invite";byId("login-error").textContent="";};
byId("register-form").addEventListener("submit",async e=>{e.preventDefault();const form=e.currentTarget;try{await api("/auth/register",post(formValues(form)));form.reset();form.hidden=true;byId("login-form").hidden=false;byId("login-error").textContent="账号已创建，请登录";}catch(x){byId("login-error").textContent=x.message;}});
byId("password-form").addEventListener("submit",async e=>{e.preventDefault();const form=e.currentTarget;const d=formValues(form);if(d.new!==d.confirm){byId("password-error").textContent="两次密码不一致";return;}try{await api("/auth/change-password",post({current:d.current,new:d.new}));form.reset();token="";sessionStorage.removeItem(tokenKey);me=null;await start();byId("login-error").textContent="密码已更新，请重新登录";}catch(x){byId("password-error").textContent=x.message;}});
byId("refresh").onclick=()=>refresh().catch(e=>notice(e.message,true));byId("add-exit").onclick=downloadExitScript;
byId("change-password").onclick=()=>{byId("password-form").reset();byId("password-error").textContent="";byId("cancel-password").hidden=false;show("password-view");};
byId("cancel-password").onclick=()=>{byId("password-error").textContent="";show("app-view");};
byId("logout").onclick=async()=>{try{await api("/auth/logout",post({}));}catch{}token="";me=null;sessionStorage.removeItem(tokenKey);byId("identity").textContent="";byId("logout").hidden=true;await start();};
byId("nodes").onclick=async e=>{const a=e.target.closest("[data-approve]"),r=e.target.closest("[data-revoke]"),n=e.target.closest("[data-save-note]");try{if(a)await api(`/nodes/${a.dataset.approve}/approve`,post({}));if(r)await api(`/nodes/${r.dataset.revoke}/revoke`,post({}));if(n)await api("/admin",post({action:"note",node:Number(n.dataset.saveNote),note:byId("nodes").querySelector(`[data-note="${n.dataset.saveNote}"]`).value}));if(a||r||n)await refresh();}catch(x){notice(x.message,true);}};
byId("admin").addEventListener("click",async e=>{const i=e.target.closest("[data-invite]"),u=e.target.closest("[data-user]");try{if(i)await api("/admin",post({action:"revoke-invite",id:i.dataset.invite}));if(u)await api("/admin",post({action:u.dataset.action,name:u.dataset.user}));if(i||u)await refresh();}catch(x){notice(x.message,true);}});
byId("mode").onsubmit=async e=>{e.preventDefault();try{await api("/admin",post({action:"mode",mode:formValues(e.currentTarget).mode}));await refresh();}catch(x){notice(x.message,true);}};
byId("exit-approval").onsubmit=async e=>{e.preventDefault();try{await api("/admin",post({action:"exit-approval",require_approval:e.currentTarget.elements.require_approval.checked}));await refresh();notice("出口设备审批设置已保存");}catch(x){notice(x.message,true);}};
byId("invite").onsubmit=async e=>{e.preventDefault();try{const d=formValues(e.currentTarget);const expires=d.expiry?Math.floor(new Date(d.expiry).getTime()/1000):0;const r=await api("/admin",post({action:"invite",max:Number(d.max),expires_at:expires}));const link=new URL(location.href);link.hash="invite="+encodeURIComponent(r.invite);byId("link").value=link;byId("new-link").hidden=false;await refresh();}catch(x){notice(x.message,true);}};
byId("copy").onclick=()=>navigator.clipboard.writeText(byId("link").value).then(()=>notice("邀请链接已复制"),()=>notice("复制失败，请手动复制",true));
byId("group").innerHTML=byId("group").innerHTML.replace('<div class="limits"></div>',`<div class="limits">${limitsFields()}</div>`);
byId("group").onsubmit=async e=>{e.preventDefault();const d=formValues(e.currentTarget);try{await api("/admin",post({action:"group",group:d.group,limits:{online:Number(d.online),up_kbps:Number(d.up_kbps),down_kbps:Number(d.down_kbps)}}));await refresh();notice("分组策略已保存");}catch(x){notice(x.message,true);}};
byId("assign").querySelector(".limits").innerHTML=limitsFields();byId("assign").elements.override.onchange=e=>{byId("assign").querySelector(".limits").hidden=!e.target.checked;};
byId("assign").onsubmit=async e=>{e.preventDefault();const d=formValues(e.currentTarget);try{await api("/admin",post({action:"assign",name:d.name,group:d.group,limits:d.override?{online:Number(d.online),up_kbps:Number(d.up_kbps),down_kbps:Number(d.down_kbps)}:null}));await refresh();notice("账号策略已保存");}catch(x){notice(x.message,true);}};
byId("reset").onsubmit=async e=>{e.preventDefault();const form=e.currentTarget;const d=formValues(form);try{await api("/admin",post({action:"reset",name:d.name,password:d.password}));form.reset();await refresh();notice("密码已重置。用户下次登录需要设置新密码。");}catch(x){notice(x.message,true);}};
window.addEventListener("hashchange",()=>{if(!token&&location.hash.startsWith("#invite=")&&regMode!=="closed"){show("login-view");openRegister();}});
start().catch(e=>notice(e.message,true));
