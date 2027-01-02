const tokenKey = "meshway-session";
let token = sessionStorage.getItem(tokenKey) || "";
let me = null;
const byId = (id) => document.getElementById(id);

async function api(path, options = {}) {
  const headers = {"Content-Type":"application/json", ...(options.headers || {})};
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch("/api/v1" + path, {...options, headers});
  const value = response.status === 204 ? null : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(value.error || "请求失败 (" + response.status + ")");
  return value;
}

function show(id) {
  for (const view of ["login-view", "password-view", "app-view"]) byId(view).hidden = view !== id;
}

function notice(message, error = false) {
  byId("notice").textContent = message;
  byId("notice").className = error ? "error" : "muted";
}

function escapeHTML(value) {
  const replacements = {"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"};
  return String(value).replace(/[&<>"']/g, (character) => replacements[character]);
}

async function start() {
  if (!token) {
    show("login-view");
    try { byId("show-register").hidden = !(await api("/registration")).open; }
    catch { byId("show-register").hidden = true; }
    return;
  }
  try { me = await api("/me"); }
  catch { token = ""; sessionStorage.removeItem(tokenKey); show("login-view"); return; }
  byId("identity").textContent = me.name;
  byId("logout").hidden = false;
  if (me.must_change_password) { show("password-view"); return; }
  show("app-view");
  byId("admin").hidden = !me.admin;
  await refresh();
}

async function refresh() {
  const nodes = await api("/nodes");
  const rows = nodes.map((node) => {
    const role = node.role === "exit" ? "出口" : "客户端";
    const state = node.online ? "在线" : "离线";
    const approval = node.role === "exit" ? (node.approved ? "已批准" : "待批准") : "-";
    const approve = node.role === "exit" && me.admin && !node.approved ? '<button data-approve="' + node.id + '" title="批准为出口">批准</button> ' : "";
    return '<tr class="' + (node.online ? "online" : "") + '"><td><span class="state"></span>' + escapeHTML(node.name) + '</td><td>' + role + '</td><td>' + state + '</td><td>' + approval + '</td><td>' + approve + '<button data-revoke="' + node.id + '" title="撤销设备">撤销</button></td></tr>';
  }).join("");
  byId("nodes").innerHTML = '<table><thead><tr><th>设备</th><th>类型</th><th>状态</th><th>出口权限</th><th>操作</th></tr></thead><tbody>' + (rows || '<tr><td colspan="5" class="muted">暂无设备</td></tr>') + '</tbody></table>';
  if (me.admin) {
    const settings = await api("/settings");
    byId("registration").checked = settings.registration_open;
  }
}

async function issue(role) {
  try {
    const result = await api("/enrollment-keys", {method:"POST", body:JSON.stringify({role})});
    byId("keys").hidden = false;
    byId("keys").innerHTML = '<div class="key-box"><strong>一次性授权码（10 分钟有效）</strong><br><code>' + escapeHTML(result.token) + '</code><p class="muted">只在 Meshway 客户端中输入此授权码。</p></div>';
  } catch (error) { notice(error.message, true); }
}

async function downloadExitScript() {
  let config;
  try {
    config = await api("/config");
  } catch (error) { notice(error.message, true); return; }
  const endpointHost = window.prompt("出口节点公网主机或 IP（UDP 端口由服务器设置为 " + config.exit_udp_port + "）", "");
  if (!endpointHost) return;
  try {
    const response = await fetch("/api/v1/exit-script", {
      method:"POST",
      headers:{"Content-Type":"application/json", Authorization:"Bearer " + token},
      body:JSON.stringify({server_url:window.location.origin, endpoint_host:endpointHost.trim()})
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      throw new Error(detail.error || "脚本生成失败 (" + response.status + ")");
    }
    const blob = await response.blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "meshway-exit-linux.sh";
    link.click();
    URL.revokeObjectURL(link.href);
    notice("出口脚本已下载；服务器 UDP 端口 " + config.exit_udp_port + "，授权码 10 分钟有效且只能注册一次，请勿转发脚本。");
  } catch (error) { notice(error.message, true); }
}

byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  try {
    const result = await api("/auth/login", {method:"POST", body:JSON.stringify(data)});
    token = result.access_token;
    sessionStorage.setItem(tokenKey, token);
    await start();
  } catch (error) { byId("login-error").textContent = error.message; }
});

byId("show-register").addEventListener("click", () => {
  byId("login-form").hidden = true;
  byId("login-error").hidden = true;
  byId("register-form").hidden = false;
});

byId("register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  try {
    await api("/auth/register", {method:"POST", body:JSON.stringify(data)});
    event.currentTarget.reset();
    event.currentTarget.hidden = true;
    byId("login-form").hidden = false;
    byId("login-error").hidden = false;
    byId("login-error").textContent = "账号已创建，请登录";
  } catch (error) { byId("login-error").hidden = false; byId("login-error").textContent = error.message; }
});

byId("password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget));
  if (data.new !== data.confirm) { byId("password-error").textContent = "两次密码不一致"; return; }
  try {
    await api("/auth/change-password", {method:"POST", body:JSON.stringify({current:data.current, new:data.new})});
    token = "";
    sessionStorage.removeItem(tokenKey);
    byId("identity").textContent = "";
    byId("logout").hidden = true;
    show("login-view");
    byId("login-error").textContent = "密码已更新，请重新登录";
  } catch (error) { byId("password-error").textContent = error.message; }
});

byId("add-client").addEventListener("click", () => issue("client"));
byId("add-exit").addEventListener("click", downloadExitScript);
byId("change-password").addEventListener("click", () => show("password-view"));
byId("logout").addEventListener("click", async () => {
  try { await api("/auth/logout", {method:"POST", body:"{}"}); } catch { }
  token = ""; me = null; sessionStorage.removeItem(tokenKey);
  byId("identity").textContent = ""; byId("logout").hidden = true; show("login-view");
});
byId("registration").addEventListener("change", async (event) => {
  try { await api("/admin/registration", {method:"POST", body:JSON.stringify({open:event.target.checked})}); }
  catch (error) { notice(error.message, true); event.target.checked = !event.target.checked; }
});
byId("nodes").addEventListener("click", async (event) => {
  const approve = event.target.closest("[data-approve]");
  const revoke = event.target.closest("[data-revoke]");
  try {
    if (approve) await api("/nodes/" + approve.dataset.approve + "/approve", {method:"POST", body:"{}"});
    if (revoke) await api("/nodes/" + revoke.dataset.revoke + "/revoke", {method:"POST", body:"{}"});
    if (approve || revoke) await refresh();
  } catch (error) { notice(error.message, true); }
});

start().catch((error) => notice(error.message, true));
