using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;

namespace Meshway.Desktop;

public partial class MainWindow : Window
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };
    private readonly HttpClient _http = new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };
    private readonly string _profilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Meshway", "profile.json");
    private Profile _profile = new();
    private string _currentPassword = "";
    private Process? _tunnel;
    private string? _tunnelStopFile;
    private bool _tunnelStopping;
    private bool _allowClose;
    private bool _closePending;

    public MainWindow()
    {
        InitializeComponent();
        Closing += async (_, args) =>
        {
            if (_allowClose || _tunnel is not { HasExited: false }) return;
            args.Cancel = true;
            if (_closePending) return;
            _closePending = true;
            try
            {
                await StopTunnelAsync();
                _allowClose = true;
                Close();
            }
            catch (Exception error) { StatusLabel.Text = "无法安全断开隧道：" + error.Message; }
            finally { _closePending = false; }
        };
        Directory.CreateDirectory(Path.GetDirectoryName(_profilePath)!);
        try
        {
            if (File.Exists(_profilePath))
                _profile = JsonSerializer.Deserialize<Profile>(ProfileProtection.Unprotect(File.ReadAllBytes(_profilePath)), JsonOptions) ?? new Profile();
            if (!string.IsNullOrWhiteSpace(_profile.Server)) ServerBox.Text = _profile.Server;
            if (!string.IsNullOrWhiteSpace(_profile.UserName)) UserBox.Text = _profile.UserName;
        }
        catch (Exception error) { StatusLabel.Text = "本地配置无法读取：" + error.Message; }
        if (_profile.Role == "client" && _profile.AccessToken.Length > 0 && _profile.Version == 2)
            Loaded += async (_, _) => { try { await ShowHome(); } catch (Exception e) { StatusLabel.Text = e.Message; } };
    }

    private string ServerOrigin()
    {
        var value = ServerBox.Text.Trim().TrimEnd('/');
        if (!value.Contains("://")) value = "https://" + value;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.UserInfo != "" || uri.Host == "" || uri.PathAndQuery != "/" || uri.Fragment != "")
            throw new InvalidOperationException("请填写 HTTPS 服务器地址。");
        return uri.GetLeftPart(UriPartial.Authority);
    }

    private void Register_Click(object sender, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo(ServerOrigin()) { UseShellExecute = true }); }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private async void Login_Click(object sender, RoutedEventArgs e)
    {
        LoginPanel.IsEnabled = false;
        try
        {
            var server = ServerOrigin();
            var password = PasswordBox.Password;
            StatusLabel.Text = "正在登录…";
            var result = await Post<LoginResult>(server, "/api/v1/auth/login", null, new { name = UserBox.Text.Trim(), password });
            PasswordBox.Clear();
            var reuse = _profile.Server == server && _profile.UserName == result.User.Name && _profile.NodeId > 0 && _profile.PrivateKey.Length > 0 && _profile.DeviceToken.Length > 0;
            if (!reuse) _profile = new Profile { Server = server, UserName = result.User.Name };
            _profile.AccessToken = result.AccessToken;
            if (result.User.MustChangePassword)
            {
                _currentPassword = password;
                LoginPanel.Visibility = Visibility.Collapsed;
                ChangePanel.Visibility = Visibility.Visible;
                StatusLabel.Text = "请先更改临时密码。";
                return;
            }
            var keys = reuse
                ? new KeyPair { PrivateKey = _profile.PrivateKey, PublicKey = _profile.PublicKey }
                : await GenerateKeysAsync();
            EnrollmentResult node;
            try
            {
                var request = new { name = Environment.MachineName, public_key = keys.PublicKey, node_id = reuse ? _profile.NodeId : 0, device_token = reuse ? _profile.DeviceToken : "" };
                node = await Post<EnrollmentResult>(server, "/api/v1/client", result.AccessToken, request);
            }
            catch (ApiException error) when (reuse && error.StatusCode == System.Net.HttpStatusCode.Conflict)
            {
                // The cached device was revoked. Enroll a fresh key instead of retrying the stale node forever.
                reuse = false;
                keys = await GenerateKeysAsync();
                var request = new { name = Environment.MachineName, public_key = keys.PublicKey, node_id = 0L, device_token = "" };
                node = await Post<EnrollmentResult>(server, "/api/v1/client", result.AccessToken, request);
            }
            _profile.Version = 2;
            _profile.NodeId = node.Node.Id;
            _profile.NodeName = node.Node.Name;
            _profile.Role = node.Node.Role;
            _profile.Address = node.Node.Address;
            _profile.Address6 = node.Node.Address6;
            _profile.PrivateKey = keys.PrivateKey;
            _profile.PublicKey = keys.PublicKey;
            _profile.DeviceToken = node.DeviceToken;
            _profile.AccessToken = node.AccessToken;
            await SaveProfile();
            await ShowHome();
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
        finally { LoginPanel.IsEnabled = true; }
    }

    private async void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var next = NewPasswordBox.Password;
            if (next.Length < 12 || next.Length > 128) throw new InvalidOperationException("新密码需要 12–128 位。");
            if (next != ConfirmPasswordBox.Password) throw new InvalidOperationException("两次输入的密码不一致。");
            await Post<JsonElement>(_profile.Server, "/api/v1/auth/change-password", _profile.AccessToken, new { current = _currentPassword, @new = next });
            _profile.AccessToken = "";
            _currentPassword = "";
            LoginPanel.Visibility = Visibility.Visible;
            ChangePanel.Visibility = Visibility.Collapsed;
            PasswordBox.Clear();
            NewPasswordBox.Clear();
            ConfirmPasswordBox.Clear();
            StatusLabel.Text = "密码已更新，请使用新密码登录。";
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private async Task ShowHome()
    {
        LoginPanel.Visibility = Visibility.Collapsed;
        ChangePanel.Visibility = Visibility.Collapsed;
        HomePanel.Visibility = Visibility.Visible;
        AccountLabel.Text = _profile.UserName + "   ·   " + new Uri(_profile.Server).Authority;
        await RefreshNodes();
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e)
    {
        try { await RefreshNodes(); }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private async Task RefreshNodes()
    {
        RefreshButton.IsEnabled = ConnectButton.IsEnabled = false;
        try
        {
            StatusLabel.Text = "正在获取出口…";
            var exits = await Get<List<Node>>(_profile.Server, "/api/v1/exits", _profile.AccessToken);
            var previous = (ExitBox.SelectedItem as Node)?.Id ?? _profile.LastExit;
            ExitBox.ItemsSource = exits;
            ExitBox.SelectedItem = exits.Find(x => x.Id == previous) ?? exits.FirstOrDefault();
            StatusLabel.Text = exits.Count == 0 ? "暂无已批准的在线出口，请稍后刷新。" : "已找到 " + exits.Count + " 个在线出口";
        }
        catch (UnauthorizedAccessException) { await Forget(); StatusLabel.Text = "登录已失效，请重新登录。"; }
        finally { RefreshButton.IsEnabled = true; ConnectButton.IsEnabled = ExitBox.SelectedItem != null; }
    }

    private async void Connect_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_profile.NodeId <= 0 || _profile.Role != "client") throw new InvalidOperationException("请先注册本机客户端。");
            if (ExitBox.SelectedItem is not Node exit) throw new InvalidOperationException("没有可用出口节点。");
            if (_tunnel is { HasExited: false }) return;
            HomePanel.IsEnabled = false;
            _profile.LastExit = exit.Id;
            await SaveProfile();
            var process = new Process
            {
                StartInfo = new ProcessStartInfo(HelperPath(), "connect --exit " + exit.Id)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                },
                EnableRaisingEvents = true
            };
            _tunnelStopFile = Path.Combine(Path.GetTempPath(), "meshway-" + Guid.NewGuid().ToString("N") + ".stop");
            process.StartInfo.Environment["MESHWAY_STOP_FILE"] = _tunnelStopFile;
            process.OutputDataReceived += (_, args) => { if (!string.IsNullOrWhiteSpace(args.Data)) Dispatcher.BeginInvoke(new Action(() => {
                if (_tunnel != process) return;
                var ok = args.Data.StartsWith("Connected");
                StateLabel.Text = ok ? "已连接" : "等待线路响应";
                StatusLabel.Text = ok ? "流量正通过 " + exit.Name + " 转发" : "隧道已保留，断开可恢复普通网络。";
            })); };
            process.ErrorDataReceived += (_, args) => { if (!string.IsNullOrWhiteSpace(args.Data)) Dispatcher.BeginInvoke(new Action(() => StatusLabel.Text = args.Data)); };
            if (!process.Start()) throw new InvalidOperationException("无法启动隧道。");
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            _tunnel = process;
            StateLabel.Text = "连接中";
            ExitBox.IsEnabled = RefreshButton.IsEnabled = false;
            ConnectButton.Visibility = Visibility.Collapsed;
            DisconnectButton.Visibility = Visibility.Visible;
            DisconnectButton.IsEnabled = true;
            StatusLabel.Text = "正在连接 " + exit.Name + "…";
            _ = MonitorTunnelAsync(process);
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
        finally { HomePanel.IsEnabled = true; }
    }

    private async void Disconnect_Click(object sender, RoutedEventArgs e)
    {
        try { await StopTunnelAsync(); }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private async Task MonitorTunnelAsync(Process process)
    {
        await process.WaitForExitAsync();
        await Dispatcher.InvokeAsync(() =>
        {
            if (ReferenceEquals(_tunnel, process) && !_tunnelStopping)
                SetDisconnected(process.ExitCode == 0 ? "Meshway 已断开。" : "Meshway 隧道启动失败。请检查控制服务和出口节点。 ");
        });
    }

    private async Task StopTunnelAsync()
    {
        var process = _tunnel;
        if (process is null) return;
        if (process.HasExited)
        {
            SetDisconnected("Meshway 已断开。");
            return;
        }
        if (string.IsNullOrEmpty(_tunnelStopFile)) throw new InvalidOperationException("缺少本地隧道停止句柄。");
        _tunnelStopping = true;
        try
        {
            await File.WriteAllTextAsync(_tunnelStopFile, "stop");
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            if (ReferenceEquals(_tunnel, process)) SetDisconnected("Meshway 已断开。");
        }
        finally { _tunnelStopping = false; }
    }

    private async void Logout_Click(object sender, RoutedEventArgs e)
    {
        HomePanel.IsEnabled = false;
        try {
            await StopTunnelAsync();
            try { await Post<JsonElement>(_profile.Server, "/api/v1/auth/logout", _profile.AccessToken, new { }); StatusLabel.Text = "已退出账号。"; }
            catch { StatusLabel.Text = "已在本机退出，服务器未确认，请检查设备列表。"; }
            await Forget();
        } catch (Exception error) { StatusLabel.Text = error.Message; }
        finally { HomePanel.IsEnabled = true; }
    }

    private async Task Forget()
    {
        _profile.AccessToken = "";
        _profile.LastExit = 0;
        await SaveProfile();
        AccountLabel.Text = "";
        ExitBox.ItemsSource = null;
        HomePanel.Visibility = Visibility.Collapsed;
        LoginPanel.Visibility = Visibility.Visible;
    }

    private void SetDisconnected(string message)
    {
        _tunnel?.Dispose();
        _tunnel = null;
        if (_tunnelStopFile is not null) File.Delete(_tunnelStopFile);
        _tunnelStopFile = null;
        StateLabel.Text = "未连接";
        ConnectButton.Visibility = Visibility.Visible;
        DisconnectButton.Visibility = Visibility.Collapsed;
        ExitBox.IsEnabled = RefreshButton.IsEnabled = ConnectButton.IsEnabled = true;
        DisconnectButton.IsEnabled = false;
        StatusLabel.Text = message;
    }

    private string HelperPath()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "meshway.exe");
        if (!File.Exists(path)) throw new FileNotFoundException("缺少随应用打包的 meshway.exe 网络核心。", path);
        return path;
    }

    private async Task<KeyPair> GenerateKeysAsync()
    {
        using var process = Process.Start(new ProcessStartInfo(HelperPath(), "keygen") { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true })
            ?? throw new InvalidOperationException("无法启动 Meshway 网络核心。");
        var keyJson = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0) throw new InvalidOperationException("WireGuard 密钥生成失败。");
        return JsonSerializer.Deserialize<KeyPair>(keyJson, JsonOptions) ?? throw new InvalidOperationException("WireGuard 密钥无效。");
    }

    private async Task SaveProfile()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_profilePath)!);
        var json = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(_profile, JsonOptions));
        await File.WriteAllBytesAsync(_profilePath, ProfileProtection.Protect(json));
    }

    private async Task<T> Get<T>(string server, string path, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, server + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _http.SendAsync(request);
        return await ReadResponse<T>(response);
    }

    private async Task<T> Post<T>(string server, string path, string? token, object body)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, server + path) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };
        if (!string.IsNullOrWhiteSpace(token)) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _http.SendAsync(request);
        return await ReadResponse<T>(response);
    }

    private static async Task<T> ReadResponse<T>(HttpResponseMessage response)
    {
        if (response.StatusCode == System.Net.HttpStatusCode.Unauthorized) throw new UnauthorizedAccessException("登录失效或账号密码不正确");
        var content = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
        {
            try { using var json = JsonDocument.Parse(content); throw new ApiException(response.StatusCode, json.RootElement.GetProperty("error").GetString() ?? response.ReasonPhrase ?? "请求失败"); }
            catch (JsonException) { throw new ApiException(response.StatusCode, response.ReasonPhrase ?? "请求失败"); }
        }
        return JsonSerializer.Deserialize<T>(content, JsonOptions) ?? throw new InvalidOperationException("服务器响应为空。");
    }

    private sealed class ApiException(System.Net.HttpStatusCode statusCode, string message) : Exception(message)
    {
        public System.Net.HttpStatusCode StatusCode { get; } = statusCode;
    }

    private sealed class Profile
    {
        [JsonPropertyName("version")] public int Version { get; set; }
        [JsonPropertyName("last_exit")] public long LastExit { get; set; }
        [JsonPropertyName("server")] public string Server { get; set; } = "";
        [JsonPropertyName("user_name")] public string UserName { get; set; } = "";
        [JsonPropertyName("access_token")] public string AccessToken { get; set; } = "";
        [JsonPropertyName("device_token")] public string DeviceToken { get; set; } = "";
        [JsonPropertyName("private_key")] public string PrivateKey { get; set; } = "";
        [JsonPropertyName("public_key")] public string PublicKey { get; set; } = "";
        [JsonPropertyName("node_id")] public long NodeId { get; set; }
        [JsonPropertyName("node_name")] public string NodeName { get; set; } = "";
        [JsonPropertyName("role")] public string Role { get; set; } = "";
        [JsonPropertyName("address")] public string Address { get; set; } = "";
        [JsonPropertyName("address6")] public string Address6 { get; set; } = "";
    }

    private sealed class ApiUser
    {
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("must_change_password")] public bool MustChangePassword { get; set; }
    }
    private sealed class LoginResult
    {
        [JsonPropertyName("user")] public ApiUser User { get; set; } = new();
        [JsonPropertyName("access_token")] public string AccessToken { get; set; } = "";
    }
    private sealed class Node
    {
        [JsonPropertyName("id")] public long Id { get; set; }
        [JsonPropertyName("name")] public string Name { get; set; } = "";
        [JsonPropertyName("role")] public string Role { get; set; } = "";
        [JsonPropertyName("online")] public bool Online { get; set; }
        [JsonPropertyName("approved")] public bool Approved { get; set; }
        [JsonPropertyName("note")] public string Note { get; set; } = "";
        [JsonPropertyName("load")] public int Load { get; set; }
        [JsonPropertyName("address")] public string Address { get; set; } = "";
        [JsonPropertyName("address6")] public string Address6 { get; set; } = "";
        public string Label => $"{(Note.Length > 0 ? Note : Name)}   ·   {Load} 在线";
    }
    private sealed class KeyPair
    {
        [JsonPropertyName("private_key")] public string PrivateKey { get; set; } = "";
        [JsonPropertyName("public_key")] public string PublicKey { get; set; } = "";
    }
    private sealed class EnrollmentResult
    {
        [JsonPropertyName("access_token")] public string AccessToken { get; set; } = "";
        [JsonPropertyName("node")] public Node Node { get; set; } = new();
        [JsonPropertyName("device_token")] public string DeviceToken { get; set; } = "";
    }
}
