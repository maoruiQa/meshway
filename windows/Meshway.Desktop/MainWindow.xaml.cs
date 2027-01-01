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
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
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
    }

    private async void Login_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var server = ServerBox.Text.Trim().TrimEnd('/');
            if (!Uri.TryCreate(server, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                throw new InvalidOperationException("控制服务器必须使用 HTTPS。");
            var password = PasswordBox.Password;
            var result = await Post<LoginResult>(server, "/api/v1/auth/login", null, new { name = UserBox.Text.Trim(), password });
            _profile.Server = server;
            _profile.UserName = result.User.Name;
            _profile.AccessToken = result.AccessToken;
            _currentPassword = password;
            if (result.User.MustChangePassword)
            {
                LoginPanel.Visibility = Visibility.Collapsed;
                ChangePanel.Visibility = Visibility.Visible;
                StatusLabel.Text = "首次登录需要更改临时密码。";
                return;
            }
            await ShowHome();
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private async void Register_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var server = ServerBox.Text.Trim().TrimEnd('/');
            if (!Uri.TryCreate(server, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                throw new InvalidOperationException("控制服务器必须使用 HTTPS。");
            await Post<JsonElement>(server, "/api/v1/auth/register", null, new { name = UserBox.Text.Trim(), password = PasswordBox.Password });
            StatusLabel.Text = "账号已创建，请登录。";
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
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
        AccountLabel.Text = _profile.UserName;
        await SaveProfile();
        await RefreshNodes();
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e)
    {
        try { await RefreshNodes(); }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private async Task RefreshNodes()
    {
        var nodes = await Get<List<Node>>(_profile.Server, "/api/v1/nodes", _profile.AccessToken);
        var exits = nodes.Where(node => node.Role == "exit" && node.Approved && node.Online && !string.IsNullOrWhiteSpace(node.Endpoint)).ToList();
        ExitBox.ItemsSource = exits;
        if (exits.Count > 0 && ExitBox.SelectedIndex < 0) ExitBox.SelectedIndex = 0;
        StatusLabel.Text = exits.Count == 0 ? "当前没有已批准且在线的出口。" : "可用出口 " + exits.Count;
    }

    private async void IssueKey_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var key = await Post<EnrollmentKey>(_profile.Server, "/api/v1/enrollment-keys", _profile.AccessToken, new { role = "client" });
            KeyLabel.Text = key.Token + "\n10 分钟内使用一次";
            EnrollmentBox.Text = key.Token;
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private async void Enroll_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var enrollment = EnrollmentBox.Text.Trim();
            if (enrollment.Length < 32) throw new InvalidOperationException("请先粘贴一次性客户端授权码。");
            var helper = HelperPath();
            using var process = Process.Start(new ProcessStartInfo(helper, "keygen") { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true })
                ?? throw new InvalidOperationException("无法启动 Meshway 网络核心。");
            var keyJson = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            if (process.ExitCode != 0) throw new InvalidOperationException("WireGuard 密钥生成失败。");
            var keys = JsonSerializer.Deserialize<KeyPair>(keyJson, JsonOptions) ?? throw new InvalidOperationException("密钥生成结果无效。");
            var node = await Post<EnrollmentResult>(_profile.Server, "/api/v1/nodes/enroll", "", new { token = enrollment, name = Environment.MachineName, public_key = keys.PublicKey, endpoint = "" });
            _profile.NodeId = node.Node.Id;
            _profile.NodeName = node.Node.Name;
            _profile.Role = node.Node.Role;
            _profile.Address = node.Node.Address;
            _profile.Address6 = node.Node.Address6;
            _profile.PrivateKey = keys.PrivateKey;
            _profile.PublicKey = keys.PublicKey;
            _profile.DeviceToken = node.DeviceToken;
            await SaveProfile();
            EnrollmentBox.Clear();
            KeyLabel.Text = "客户端已注册。";
            StatusLabel.Text = "设备已加入 Meshway。";
            await RefreshNodes();
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
    }

    private void Connect_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_profile.NodeId <= 0 || _profile.Role != "client") throw new InvalidOperationException("请先注册本机客户端。");
            if (ExitBox.SelectedItem is not Node exit) throw new InvalidOperationException("没有可用出口节点。");
            if (_tunnel is { HasExited: false }) return;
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
            process.OutputDataReceived += (_, args) => { if (!string.IsNullOrWhiteSpace(args.Data)) Dispatcher.Invoke(() => StatusLabel.Text = args.Data); };
            process.ErrorDataReceived += (_, args) => { if (!string.IsNullOrWhiteSpace(args.Data)) Dispatcher.Invoke(() => StatusLabel.Text = args.Data); };
            if (!process.Start()) throw new InvalidOperationException("无法启动隧道。");
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            _tunnel = process;
            ConnectButton.IsEnabled = false;
            DisconnectButton.IsEnabled = true;
            StatusLabel.Text = "正在连接 " + exit.Name + "…";
            _ = MonitorTunnelAsync(process);
        }
        catch (Exception error) { StatusLabel.Text = error.Message; }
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
        try { await Post<JsonElement>(_profile.Server, "/api/v1/auth/logout", _profile.AccessToken, new { }); }
        catch { }
        _profile.AccessToken = "";
        await SaveProfile();
        AccountLabel.Text = "";
        HomePanel.Visibility = Visibility.Collapsed;
        LoginPanel.Visibility = Visibility.Visible;
        StatusLabel.Text = "已退出账号。";
    }

    private void SetDisconnected(string message)
    {
        _tunnel?.Dispose();
        _tunnel = null;
        if (_tunnelStopFile is not null) File.Delete(_tunnelStopFile);
        _tunnelStopFile = null;
        ConnectButton.IsEnabled = true;
        DisconnectButton.IsEnabled = false;
        StatusLabel.Text = message;
    }

    private string HelperPath()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "meshway.exe");
        if (!File.Exists(path)) throw new FileNotFoundException("缺少随应用打包的 meshway.exe 网络核心。", path);
        return path;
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
        var content = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
        {
            try { using var json = JsonDocument.Parse(content); throw new InvalidOperationException(json.RootElement.GetProperty("error").GetString() ?? response.ReasonPhrase); }
            catch (JsonException) { throw new InvalidOperationException(response.ReasonPhrase); }
        }
        return JsonSerializer.Deserialize<T>(content, JsonOptions) ?? throw new InvalidOperationException("服务器响应为空。");
    }

    private sealed class Profile
    {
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
        [JsonPropertyName("endpoint")] public string Endpoint { get; set; } = "";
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
        [JsonPropertyName("endpoint")] public string Endpoint { get; set; } = "";
        [JsonPropertyName("online")] public bool Online { get; set; }
        [JsonPropertyName("approved")] public bool Approved { get; set; }
        public string Label => Name;
    }
    private sealed class EnrollmentKey { [JsonPropertyName("token")] public string Token { get; set; } = ""; }
    private sealed class KeyPair
    {
        [JsonPropertyName("private_key")] public string PrivateKey { get; set; } = "";
        [JsonPropertyName("public_key")] public string PublicKey { get; set; } = "";
    }
    private sealed class EnrollmentResult
    {
        [JsonPropertyName("node")] public Node Node { get; set; } = new();
        [JsonPropertyName("device_token")] public string DeviceToken { get; set; } = "";
    }
}
