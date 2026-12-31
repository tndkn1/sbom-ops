package sbomops

// run の完了を外の死活監視に知らせる (docs/adr/0021)。
//
// Slack の通知は「何もない日は送らない」ので、通知が来ないことだけでは
// 「指摘がなかった」と「ジョブが止まった」を見分けられない。完了のたびに ping を送り、
// ping が来なくなったことを外の死活監視 (healthchecks.io 互換) に見張らせる。

import (
	"net/http"
	"os"
	"strings"
	"time"
)

// heartbeatGet は url に GET して HTTP の状態コードを返す (テストで差し替える)。
var heartbeatGet = func(url string, timeout time.Duration) (int, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "sbomops-heartbeat")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// PingHeartbeat は成功なら <url>、失敗なら <url>/fail に送る。送れなくても run の結果は変えない。
func PingHeartbeat(cfg *Config, ok bool) {
	hb := cfg.Notify.Heartbeat
	if !hb.Enabled {
		return
	}
	env := hb.URLEnv
	if env == "" {
		env = "SBOMOPS_HEARTBEAT_URL"
	}
	base := strings.TrimSpace(os.Getenv(env))
	if base == "" {
		logWarn("heartbeat の URL がない (環境変数 %s)", env)
		return
	}
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		logWarn("heartbeat の URL が http(s) でない (環境変数 %s)", env)
		return
	}
	url, kind := strings.TrimRight(base, "/"), "成功"
	if !ok {
		url, kind = url+"/fail", "失敗"
	}
	timeout := hb.Timeout
	if timeout <= 0 {
		timeout = 10
	}
	status, err := heartbeatGet(url, time.Duration(timeout)*time.Second)
	if err != nil {
		logWarn("heartbeat (%s) を送れない: %s", kind, hideURL(err.Error(), base))
		return
	}
	if status/100 != 2 {
		logWarn("heartbeat (%s) の応答: %d", kind, status)
		return
	}
	logInfo("heartbeat 送信 (%s)", kind)
}
