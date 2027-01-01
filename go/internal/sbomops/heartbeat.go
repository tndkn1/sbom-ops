package sbomops

// run の完了を外の死活監視に知らせる (docs/adr/0021)。
//
// Slack の通知は「何もない日は送らない」設定にできるので、通知が来ないことだけでは
// 「指摘がなかった」と「ジョブが止まった」を見分けられない。完了のたびに ping を送り、
// ping が来なくなったことを外の死活監視 (healthchecks.io 互換) に見張らせる。

import (
	"net/http"
	"net/url"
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

// heartbeatURL は送り先の URL。成功は base のまま、失敗はパスの末尾に /fail を足す (クエリは残す)。
// http(s) で送り先のホストがない URL は "" を返す。
func heartbeatURL(base string, ok bool) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	if sc := strings.ToLower(u.Scheme); (sc != "http" && sc != "https") || u.Host == "" {
		return ""
	}
	if ok {
		return base
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/fail"
	if u.RawPath != "" {
		u.RawPath = strings.TrimRight(u.RawPath, "/") + "/fail"
	}
	return u.String()
}

// PingHeartbeat は run の成否を送る。送れなくても run の結果は変えない。
// 設定の型は validate で確かめてある。
func PingHeartbeat(cfg *Config, ok bool) {
	hb := cfg.Notify.Heartbeat
	if !hb.Enabled {
		return
	}
	env := hb.URLEnv
	base := strings.TrimSpace(os.Getenv(env))
	if base == "" {
		logWarn("heartbeat の URL がない (環境変数 %s)", env)
		return
	}
	target := heartbeatURL(base, ok)
	if target == "" {
		logWarn("heartbeat の URL が http(s) でない (環境変数 %s)", env)
		return
	}
	kind := "成功"
	if !ok {
		kind = "失敗"
	}
	status, err := heartbeatGet(target, time.Duration(hb.Timeout)*time.Second)
	if err != nil {
		// 失敗の送り先は base を含むとは限らない (クエリの前に /fail が入る) ので、両方を伏せる
		logWarn("heartbeat (%s) を送れない: %s", kind, hideURL(hideURL(err.Error(), target), base))
		return
	}
	if status/100 != 2 {
		logWarn("heartbeat (%s) の応答: %d", kind, status)
		return
	}
	logInfo("heartbeat 送信 (%s)", kind)
}
