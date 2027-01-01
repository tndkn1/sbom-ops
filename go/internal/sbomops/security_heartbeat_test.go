package sbomops

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"
	"time"
)

const hbSecretURL = "https://hc.example/ping/SECRET-uuid"

func captureHeartbeat(t *testing.T, env string, get func(string, time.Duration) (int, error), ok bool) (string, []string) {
	t.Helper()
	t.Setenv("SBOMOPS_HEARTBEAT_URL", env)
	var urls []string
	oldGet, oldLog := heartbeatGet, logger
	heartbeatGet = func(u string, d time.Duration) (int, error) { urls = append(urls, u); return get(u, d) }
	var buf bytes.Buffer
	logger = log.New(&buf, "", 0)
	defer func() { heartbeatGet, logger = oldGet, oldLog }()
	cfg := &Config{}
	cfg.Notify.Heartbeat = HeartbeatCfg{Enabled: true, URLEnv: "SBOMOPS_HEARTBEAT_URL", Timeout: 10}
	PingHeartbeat(cfg, ok)
	return buf.String(), urls
}

func TestHeartbeatErrorHidesURL(t *testing.T) {
	logs, _ := captureHeartbeat(t, hbSecretURL, func(u string, _ time.Duration) (int, error) {
		return 0, errors.New("connect to " + u + " refused (hc.example/ping/SECRET-uuid)")
	}, false)
	if strings.Contains(logs, "SECRET") || !strings.Contains(logs, "WARNING") {
		t.Fatal(logs)
	}
}

// 失敗の送り先は /id/fail?key=... で、元の URL を部分文字列として含まない。
func TestHeartbeatErrorHidesFailURLWithQuery(t *testing.T) {
	for _, target := range []string{
		"https://hc.example/SECRET-uuid/fail?key=SECRET-key",
		"hc.example/SECRET-uuid/fail?key=SECRET-key",
		"/SECRET-uuid/fail?key=SECRET-key",
	} {
		logs, _ := captureHeartbeat(t, "https://hc.example/SECRET-uuid?key=SECRET-key", func(string, time.Duration) (int, error) {
			return 0, errors.New("bad URL '" + target + "' (refused)")
		}, false)
		if strings.Contains(logs, "SECRET") || !strings.Contains(logs, "WARNING") {
			t.Errorf("%s: %s", target, logs)
		}
	}
}

func TestHeartbeatStatus(t *testing.T) {
	logs, _ := captureHeartbeat(t, hbSecretURL, func(string, time.Duration) (int, error) { return 404, nil }, true)
	if !strings.Contains(logs, "404") || strings.Contains(logs, "SECRET") {
		t.Fatal(logs)
	}
}

func TestHeartbeatScheme(t *testing.T) {
	logs, urls := captureHeartbeat(t, "file:///etc/passwd", func(string, time.Duration) (int, error) { return 200, nil }, true)
	if len(urls) != 0 || !strings.Contains(logs, "WARNING") {
		t.Fatal(urls, logs)
	}
}
