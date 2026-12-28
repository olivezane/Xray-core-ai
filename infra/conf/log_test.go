package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/app/log"
	clog "github.com/xtls/xray-core/common/log"
	. "github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

func TestLogConfig(t *testing.T) {
	console := func(level clog.Severity) *log.Config {
		return &log.Config{ErrorLogType: log.LogType_Console, AccessLogType: log.LogType_Console, ErrorLogLevel: level}
	}
	withoutTime := console(clog.Severity_Warning)
	withoutTime.DisableTimestamp = true
	for _, tc := range []struct {
		json string
		want *log.Config // nil: an error
	}{
		{`{}`, console(clog.Severity_Warning)},
		{`{"loglevel": "Warning"}`, console(clog.Severity_Warning)},
		{`{"loglevel": "warn"}`, console(clog.Severity_Warning)},
		{`{"loglevel": "debug", "timestamp": true}`, console(clog.Severity_Debug)},
		{`{"loglevel": "none"}`, &log.Config{}},
		{`{"timestamp": false}`, withoutTime},
		{`{"loglevel": "trace"}`, nil},
		{`{"maskAddress": "/12"}`, nil},
		{`{"maskAddress": "/16+/200"}`, nil},
	} {
		config := new(LogConfig)
		if err := json.Unmarshal([]byte(tc.json), config); err != nil {
			t.Fatal(err)
		}
		got, err := config.Build()
		if tc.want == nil {
			if err == nil {
				t.Errorf("%s was taken", tc.json)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.json, err)
		} else if !proto.Equal(got, tc.want) {
			t.Errorf("%s = %v, want %v", tc.json, got, tc.want)
		}
	}
}
