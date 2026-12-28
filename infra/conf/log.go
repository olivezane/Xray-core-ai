package conf

import (
	"strings"

	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/common/errors"
	clog "github.com/xtls/xray-core/common/log"
)

func DefaultLogConfig() *log.Config {
	return &log.Config{
		AccessLogType: log.LogType_None,
		ErrorLogType:  log.LogType_Console,
		ErrorLogLevel: clog.Severity_Warning,
	}
}

type LogConfig struct {
	AccessLog   string `json:"access"`
	ErrorLog    string `json:"error"`
	LogLevel    string `json:"logLevel"`
	DNSLog      bool   `json:"dnsLog"`
	MaskAddress string `json:"maskAddress"`
	// Timestamp is whether lines start with the time; without it they do.
	Timestamp *bool `json:"timestamp"`
}

func (v *LogConfig) Build() (*log.Config, error) {
	if v == nil {
		return nil, nil
	}
	config := &log.Config{
		ErrorLogType:  log.LogType_Console,
		AccessLogType: log.LogType_Console,
		EnableDnsLog:  v.DNSLog,

		DisableTimestamp: v.Timestamp != nil && !*v.Timestamp,
	}

	if v.AccessLog == "none" {
		config.AccessLogType = log.LogType_None
	} else if len(v.AccessLog) > 0 {
		config.AccessLogPath = v.AccessLog
		config.AccessLogType = log.LogType_File
	}
	if v.ErrorLog == "none" {
		config.ErrorLogType = log.LogType_None
	} else if len(v.ErrorLog) > 0 {
		config.ErrorLogPath = v.ErrorLog
		config.ErrorLogType = log.LogType_File
	}

	switch strings.ToLower(v.LogLevel) {
	case "debug":
		config.ErrorLogLevel = clog.Severity_Debug
	case "info":
		config.ErrorLogLevel = clog.Severity_Info
	case "error":
		config.ErrorLogLevel = clog.Severity_Error
	case "none":
		config.ErrorLogType = log.LogType_None
		config.AccessLogType = log.LogType_None
	case "", "warning", "warn":
		config.ErrorLogLevel = clog.Severity_Warning
	default:
		return nil, errors.New(`unknown log "loglevel": `, v.LogLevel, `, want "debug", "info", "warning", "error" or "none"`)
	}

	if _, _, err := log.ParseMaskAddress(v.MaskAddress); err != nil {
		return nil, errors.New(`invalid log "maskAddress": `, v.MaskAddress).Base(err)
	}
	config.MaskAddress = v.MaskAddress
	return config, nil
}
