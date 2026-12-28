package log_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/common"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/testing/mocks"
)

func TestCustomLogHandler(t *testing.T) {
	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	var loggedValue []string

	mockHandler := mocks.NewLogHandler(mockCtl)
	mockHandler.EXPECT().Handle(gomock.Any()).AnyTimes().DoAndReturn(func(msg clog.Message) {
		loggedValue = append(loggedValue, msg.String())
	})

	prevCreator := log.HandlerCreators[log.LogType_Console]
	t.Cleanup(func() {
		log.HandlerCreators[log.LogType_Console] = prevCreator
	})
	log.HandlerCreators[log.LogType_Console] = func(lt log.LogType, options log.HandlerCreatorOptions) (clog.Handler, error) {
		return mockHandler, nil
	}

	logger, err := log.New(context.Background(), &log.Config{
		ErrorLogLevel: clog.Severity_Debug,
		ErrorLogType:  log.LogType_Console,
		AccessLogType: log.LogType_None,
	})
	common.Must(err)

	common.Must(logger.Start())

	clog.Record(&clog.GeneralMessage{
		Severity: clog.Severity_Debug,
		Content:  "test",
	})

	if len(loggedValue) < 2 {
		t.Fatal("expected 2 log messages, but actually ", loggedValue)
	}

	if loggedValue[1] != "[Debug] test" {
		t.Fatal("expected '[Debug] test', but actually ", loggedValue[1])
	}

	common.Must(logger.Close())
}

func TestMaskAddress(t *testing.T) {
	m4, m6, err := log.ParseMaskAddress("half")
	if err != nil {
		t.Fatal(err)
	}
	maskedAddr := log.MaskedMsgWrapper{
		Mask4: m4,
		Mask6: m6,
	}
	maskedAddr.Message = net.ParseIP("11.45.1.4")
	if maskedAddr.String() != "11.45.*.*" {
		t.Fatal("expected '11.45.*.*', but actually ", maskedAddr.String())
	}
	maskedAddr.Message = net.ParseIP("11:45:14:19:19:81:0::")
	if maskedAddr.String() != "11:45::/32" {
		t.Fatal("expected '11:45::/32', but actually", maskedAddr.String())
	}

	m4, m6, err = log.ParseMaskAddress("/16+/64")
	if err != nil {
		t.Fatal(err)
	}
	maskedAddr = log.MaskedMsgWrapper{
		Mask4: m4,
		Mask6: m6,
	}
	maskedAddr.Message = net.ParseIP("11.45.1.4")
	if maskedAddr.String() != "11.45.*.*" {
		t.Fatal("expected '11.45.*.*', but actually ", maskedAddr.String())
	}
	maskedAddr.Message = net.ParseIP("11:45:14:19:19:81:0::")
	if maskedAddr.String() != "11:45:14:19::/64" {
		t.Fatal("expected '11:45:14:19::/64', but actually", maskedAddr.String())
	}
}

func TestMaskAddressBounds(t *testing.T) {
	for _, mask := range []string{"/33", "/12", "-8", "/16+/129", "/16+-1", "some"} {
		if _, _, err := log.ParseMaskAddress(mask); err == nil {
			t.Errorf("mask %q was taken", mask)
		}
	}
}

// Colors must not keep an address from being masked.
func TestMaskAddressColored(t *testing.T) {
	escapes := regexp.MustCompile("\x1b\\[[0-9;]*m")
	for _, msg := range []clog.ColorMessage{
		&clog.AccessMessage{ID: 594128059, From: "11.45.1.4:443", To: "tcp:[2001:db8::1]:443", Status: clog.AccessRejected},
		&clog.GeneralMessage{Severity: clog.Severity_Error, ID: 7, Content: "11.45.1.4 2001:db8::1"},
	} {
		for _, mask := range []string{"half", "full"} {
			m4, m6, err := log.ParseMaskAddress(mask)
			common.Must(err)
			masked := &log.MaskedMsgWrapper{Message: msg, Mask4: m4, Mask6: m6}
			colored, plain := masked.ColorString(), masked.String()
			if colored == plain {
				t.Errorf("no colors in %q", colored)
			}
			if got := escapes.ReplaceAllString(colored, ""); got != plain || strings.Contains(got, "11.45.1.4") {
				t.Errorf("mask %s: %q in color, %q without", mask, got, plain)
			}
		}
	}
}

func TestLogWithoutTimestamp(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "error.log")
		logger, err := log.New(context.Background(), &log.Config{
			ErrorLogLevel:    clog.Severity_Warning,
			ErrorLogType:     log.LogType_File,
			ErrorLogPath:     path,
			DisableTimestamp: disabled,
		})
		common.Must(err)
		clog.Record(&clog.GeneralMessage{Severity: clog.Severity_Warning, Content: "test"})
		common.Must(logger.Close())
		content, err := os.ReadFile(path)
		common.Must(err)
		if got := strings.HasPrefix(string(content), "[Warning] test"); got != disabled {
			t.Errorf("DisableTimestamp %v: wrote %q", disabled, content)
		}
	}
}

func TestSeverityWithoutErrorLog(t *testing.T) {
	logger, err := log.New(context.Background(), &log.Config{ErrorLogLevel: clog.Severity_Debug})
	common.Must(err)
	defer logger.Close()
	if s := clog.GetSeverity(); s != clog.Severity_Unknown {
		t.Errorf("messages up to %v are put together for no log", s)
	}
}

type textMessage string

func (m textMessage) String() string { return string(m) }

func TestMaskAddressShapes(t *testing.T) {
	for _, tc := range []struct {
		mask, in, want string
	}{
		{"half", "from 11.45.1.4:443 accepted", "from 11.45.*.*:443 accepted"},
		{"full", "from 11.45.1.4:443", "from [Masked IPv4]:443"},
		// A longer dotted run may be an address followed by more digits:
		// mask the address, as privacy needs.
		{"half", "dns 10.0.0.1.5353", "dns 10.0.*.*.5353"},
		{"half", "010.001.001.001", "010.001.*.*"},
		{"half", "Xray 26.11.9 started", "Xray 26.11.9 started"},
		{"half", "999.1.2.3", "999.1.2.3"},
		{"full", "to [2001:db8::1]:443", "to [Masked IPv6]:443"},
		{"full", "to 2001:db8::1 now", "to [Masked IPv6] now"},
	} {
		m4, m6, err := log.ParseMaskAddress(tc.mask)
		if err != nil {
			t.Fatal(err)
		}
		masked := log.MaskedMsgWrapper{Message: textMessage(tc.in), Mask4: m4, Mask6: m6}
		if got := masked.String(); got != tc.want {
			t.Errorf("mask %s of %q = %q, want %q", tc.mask, tc.in, got, tc.want)
		}
	}
}
