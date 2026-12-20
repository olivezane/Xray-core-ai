package log_test

import (
	"context"
	"net"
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
