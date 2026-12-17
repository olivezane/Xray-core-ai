package core_test

import (
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

func TestInstanceOwnsItsDialScope(t *testing.T) {
	first, err := core.New(listeningConfig(acceptAndClose(t)))
	if err != nil {
		t.Fatal(err)
	}
	firstScope := internet.DialScopeFromContext(first.Ctx)
	if firstScope == nil || firstScope.Deps().DNS != first.DNS || firstScope.Deps().Outbounds != first.Outbound {
		t.Fatal("the instance context does not carry the instance's DNS client and outbound manager")
	}
	if internet.DefaultDialScope() == firstScope {
		t.Fatal("an instance that was only created took the dial default")
	}
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	if internet.DefaultDialScope() != firstScope {
		t.Fatal("a running instance does not hold the dial default")
	}

	// Creating a second instance, say to check a config, leaves the running
	// one in place.
	second, err := core.New(listeningConfig(acceptAndClose(t)))
	if err != nil {
		t.Fatal(err)
	}
	if internet.DefaultDialScope() != firstScope {
		t.Fatal("creating an instance replaced the dial default of the running one")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if internet.DefaultDialScope() != firstScope {
		t.Fatal("closing an instance that never ran took the dial default away")
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if internet.DefaultDialScope() != nil {
		t.Fatal("the dialer keeps a closed instance")
	}
	if deps := firstScope.Deps(); deps.DNS != nil || deps.Outbounds != nil {
		t.Fatal("the closed instance's scope still holds its DNS client or outbound manager")
	}
}
