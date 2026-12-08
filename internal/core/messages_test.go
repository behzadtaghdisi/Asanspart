package core

import "testing"

func TestSubMessagesDefaults(t *testing.T) {
	m := SubMessages{Limited: "حجمت تمام شد {{USERNAME}}", Expired: "   "}.WithDefaults()
	if m.Limited != "حجمت تمام شد {{USERNAME}}" {
		t.Fatalf("own message replaced: %q", m.Limited)
	}
	d := DefaultSubMessages()
	if m.Expired != d.Expired || m.Disabled != d.Disabled || m.DeviceLimit != d.DeviceLimit || m.NoDeviceID != d.NoDeviceID || m.Paused != d.Paused {
		t.Fatalf("defaults not filled: %+v", m)
	}
	if got := ExpandTemplate(m.Limited, map[string]string{"USERNAME": "ali"}); got != "حجمت تمام شد ali" {
		t.Fatalf("placeholder: %q", got)
	}
}
