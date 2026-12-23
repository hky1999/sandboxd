// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"
)

func TestRestoreTimingOptIn(t *testing.T) {
	t.Setenv("SANDBOXD_TRACE_RESTORE", "")
	disabled := newRestoreTiming(true)
	if disabled != nil || !disabled.now().IsZero() {
		t.Fatal("timing enabled by default")
	}
	disabled.mark("runtime")
	disabled.report("unused")
	t.Setenv("SANDBOXD_TRACE_RESTORE", "1")
	if newRestoreTiming(false) != nil {
		t.Fatal("timed a regular start")
	}
	active := newRestoreTiming(true)
	if active == nil || active.now().IsZero() {
		t.Fatal("no clock for restore")
	}
	active.mark("admission")
	active.mark("runtime")
	s := active.stages.String()
	if !strings.HasPrefix(s, " admission=") || !strings.Contains(s, " runtime=") {
		t.Errorf("unexpected intervals %q", s)
	}
}
