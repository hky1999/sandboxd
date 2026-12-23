// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// restoreTiming records successive intervals on the Start goroutine. The
// filesystem, network and cgroup workers each write their own duration before
// joining. Those three measurements overlap and are included in prepare.
type restoreTiming struct {
	start, last         time.Time
	fs, network, cgroup time.Duration
	stages              strings.Builder
}

func newRestoreTiming(restore bool) *restoreTiming {
	if !restore || os.Getenv("SANDBOXD_TRACE_RESTORE") != "1" {
		return nil
	}
	now := time.Now()
	return &restoreTiming{start: now, last: now}
}

func (t *restoreTiming) now() time.Time {
	if t == nil {
		return time.Time{}
	}
	return time.Now()
}

func (t *restoreTiming) mark(name string) {
	if t == nil {
		return
	}
	now := time.Now()
	fmt.Fprintf(&t.stages, " %s=%d", name, now.Sub(t.last).Microseconds())
	t.last = now
}

func (t *restoreTiming) report(id string) {
	if t == nil {
		return
	}
	t.mark("metadata")
	logrus.Infof("restore_us id=%s%s fs=%d network=%d cgroup=%d total=%d",
		id, t.stages.String(), t.fs.Microseconds(), t.network.Microseconds(),
		t.cgroup.Microseconds(), t.last.Sub(t.start).Microseconds())
}
