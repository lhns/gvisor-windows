// Copyright 2018 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package kernel

import (
	"fmt"
	"math/rand"
	"time"

	"golang.org/x/time/rate"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	// SyslogBufferSize is the size of the kernel log reported by
	// syslog(SYSLOG_ACTION_SIZE_BUFFER) (Linux's default CONFIG_LOG_BUF_SHIFT
	// of 17), and the bound on the memory the log uses.
	SyslogBufferSize = 1 << 17

	// SyslogRecordMax is the longest record text (kernel/printk/internal.h
	// PRINTKRB_RECORD_MAX: 1024 less the prefix).
	SyslogRecordMax = 992

	// syslogRecordOverhead is what a record costs beyond its text in the
	// bound, as in the kernel's per-record descriptor.
	syslogRecordOverhead = 64
)

// SyslogRecord is one record of the kernel log.
type SyslogRecord struct {
	// Seq is the record's sequence number; the first record is 0.
	Seq uint64

	// TimeNs is the time of the record since the log started, in ns.
	TimeNs int64

	// Facility and Level form the priority: Facility<<3 | Level.
	Facility, Level uint8

	// Text is the message without a trailing newline.
	Text string
}

// Pri returns the record's syslog priority value.
func (r *SyslogRecord) Pri() uint32 { return uint32(r.Facility)<<3 | uint32(r.Level) }

// syslog represents a sentry-global kernel log: a bounded ring of records
// (kernel/printk/printk.c prb), written by the guest through /dev/kmsg and
// read through /dev/kmsg, /proc/kmsg and syslog(2). It starts with fun
// messages for a dmesg easter egg.
//
// The ring is not saved: a restored sandbox starts a new log.
//
// +stateify savable
type syslog struct {
	mu sync.Mutex `state:"nosave"`

	// records is the ring: records[i] has sequence number firstSeq+i. It is
	// lazily initialized with the fun messages.
	//
	// +checklocks:mu
	records []SyslogRecord `state:"nosave"`

	// +checklocks:mu
	firstSeq uint64 `state:"nosave"`

	// bytes is the size of records against SyslogBufferSize.
	//
	// +checklocks:mu
	bytes int `state:"nosave"`

	// start is when the ring was initialized, and base the time of its last
	// fun message: new records are stamped base plus the time since start.
	//
	// +checklocks:mu
	start time.Time `state:"nosave"`

	// +checklocks:mu
	base int64 `state:"nosave"`

	// consumeSeq is the next record /proc/kmsg returns: unlike /dev/kmsg
	// readers, /proc/kmsg consumes.
	//
	// +checklocks:mu
	consumeSeq uint64 `state:"nosave"`

	// limit bounds how many records are copied to the Sentry's log.
	//
	// +checklocks:mu
	limit *rate.Limiter `state:"nosave"`

	queue waiter.Queue `state:"nosave"`
}

// initLocked seeds the ring with the fun messages.
//
// +checklocks:s.mu
func (s *syslog) initLocked() {
	if s.records != nil {
		return
	}
	allMessages := []string{
		"Synthesizing system calls...",
		"Mounting deweydecimalfs...",
		"Moving files to filing cabinet...",
		"Digging up root...",
		"Constructing home...",
		"Segmenting fault lines...",
		"Creating bureaucratic processes...",
		"Searching for needles in stacks...",
		"Preparing for the zombie uprising...",
		"Feeding the init monster...",
		"Creating cloned children...",
		"Daemonizing children...",
		"Waiting for children...",
		"Gathering forks...",
		"Committing treasure map to memory...",
		"Reading process obituaries...",
		"Searching for socket adapter...",
		"Creating process schedule...",
		"Generating random numbers by fair dice roll...",
		"Rewriting operating system in Javascript...",
		"Reticulating splines...",
		"Consulting tar man page...",
		"Forking spaghetti code...",
		"Checking naughty and nice process list...",
		"Checking naughty and nice process list...", // Check it up to twice.
		"Granting licence to kill(2)...",            // British spelling for British movie.
		"Letting the watchdogs out...",
		"Conjuring /dev/null black hole...",
		"Adversarially training Redcode AI...",
		"Singleplexing /dev/ptmx...",
		"Recruiting cron-ies...",
		"Verifying that no non-zero bytes made their way into /dev/zero...",
		"Accelerating teletypewriter to 9600 baud...",
		"DeFUSEing fork bombs...",
		"Deleting VFS and rebuilding it from scratch...",
		"Asking an AI agent to fix the bugs...",
		"Rewriting the kernel in Rust...",
		"Politicking the oom killer...",
	}

	selectMessage := func() string {
		i := rand.Intn(len(allMessages))
		m := allMessages[i]

		// Delete the selected message.
		allMessages[i] = allMessages[len(allMessages)-1]
		allMessages = allMessages[:len(allMessages)-1]

		return m
	}

	s.records = make([]SyslogRecord, 0, 64)
	s.limit = rate.NewLimiter(rate.Limit(20), 100)
	add := func(t float64, m string) {
		s.base = int64(t * float64(time.Second))
		s.appendLocked(0, 6, s.base, m)
	}
	add(0.0, "Starting gVisor...")
	t := 0.1
	for i := 0; i < 10; i++ {
		t += rand.Float64() / 2
		add(t, selectMessage())
	}
	t += rand.Float64() / 2
	add(t, "Ready!")
	s.start = time.Now()
}

// appendLocked adds a record and drops the oldest ones above the bound.
//
// +checklocks:s.mu
func (s *syslog) appendLocked(facility, level uint8, timeNs int64, text string) uint64 {
	seq := s.firstSeq + uint64(len(s.records))
	s.records = append(s.records, SyslogRecord{Seq: seq, TimeNs: timeNs, Facility: facility, Level: level, Text: text})
	s.bytes += len(text) + syslogRecordOverhead
	drop := 0
	for s.bytes > SyslogBufferSize && drop < len(s.records)-1 {
		s.bytes -= len(s.records[drop].Text) + syslogRecordOverhead
		drop++
	}
	if drop > 0 {
		// Copy so that the dropped records' text can be collected.
		s.records = append(make([]SyslogRecord, 0, len(s.records)-drop+64), s.records[drop:]...)
		s.firstSeq += uint64(drop)
	}
	return seq
}

// Emit adds a record to the log and wakes readers; it is what a write to
// /dev/kmsg does (printk_emit). text has no trailing newline and is at most
// SyslogRecordMax bytes.
//
// +checklocksexclude:s.mu
func (s *syslog) Emit(facility, level uint8, text string) {
	s.mu.Lock()
	s.initLocked()
	s.appendLocked(facility, level, s.base+int64(time.Since(s.start)), text)
	logIt := s.limit.Allow()
	s.mu.Unlock()
	s.queue.Notify(waiter.ReadableEvents)
	if logIt {
		// So that the logs of a sandbox show what its init says.
		log.Infof("kmsg: <%d> %s", int(facility)<<3|int(level), text)
	}
}

// SeqRange returns the sequence number of the oldest record and the one the
// next record will get.
//
// +checklocksexclude:s.mu
func (s *syslog) SeqRange() (first, next uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	return s.firstSeq, s.firstSeq + uint64(len(s.records))
}

// RecordAt returns the record with sequence number seq. If it was
// overwritten, it returns the oldest record with overwritten set; if seq is
// past the end it returns ok false.
//
// +checklocksexclude:s.mu
func (s *syslog) RecordAt(seq uint64) (rec SyslogRecord, overwritten, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	if seq < s.firstSeq {
		return s.records[0], true, true
	}
	if seq >= s.firstSeq+uint64(len(s.records)) {
		return SyslogRecord{}, false, false
	}
	return s.records[seq-s.firstSeq], false, true
}

// FormatSyslogRecord returns the record as syslog(2) and /proc/kmsg show it.
func FormatSyslogRecord(r *SyslogRecord) string {
	return fmt.Sprintf("<%d>[%11.6f] %s\n", r.Pri(), float64(r.TimeNs)/float64(time.Second), r.Text)
}

// Log returns a copy of the syslog as text (SYSLOG_ACTION_READ_ALL).
//
// +checklocksexclude:s.mu
func (s *syslog) Log() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	var o []byte
	for i := range s.records {
		o = append(o, FormatSyslogRecord(&s.records[i])...)
	}
	return o
}

// Consume returns, and consumes, whole records from the oldest unconsumed
// one while they fit in max bytes (SYSLOG_ACTION_READ, /proc/kmsg). The first
// record is cut to max if it alone is longer.
//
// +checklocksexclude:s.mu
func (s *syslog) Consume(max int) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	if s.consumeSeq < s.firstSeq {
		s.consumeSeq = s.firstSeq
	}
	var o []byte
	for s.consumeSeq < s.firstSeq+uint64(len(s.records)) {
		line := FormatSyslogRecord(&s.records[s.consumeSeq-s.firstSeq])
		if len(o) > 0 && len(o)+len(line) > max {
			break
		}
		if len(line) > max {
			line = line[:max]
		}
		o = append(o, line...)
		s.consumeSeq++
	}
	return o
}

// HasUnconsumed returns whether Consume has anything to return.
//
// +checklocksexclude:s.mu
func (s *syslog) HasUnconsumed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initLocked()
	return s.consumeSeq < s.firstSeq+uint64(len(s.records))
}

// EventRegister registers e to be notified of new records.
func (s *syslog) EventRegister(e *waiter.Entry) error {
	s.queue.EventRegister(e)
	return nil
}

// EventUnregister undoes EventRegister.
func (s *syslog) EventUnregister(e *waiter.Entry) {
	s.queue.EventUnregister(e)
}
