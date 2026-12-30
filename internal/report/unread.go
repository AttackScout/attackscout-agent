package report

import (
	"github.com/attackscout/attackscout-agent/internal/disk"
	"github.com/attackscout/attackscout-agent/internal/i18n"
	"github.com/attackscout/attackscout-agent/internal/scan"
)

// maxUnread is the number of places named in a report for humans; the JSON
// report names them all.
const maxUnread = 20

// Unread gives one line for each place that could not be read.
func Unread(us []disk.Unread, lang string) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, u.Message().Render(lang))
	}
	return out
}

// firstUnread gives the first ones, and how many are left.
func firstUnread(us []disk.Unread, lang string) []string {
	if len(us) <= maxUnread {
		return Unread(us, lang)
	}
	return append(Unread(us[:maxUnread], lang), i18n.M("report.unread.more", len(us)-maxUnread).Render(lang))
}

// unreadLines puts the first places in one message.
func unreadLines(us []disk.Unread, most int) i18n.Msg {
	more := len(us) - most
	if more > 0 {
		us = us[:most]
	}
	var m i18n.Msg
	for i, u := range us {
		if i == 0 {
			m = u.Message()
			continue
		}
		m = i18n.M("unread.join", m, u.Message())
	}
	if more > 0 {
		m = i18n.M("unread.join", m, i18n.M("report.unread.more", more))
	}
	return m
}

// coverage counts the checks that were not done, or not completely: without it,
// "0 critical" reads as good news when nothing was looked at.
func coverage(r scan.Report) (i18n.Msg, bool) {
	done, part, none := 0, 0, 0
	for _, c := range r.Checks {
		switch {
		case c.Status == scan.NotChecked:
			none++
		case c.Status == scan.Partial || c.Missing > 0:
			part++
		case c.Status != scan.NotApplicable:
			done++
		}
	}
	return i18n.M("report.coverage", done, part, none), part+none > 0
}
