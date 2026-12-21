package server

import (
	"cmp"
	"fmt"
	"html"
	"slices"
	"strings"
	"time"

	"github.com/crtsh/ct_monitor/config"
	"github.com/crtsh/ct_monitor/ct"
	"github.com/crtsh/ct_monitor/stats"
	"github.com/crtsh/ct_monitor/utils"

	"github.com/valyala/fasthttp"

	"go.uber.org/zap"
)

// ingestion shows, for each log, how many entries have been written to the
// database over each of stats.Windows.  Logs are listed in ingestion priority
// order (earliest END_EXCLUSIVE first).
func ingestion(ctx *fasthttp.RequestCtx) {
	ctx.SetUserValue("level", zap.InfoLevel)
	ctx.SetUserValue("msg", "Ingestion statistics")

	now := time.Now()
	ingested := stats.Ingested(now)
	logInfo := ct.GetLogInfo()

	ids := make([]int, 0, len(logInfo))
	for id := range logInfo {
		ids = append(ids, id)
	}
	for id := range ingested {
		if _, ok := logInfo[id]; !ok {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b int) int {
		ea, eb := logInfo[a].EndExclusive, logInfo[b].EndExclusive
		switch {
		case ea.Valid && !eb.Valid:
			return -1
		case !ea.Valid && eb.Valid:
			return 1
		case ea.Valid && !ea.Time.Equal(eb.Time):
			return ea.Time.Compare(eb.Time)
		}
		return cmp.Compare(a, b)
	})

	var sb strings.Builder
	fmt.Fprintf(&sb, "<HTML><HEAD><TITLE>%s Ingestion Statistics</TITLE></HEAD><BODY>\n", config.ApplicationName)
	fmt.Fprintf(&sb, "<P>Entries written to the database, as at %s.</P>\n", now.UTC().Format(time.RFC3339))
	sb.WriteString("<TABLE border=\"1\" cellpadding=\"3\">\n<TR><TH>ID</TH><TH>URL</TH><TH>END_EXCLUSIVE</TH>")
	for _, w := range stats.Windows {
		fmt.Fprintf(&sb, "<TH>%s</TH><TH>/s</TH>", windowLabel(w))
	}
	sb.WriteString("</TR>\n")

	totals := make([]int64, len(stats.Windows))
	for _, id := range ids {
		li := logInfo[id]
		endExclusive := ""
		if li.EndExclusive.Valid {
			endExclusive = li.EndExclusive.Time.Format(time.DateTime)
		}
		fmt.Fprintf(&sb, "<TR><TD>%d</TD><TD>%s</TD><TD>%s</TD>", id, html.EscapeString(li.Url), endExclusive)
		counts := ingested[id]
		for w := range stats.Windows {
			var n int64
			if counts != nil {
				n = counts[w]
			}
			totals[w] += n
			sb.WriteString(countCells(n, stats.Windows[w]))
		}
		sb.WriteString("</TR>\n")
	}

	sb.WriteString("<TR><TH colspan=\"3\">Total</TH>")
	for w := range stats.Windows {
		sb.WriteString(countCells(totals[w], stats.Windows[w]))
	}
	sb.WriteString("</TR>\n</TABLE></BODY></HTML>")

	ctx.SetContentType("text/html; charset=utf-8")
	ctx.SetBody(utils.S2B(sb.String()))
}

func windowLabel(d time.Duration) string {
	if d >= time.Hour {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dm", int(d/time.Minute))
}

func countCells(n int64, window time.Duration) string {
	return fmt.Sprintf("<TD align=\"right\">%d</TD><TD align=\"right\">%.1f</TD>", n, float64(n)/window.Seconds())
}
