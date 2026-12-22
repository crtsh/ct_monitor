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

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/valyala/fasthttp"

	"go.uber.org/zap"
)

// ingestionPageHead mirrors the styling of crt.sh's /monitored-logs page
// (see https://github.com/crtsh/certwatch_db/blob/master/fnc/web_apis.fnc).
const ingestionPageHead = `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.0 Transitional//EN">
<HTML>
<HEAD>
  <META http-equiv="Content-Type" content="text/html; charset=UTF-8">
  <TITLE>crt.sh | %s Ingestion Statistics</TITLE>
  <LINK href="//fonts.googleapis.com/css2?family=DM+Sans:ital,wght@0,400;0,500;0,600;0,700;1,700&family=Urbanist:wght@700&family=Roboto+Mono&display=swap" rel="stylesheet">
  <STYLE type="text/css">
    table tr:nth-child(2n+5) {
      background: #E7E7E7
    }
    a {
      color: #015258;
      text-decoration: underline;
      white-space: nowrap;
    }
    body {
      font: 12pt "DM Sans", sans-serif;
      padding-top: 10px;
      text-align: center
    }
    span {
      border-radius: 10px
    }
    span.crtsh {
      background-color: #015258;
      color: #FFFFFF;
      font: bold 30px "Urbanist", sans-serif;
      padding: 2px 20px;
      border-radius: 6px
    }
    span.title {
      color: #333132;
      font: bold 30px "Urbanist", sans-serif;
      padding: 10px 12px
    }
    .header {
      position: relative;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 32px;
      flex-wrap: wrap
    }
    table {
      border-collapse: collapse;
      color: #222222;
      font: 10pt "DM Sans", sans-serif;
      margin-left: auto;
      margin-right: auto
    }
    td, th {
      border: 1px solid #CCCCCC;
      padding: 0px 2px;
      text-align: left;
      vertical-align: top
    }
    table.identities td {
      font: 9pt "DM Mono", monospace;
      padding: 4px 8px
    }
    table.identities.compact td {
      font-size: 8pt;
      padding: 0 8px
    }
    table.identities.compact th {
      font-size: 9pt
    }
    td.heading {
      border: none;
      color: #888888;
      font: 12pt "DM Sans", sans-serif;
      padding-top: 20px;
      text-align: center
    }
    .copyright {
      font: 8pt "DM Sans", sans-serif;
      color: #000000;
      text-align: center
    }
    .copyright a {
      color: #015258
    }
    .small {
      font: 8pt "DM Sans", sans-serif;
      color: #888888
    }
  </STYLE>
</HEAD>
<BODY>
  <DIV class="header">
    <A style="text-decoration:none" href="https://crt.sh/"><SPAN class="crtsh">crt.sh</SPAN></A>
  <SPAN class="title">Ingestion Statistics</SPAN>
  </DIV>
`

const ingestionPageFoot = `
  <BR><BR><BR>
  <P class="copyright">&copy; <A href="//sectigo.com/">Sectigo</A> Limited 2015-2026. All rights reserved.</P>
</BODY>
</HTML>`

// ingestion shows, for each (non-test) log, its backlog and how many entries
// have been written to the database over each of stats.Windows.  Logs are
// listed in ingestion priority order (by START_INCLUSIVE, oldest first,
// treating logs that start less than 1 month apart as equal; see
// ct.LogInfo.PriorityGroup), then by backlog (largest first).
func ingestion(ctx *fasthttp.RequestCtx) {
	ctx.SetUserValue("level", zap.InfoLevel)
	ctx.SetUserValue("msg", "Ingestion statistics")

	now := time.Now()
	ingested := stats.Ingested(now)
	logInfo := ct.GetLogInfo()
	noCounts := make([]int64, len(stats.Windows))

	ids := make([]int, 0, len(logInfo))
	for id, li := range logInfo {
		if !li.IsTestLog {
			ids = append(ids, id)
		}
	}
	for id := range ingested {
		if _, ok := logInfo[id]; !ok {
			ids = append(ids, id)
		}
	}
	backlogs := make(map[int]int64, len(ids)) // -1 if not known.
	for _, id := range ids {
		if ingested[id] == nil {
			ingested[id] = noCounts
		}
		backlogs[id] = backlog(id, logInfo[id])
	}
	priorityGroup := func(id int) int64 {
		if li, ok := logInfo[id]; ok {
			return li.PriorityGroup
		}
		return ct.NoPriorityGroup // No longer in the log list.
	}
	slices.SortFunc(ids, func(a, b int) int {
		if c := cmp.Compare(priorityGroup(a), priorityGroup(b)); c != 0 {
			return c
		}
		if c := cmp.Compare(backlogs[b], backlogs[a]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})

	var sb strings.Builder
	fmt.Fprintf(&sb, ingestionPageHead, html.EscapeString(config.ApplicationName))
	fmt.Fprintf(&sb, `  <TABLE class="identities compact">
    <TR><TD colspan="%d" class="heading">Entries written to the database (as at %s UTC):<BR><SPAN class="small">Entries buffered: %d (budget: %d)</SPAN></TD></TR>
    <TR>
      <TH rowspan="2">URL</TH>
      <TH rowspan="2">Start Inclusive<BR><SPAN class="small">(UTC)</SPAN></TH>
      <TH rowspan="2">End Exclusive<BR><SPAN class="small">(UTC)</SPAN></TH>
      <TH colspan="2">Entries</TH>`, 5+2*len(stats.Windows), now.UTC().Format(time.DateTime), ct.BufferedEntries(), config.Config.CTLogs.MaxBufferedEntries)
	for _, w := range stats.Windows {
		fmt.Fprintf(&sb, `
      <TH colspan="2" style="border-left:2px solid black">%s</TH>`, windowLabel(w))
	}
	sb.WriteString(`
    </TR>
    <TR>
      <TH>Tree Size</TH>
      <TH>Backlog</TH>`)
	for range stats.Windows {
		sb.WriteString(`
      <TH style="border-left:2px solid black">Entries</TH>
      <TH>Per Second</TH>`)
	}
	sb.WriteString(`
    </TR>`)

	totals := make([]int64, len(stats.Windows))
	var totalBacklog int64
	for _, id := range ids {
		li := logInfo[id]
		url := li.Url
		if url == "" {
			url = fmt.Sprintf("ct_log_id=%d", id)
		}
		fmt.Fprintf(&sb, `
    <TR>
      <TD><A title="%s">%s</A></TD>
      <TD>%s</TD>
      <TD>%s</TD>`, html.EscapeString(url), html.EscapeString(truncateURL(url)), formatTimestamp(li.StartInclusive), formatTimestamp(li.EndExclusive))
		if backlog := backlogs[id]; backlog >= 0 {
			totalBacklog += backlog
			fmt.Fprintf(&sb, `
      <TD>%d</TD>
      <TD>%d</TD>`, li.TreeSize, backlog)
		} else {
			sb.WriteString(`
      <TD></TD>
      <TD></TD>`)
		}
		for w, window := range stats.Windows {
			n := ingested[id][w]
			totals[w] += n
			sb.WriteString(countCells(n, window))
		}
		sb.WriteString(`
    </TR>`)
	}

	sb.WriteString(`
    <TR>
      <TD colspan="3" style="border:0px"></TD>
      <TD>TOTAL</TD>`)
	fmt.Fprintf(&sb, `
      <TD>%d</TD>`, totalBacklog)
	for w, window := range stats.Windows {
		sb.WriteString(countCells(totals[w], window))
	}
	sb.WriteString(`
    </TR>
  </TABLE>`)
	sb.WriteString(ingestionPageFoot)

	ctx.SetContentType("text/html; charset=utf-8")
	ctx.SetBody(utils.S2B(sb.String()))
}

func formatTimestamp(ts pgtype.Timestamp) string {
	if !ts.Valid {
		return ""
	}
	return ts.Time.Format(time.DateTime)
}

// backlog is calculated as on /monitored-logs, but using the latest ingested
// entry_id observed in memory when available.  It returns -1 if the log's tree
// size is not known.
func backlog(id int, li ct.LogInfo) int64 {
	if li.TreeSize <= 0 {
		return -1
	}
	latest := li.LatestStoredEntryID
	if ingestedLatest, ok := stats.LatestIngestedEntryID(id); ok {
		latest = max(latest, ingestedLatest)
	}
	return max(li.TreeSize-latest-1, 0)
}

// truncateURL abbreviates long URLs in the same way as /monitored-logs.
func truncateURL(url string) string {
	if len(url) <= 48 {
		return url
	}
	return strings.TrimRight(url[:48], ".") + "..."
}

func windowLabel(d time.Duration) string {
	if d >= time.Hour {
		return fmt.Sprintf("%d hour", int(d/time.Hour))
	}
	return fmt.Sprintf("%d min", int(d/time.Minute))
}

func countCells(n int64, window time.Duration) string {
	return fmt.Sprintf(`
      <TD style="border-left:2px solid black">%d</TD>
      <TD>%.1f</TD>`, n, float64(n)/window.Seconds())
}
