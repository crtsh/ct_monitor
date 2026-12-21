package ct

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/crtsh/ct_monitor/certwatch"
	"github.com/crtsh/ct_monitor/logger"
	"github.com/crtsh/ct_monitor/msg"

	"filippo.io/sunlight"

	"github.com/google/certificate-transparency-go/x509"

	"go.uber.org/zap"
)

func (ge *getEntries) callStaticGetEntries() {
	defer getEntriesWG.Done()

	// Get relevant log details.
	syncMutex.RLock()
	if ctlog[ge.ctLogID] == nil {
		panic(fmt.Errorf("ctlog[%d] unexpectedly nil", ge.ctLogID))
	}
	logURL := ctlog[ge.ctLogID].Url
	start := ge.start
	end := ge.end
	syncMutex.RUnlock()

	// Ensure the HTTP concurrency slot is released on all exit paths.
	httpSlotReleased := false
	releaseHTTPSlot := func() {
		if !httpSlotReleased {
			httpSlotReleased = true
			syncMutex.Lock()
			ctlog[ge.ctLogID].httpInFlight--
			syncMutex.Unlock()
		}
	}
	defer releaseHTTPSlot()

	var processedEntries []msg.NewLogEntry
	forceFullTile := false
	backoff := newGetEntriesBackoff()
	for {
		// Apply HTTP request rate-limiting.
		syncMutex.RLock()
		tt := ctlog[ge.ctLogID].rateLimiter
		syncMutex.RUnlock()
		if tt != nil {
			select {
			case <-tt.C:
			case <-ge.ctx.Done():
				return
			}
		}

		// Call this log's tile data API.
		isPartialTileURL, tileDataURL, tileStart := determineTileDataURL(logURL, start, end, forceFullTile)
		var httpRequest *http.Request
		var httpResponse *http.Response
		var body []byte
		nextEntryNumber := int64(-1)
		var err error
		var sleepFor time.Duration
		if httpRequest, err = http.NewRequestWithContext(ge.ctx, http.MethodGet, tileDataURL, nil); err != nil {
			logger.Logger.Error("http.NewRequest failed", zap.Error(err))
		} else {
			httpRequest.Header.Set("User-Agent", "github.com/crtsh/ct_monitor")
			if httpResponse, err = httpClientForURL(logURL).Do(httpRequest); err != nil {
				logger.Logger.Warn("Tile fetch failed", zap.String("tile_data_url", tileDataURL), zap.Error(err))
			} else {
				defer httpResponse.Body.Close()
				if httpResponse.StatusCode == http.StatusNotFound && isPartialTileURL {
					logger.Logger.Info("Partial tile no longer present; will retry with full tile URL", zap.String("tileDataURL", tileDataURL), zap.Int64("start", start), zap.Int64("end", end))
					forceFullTile = true
					sleepFor = 30 * time.Second
				} else if httpResponse.StatusCode != http.StatusOK {
					logger.Logger.Warn(fmt.Sprintf("HTTP %d", httpResponse.StatusCode), zap.Error(err), zap.String("logURL", logURL), zap.Int64("start", start), zap.Int64("end", end))
				} else if body, err = io.ReadAll(httpResponse.Body); err != nil {
					logger.Logger.Warn("io.ReadAll failed", zap.Error(err), zap.String("logURL", logURL), zap.Int64("start", start), zap.Int64("end", end))
				} else {
					logger.Logger.Debug("New Entries", zap.String("logURL", logURL), zap.Int64("start", start), zap.Int64("end", end))
					nextEntryNumber = ge.processNewStaticEntries(logURL, body, start, end, tileStart, &processedEntries)
				}
			}
		}

		// Check if a retry is needed.
		if nextEntryNumber == end+1 { // Tile data fetch request was successful.
			ge.reserveBufferedEntries()
			logger.Logger.Debug("Successful tile data fetch", zap.String("tileDataURL", tileDataURL), zap.Int64("start", start), zap.Int64("end", end))
			break
		} else if nextEntryNumber == -1 { // Tile data fetch request failed.
			if sleepFor == 0 { // i.e., not the "partial tile no longer present" case.
				sleepFor = backoff.Failed()
			}
			logger.Logger.Debug("Failed tile data fetch", zap.String("tileDataURL", tileDataURL), zap.Int64("start", start), zap.Int64("end", end), zap.Duration("retryIn", sleepFor))
		} else if nextEntryNumber <= end { // Tile data fetch request was truncated.
			sleepFor = backoff.Reset()
			start = nextEntryNumber
			logger.Logger.Debug("Truncated tile data fetch", zap.String("tileDataURL", tileDataURL), zap.Int64("start", start), zap.Int64("end", end))
		} else { // processNewStaticEntries processed more entries than expected!
			panic("Too many entries found in tile data response!")
		}

		// Don't count this call against the buffered entries budget while it's failing.
		ge.releaseBufferedEntries()
		if !ctxSleep(ge.ctx, sleepFor) {
			return
		}
	}

	// HTTP fetch complete — release the concurrency slot so the launcher can
	// start new fetches while this goroutine waits for serialization.
	releaseHTTPSlot()

	ge.writeEntries(processedEntries)
}

const TILE_HEIGHT = 8
const ENTRIES_PER_TILE = 1 << TILE_HEIGHT

func determineTileDataURL(logURL string, start, end int64, forceFullTile bool) (bool, string, int64) {
	tileNumber := start / ENTRIES_PER_TILE
	tileStart := tileNumber * ENTRIES_PER_TILE
	if nEntriesToFetch := end + 1 - tileStart; nEntriesToFetch < ENTRIES_PER_TILE && !forceFullTile {
		return true, fmt.Sprintf("%s/tile/data/%s.p/%d", logURL, tilePath(tileNumber), nEntriesToFetch), tileStart
	} else {
		return false, fmt.Sprintf("%s/tile/data/%s", logURL, tilePath(tileNumber)), tileStart
	}
}

func tilePath(tileNumber int64) string {
	const base = 1000
	str := fmt.Sprintf("%03d", tileNumber%base)
	for tileNumber >= base {
		tileNumber = tileNumber / base
		str = fmt.Sprintf("x%03d/%s", tileNumber%base, str)
	}
	return str
}

func (ge *getEntries) processNewStaticEntries(logURL string, body []byte, start, end, tileStart int64, processedEntries *[]msg.NewLogEntry) int64 {
	var err error
	var index int64

	// Loop through the entries.
	for index = tileStart; index <= end; index++ {
		var entry *sunlight.LogEntry
		if entry, body, err = sunlight.ReadTileLeaf(body); err != nil {
			logger.Logger.Error("Could not process entry", zap.Error(err), zap.String("logURL", logURL), zap.Int64("index", index))
			return index
		} else if index < start {
			logger.Logger.Debug("Skipping previously processed entry", zap.Int64("index", index))
			continue
		} else if entry.LeafIndex != index {
			logger.Logger.Error("Unexpected entry index", zap.String("logURL", logURL), zap.Int64("index", index), zap.Int64("entry.LeafIndex", entry.LeafIndex))
			return index
		}

		nle := msg.NewLogEntry{
			CtLogID: -1,
		}
		var issuerCert *x509.Certificate
		for i := len(entry.ChainFingerprints) - 1; i >= 0; i-- {
			// Look for the issuer certificate in the in-memory cache; if not found, look in the DB.
			addToCache := false
			nle.DerCert = certwatch.FetchIssuer(entry.ChainFingerprints[i])
			// If still not found, fetch the issuer certificate from the log.
			if nle.DerCert == nil {
				nle.DerCert = getChainCertificate(logURL, entry.ChainFingerprints[i])
				addToCache = true
			}
			if nle.DerCert == nil {
				logger.Logger.Error("Could not find chain certificate", zap.String("logURL", logURL), zap.Int64("index", entry.LeafIndex), zap.Time("timestamp", nle.EntryTimestamp))
				return index
			}
			nle.Sha256Cert = sha256.Sum256(nle.DerCert)
			nle.IssuerVerified = false
			if nle.Cert, err = x509.ParseCertificate(nle.DerCert); err != nil {
				logger.Logger.Warn("Could not parse chain certificate", zap.Error(err), zap.String("logURL", logURL), zap.Int64("index", entry.LeafIndex), zap.Time("timestamp", nle.EntryTimestamp))
				nle.Cert = nil
			} else if issuerCert != nil {
				if nle.Cert.CheckSignatureFrom(issuerCert) == nil {
					// Signature is valid, so pass the parent certificate's SHA-256 hash.
					nle.Sha256IssuerCert = sha256.Sum256(issuerCert.Raw)
					nle.IssuerVerified = true
				}
			}

			// If getChainCertificate was called, then cache this issuer certificate.
			if addToCache {
				var issuer certwatch.CachedIssuer
				issuer.Cert = nle.Cert
				certwatch.SetCachedIssuer(issuer, nle.Sha256Cert)
			}

			// This CA certificate is ready to be sent to the newEntriesWriter.
			*processedEntries = append(*processedEntries, nle)

			issuerCert = nle.Cert
		}

		// Process the certificate or precertificate entry.
		nle.CtLogID = ge.ctLogID
		nle.EntryID = entry.LeafIndex
		nle.EntryTimestamp = time.UnixMilli(entry.Timestamp).UTC()
		if entry.IsPrecert {
			nle.DerCert = entry.PreCertificate
		} else {
			nle.DerCert = entry.Certificate
		}
		nle.Sha256Cert = sha256.Sum256(nle.DerCert)
		nle.IssuerVerified = false
		if nle.Cert, err = x509.ParseCertificate(nle.DerCert); err != nil {
			logger.Logger.Warn("Could not parse certificate", zap.Error(err), zap.String("logURL", logURL), zap.Int64("index", nle.EntryID), zap.Time("timestamp", nle.EntryTimestamp))
			nle.Cert = nil
		} else if issuerCert != nil {
			if nle.Cert.CheckSignatureFrom(issuerCert) == nil {
				// Signature is valid, so pass the parent certificate's SHA-256 hash.
				nle.Sha256IssuerCert = sha256.Sum256(issuerCert.Raw)
				nle.IssuerVerified = true
			}
		}

		// TODO: Verify SCT signature.

		// This certificate or precertificate entry is ready to be sent to the newEntryWriter.
		*processedEntries = append(*processedEntries, nle)
	}

	return index
}

func getChainCertificate(logUrl string, sha256ChainCert [32]byte) []byte {
	var httpRequest *http.Request
	var httpResponse *http.Response
	var err error

	issuerURL := fmt.Sprintf("%s/issuer/%s", logUrl, hex.EncodeToString(sha256ChainCert[:]))
	if httpRequest, err = http.NewRequest(http.MethodGet, issuerURL, nil); err != nil {
		logger.Logger.Error("http.NewRequest failed", zap.Error(err))
	} else {
		httpRequest.Header.Set("User-Agent", "github.com/crtsh/ct_monitor")
		if httpResponse, err = httpClientForURL(logUrl).Do(httpRequest); err != nil {
			logger.Logger.Warn("Chain certificate fetch failed", zap.Error(err), zap.String("url", issuerURL))
		} else {
			defer httpResponse.Body.Close()
			var body []byte
			if httpResponse.StatusCode != http.StatusOK {
				logger.Logger.Warn(fmt.Sprintf("HTTP %d", httpResponse.StatusCode), zap.Error(err), zap.String("url", issuerURL))
			} else if ct := strings.SplitN(httpResponse.Header.Get("Content-Type"), ";", 2)[0]; ct != "application/pkix-cert" && ct != "application/octet-stream" {
				logger.Logger.Warn("Unexpected Content-Type", zap.String("wanted", "application/pkix-cert"), zap.String("got", ct))
			} else if body, err = io.ReadAll(httpResponse.Body); err != nil {
				logger.Logger.Warn("io.ReadAll failed", zap.Error(err), zap.String("url", issuerURL))
			} else {
				logger.Logger.Debug("Chain certificate fetched", zap.Error(err), zap.String("url", issuerURL))
				return body
			}
		}
	}

	return nil
}
