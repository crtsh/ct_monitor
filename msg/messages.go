package msg

import (
	"crypto/sha256"
	"sync"
	"time"

	"github.com/google/certificate-transparency-go/x509"
)

type NewLogEntry struct {
	CtLogID          int
	EntryID          int64
	EntryTimestamp   time.Time
	DerCert          []byte
	Cert             *x509.Certificate
	Sha256Cert       [sha256.Size]byte
	Sha256IssuerCert [sha256.Size]byte
	IssuerVerified   bool
}

var (
	ShutdownWG sync.WaitGroup
	WriterChan chan NewLogEntry
)

func init() {
	// Kept small so that queued entries are prioritized by the writer queue
	// (see EnqueueForWriter) rather than sitting in a large FIFO buffer.
	WriterChan = make(chan NewLogEntry, 1024)
}
