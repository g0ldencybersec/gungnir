package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/g0ldencybersec/gungnir/pkg/utils"
	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/nats-io/nats.go"

	"github.com/fsnotify/fsnotify"
	"github.com/g0ldencybersec/gungnir/pkg/types"
)

// Global variables
var (
	logListUrl = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"

	// defaultFetchPolicies is matched against the log's name.
	defaultFetchPolicies = map[string]fetchPolicy{
		"Google":        {interval: time.Millisecond * 1, parallel: 1},
		"Sectigo":       {interval: time.Second * 1, parallel: 4},
		"Let's Encrypt": {interval: time.Second * 1, parallel: 4},
		"DigiCert":      {interval: time.Second * 1, parallel: 4},
		"TrustAsia":     {interval: time.Second * 1, parallel: 1},
	}
	fallbackFetchPolicy = fetchPolicy{interval: time.Second, parallel: 2}
)

// fetchPolicy is how hard an RFC 6962 log is polled.
type fetchPolicy struct {
	// interval is the time between polls.
	interval time.Duration
	// parallel is the most get-entries requests sent at once when the log
	// is further ahead than one request can cover. Logs cap a response at
	// entryChunk entries, so a busy log can't be followed one request at a
	// time.
	parallel int
}

// chunk is a range of log entries, [start, end).
type chunk struct{ start, end int64 }

// planChunks splits [start, end) into at most max ranges that each stop at a
// multiple of entryChunk, which is where logs cut a get-entries response.
func planChunks(start, end int64, max int) []chunk {
	var chunks []chunk
	for start < end && len(chunks) < max {
		stop := min((start/entryChunk+1)*entryChunk, end)
		chunks = append(chunks, chunk{start, stop})
		start = stop
	}
	return chunks
}

const (
	// logListRefreshInterval is how often the log list is re-fetched so a
	// long-running process picks up newly added logs.
	logListRefreshInterval = 6 * time.Hour

	// A failed request to a log is retried after backoffMin. Each further
	// failure doubles the wait, up to backoffMax; each success halves it.
	backoffMin = 2 * time.Second
	backoffMax = 60 * time.Second

	// entryChunk is the most entries the RFC 6962 logs return per request.
	// They also end a response at a multiple of it.
	entryChunk = 256

	// parallelRecovery is how many clean polls in a row it takes to add
	// back one parallel request after an error halved them.
	parallelRecovery = 10

	// watchDebounce groups a burst of writes to the root list into one reload.
	watchDebounce = 250 * time.Millisecond

	// natsFlushTimeout bounds the final flush of buffered publishes.
	natsFlushTimeout = 5 * time.Second

	// Recently emitted names are remembered for between one and two of
	// these periods (or until this many names have been seen).
	recentMaxAge  = time.Hour
	recentMaxSize = 200_000
)

type Runner struct {
	options          *Options
	logClients       []types.CtLog
	staticLogClients []types.StaticCtLog

	// rootDomains is replaced as a whole and never modified in place, so
	// the scanners can read it while SetRootDomains swaps in a new list.
	rootDomains atomic.Pointer[map[string]bool]
	// filterRoots is set once a root list has been configured, even an
	// empty one.
	filterRoots atomic.Bool

	fetchPolicies  map[string]fetchPolicy
	entryTasksChan chan types.EntryTask
	watcher        *fsnotify.Watcher
	outputMutex    sync.Mutex
	natsConn       *nats.Conn
	recent         *recentSet
}

// SetRootDomains replaces the root domains that discovered names are
// filtered against. It is safe to call at any time, including while the
// runner is scanning, and takes effect immediately without restarting it.
func (r *Runner) SetRootDomains(domains []string) {
	roots := make(map[string]bool, len(domains))
	for _, domain := range domains {
		if domain = utils.NormalizeDomain(domain); domain != "" {
			roots[domain] = true
		}
	}
	r.rootDomains.Store(&roots)
	r.filterRoots.Store(true)
}

// roots returns the current root domains. The map must not be modified.
func (r *Runner) roots() map[string]bool {
	if roots := r.rootDomains.Load(); roots != nil {
		return *roots
	}
	return nil
}

func (r *Runner) loadRootDomains() error {
	if r.options.RootList == "" {
		return nil
	}

	file, err := os.Open(r.options.RootList)
	if err != nil {
		return fmt.Errorf("failed to open root domains file: %v", err)
	}
	defer file.Close()

	var domains []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		domains = append(domains, scanner.Text())
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading root domains file: %v", err)
	}

	r.SetRootDomains(domains)
	return nil
}

// setupFileWatcher watches the directory holding the root list rather than
// the file itself, so the watch survives the file being replaced by a rename
// (editors and atomic writes do this).
func (r *Runner) setupFileWatcher() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}

	if err := watcher.Add(filepath.Dir(r.options.RootList)); err != nil {
		watcher.Close()
		return err
	}

	r.watcher = watcher
	return nil
}

// watchRootList reloads the root list when the file changes. Scanning is not
// interrupted: the new list simply replaces the old one.
func (r *Runner) watchRootList(ctx context.Context) {
	target := filepath.Clean(r.options.RootList)

	var timer *time.Timer
	var reload <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case event, ok := <-r.watcher.Events:
			if !ok {
				return
			}
			if filepath.Clean(event.Name) != target || event.Op&(fsnotify.Write|fsnotify.Create) == 0 {
				continue
			}
			// A single save can be many writes: wait for them to settle.
			if timer == nil {
				timer = time.NewTimer(watchDebounce)
			} else {
				timer.Reset(watchDebounce)
			}
			reload = timer.C
		case <-reload:
			reload = nil
			if err := r.loadRootDomains(); err != nil {
				log.Printf("Error reloading domains: %v", err)
				continue
			}
			fmt.Fprintf(os.Stderr, "Reloaded root domains: %d loaded\n", len(r.roots()))
		case err, ok := <-r.watcher.Errors:
			if !ok {
				return
			}
			log.Printf("Watcher error: %v", err)
		}
	}
}

// fetchLogs downloads the log list once and builds clients for both kinds of
// log. A failure to parse the static logs is not fatal.
func fetchLogs() ([]types.CtLog, []types.StaticCtLog, error) {
	body, err := utils.FetchLogList(logListUrl)
	if err != nil {
		return nil, nil, err
	}

	logs, err := utils.LogsFromJSON(body)
	if err != nil {
		return nil, nil, err
	}

	staticLogs, err := utils.StaticLogsFromJSON(body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to populate static logs: %v\n", err)
		staticLogs = nil
	}

	return logs, staticLogs, nil
}

func NewRunner(options *Options) (*Runner, error) {
	runner := &Runner{
		options:       options,
		fetchPolicies: defaultFetchPolicies,
		recent:        newRecentSet(recentMaxSize, recentMaxAge),
	}

	if options.RootDomains != nil {
		runner.SetRootDomains(options.RootDomains)
	}

	if err := runner.loadRootDomains(); err != nil {
		return nil, fmt.Errorf("failed to load root domains: %v", err)
	}

	// Verify that we have root domains if output directory is specified
	if options.OutputDir != "" && len(runner.roots()) == 0 {
		return nil, fmt.Errorf("output directory specified but no root domains loaded")
	}

	if options.WatchFile && options.RootList == "" {
		return nil, fmt.Errorf("watching for updates requires a root domain file")
	}

	// A half-configured NATS output used to fall back to stdout silently.
	if (options.NatsSubject == "") != (options.NatsUrl == "") {
		return nil, fmt.Errorf("NATS output needs both a subject and a URL")
	}
	if options.NatsCredFile != "" && options.NatsUrl == "" {
		return nil, fmt.Errorf("NATS credentials given without a NATS subject and URL")
	}

	var err error
	runner.logClients, runner.staticLogClients, err = fetchLogs()
	if err != nil {
		return nil, fmt.Errorf("failed to populate logs: %v", err)
	}

	runner.entryTasksChan = make(chan types.EntryTask, max(len(runner.logClients), 1)*100)

	// NATS setup if needed
	if options.NatsUrl != "" {
		natsOptions := []nats.Option{
			// Keep trying to reconnect for as long as we are running,
			// instead of giving up and leaving a scanner that can't publish.
			nats.MaxReconnects(-1),
			nats.ReconnectWait(2 * time.Second),
			nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
				log.Printf("NATS disconnected: %v", err)
			}),
			nats.ReconnectHandler(func(nc *nats.Conn) {
				log.Printf("NATS reconnected to %s", nc.ConnectedUrl())
			}),
		}
		if options.NatsCredFile != "" {
			natsOptions = append(natsOptions, nats.UserCredentials(options.NatsCredFile))
		}

		nc, err := nats.Connect(options.NatsUrl, natsOptions...)
		if err != nil {
			return nil, fmt.Errorf("failed to make nats connection: %v", err)
		}
		runner.natsConn = nc
	}

	// Set up last so nothing is left running if an earlier step fails.
	if options.WatchFile {
		if err := runner.setupFileWatcher(); err != nil {
			if runner.natsConn != nil {
				runner.natsConn.Close()
			}
			return nil, fmt.Errorf("failed to setup file watcher: %v", err)
		}
	}

	return runner, nil
}

// Run scans until the process receives SIGINT or SIGTERM. Programs that
// embed the runner and handle signals themselves should use RunContext.
func (r *Runner) Run() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		fmt.Fprintf(os.Stderr, "Shutdown signal received\n")
	}()

	r.RunContext(ctx)
}

// RunContext scans until ctx is cancelled, then waits for every goroutine it
// started, flushes any buffered NATS publishes and returns. A Runner can
// only be run once.
func (r *Runner) RunContext(ctx context.Context) {
	var wg sync.WaitGroup
	spawn := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	if r.watcher != nil {
		spawn(func() { r.watchRootList(ctx) })
	}

	// Start entry workers
	for range max(len(r.logClients), 4) {
		spawn(func() { r.entryWorker(ctx) })
	}

	// Start a scanner for every log we are not already following. Only this
	// goroutine touches the set, and only it adds to the WaitGroup.
	following := make(map[string]bool)
	startScans := func(logs []types.CtLog, staticLogs []types.StaticCtLog) (started int) {
		for _, ctl := range logs {
			key := "rfc6962:" + ctl.Client.BaseURI()
			if following[key] {
				continue
			}
			following[key] = true
			spawn(func() { r.scanLog(ctx, ctl) })
			started++
		}
		for _, staticLog := range staticLogs {
			key := "static:" + staticLog.MonitoringURL
			if following[key] {
				continue
			}
			following[key] = true
			spawn(func() { r.scanStaticLog(ctx, staticLog) })
			started++
		}
		return started
	}
	startScans(r.logClients, r.staticLogClients)

	// Pick up logs added to the log list while we are running.
	refresh := time.NewTicker(logListRefreshInterval)
	defer refresh.Stop()

refreshLoop:
	for {
		select {
		case <-ctx.Done():
			break refreshLoop
		case <-refresh.C:
			logs, staticLogs, err := fetchLogs()
			if err != nil {
				log.Printf("Error refreshing log list: %v", err)
				continue
			}
			if started := startScans(logs, staticLogs); started > 0 {
				fmt.Fprintf(os.Stderr, "Log list refreshed: following %d new logs\n", started)
			}
		}
	}

	wg.Wait()

	if r.watcher != nil {
		r.watcher.Close()
	}
	if r.natsConn != nil {
		// Publishes are buffered: flush them before closing.
		if err := r.natsConn.FlushTimeout(natsFlushTimeout); err != nil {
			log.Printf("Error flushing NATS: %v", err)
		}
		r.natsConn.Close()
	}
	fmt.Fprintf(os.Stderr, "Gracefully shutdown all routines\n")
}

// backoff is the ramping retry delay for one log. Repeated failures wait
// longer and longer; it eases off again as requests start succeeding, so a
// log that fails now and then is retried quickly while one that is down or
// rate limiting us is left alone for up to backoffMax at a time.
type backoff struct {
	wait time.Duration
}

// failure returns how long to wait before the next attempt.
func (b *backoff) failure() time.Duration {
	b.wait = min(max(b.wait*2, backoffMin), backoffMax)
	return b.wait
}

// success eases the delay off. It halves rather than resets, so one good
// response in the middle of a run of failures doesn't start the ramp again
// from the bottom.
func (b *backoff) success() {
	b.wait /= 2
	if b.wait < backoffMin {
		b.wait = 0
	}
}

// sleep waits for d, returning false early if ctx is cancelled.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// enqueue hands a batch of entries to the entry workers. It returns false if
// ctx was cancelled first, so a full queue can't block shutdown.
func (r *Runner) enqueue(ctx context.Context, task types.EntryTask) bool {
	select {
	case r.entryTasksChan <- task:
		return true
	case <-ctx.Done():
		return false
	}
}

func (r *Runner) entryWorker(ctx context.Context) {
	for {
		select {
		case task := <-r.entryTasksChan:
			r.processEntries(task.Entries, task.Index)
		case <-ctx.Done():
			return // Context cancelled, terminate the goroutine
		}
	}
}

func (r *Runner) scanLog(ctx context.Context, ctl types.CtLog) {
	policy := fallbackFetchPolicy
	for key, p := range r.fetchPolicies {
		if strings.Contains(ctl.Name, key) {
			policy = p
			break
		}
	}

	// Errors halve the number of parallel requests and lengthen the retry
	// delay; both recover as the log starts answering again.
	var retry backoff
	parallel := policy.parallel
	cleanPolls := 0

	// Is this a google log?
	IsGoogleLog := strings.Contains(ctl.Name, "Google")

	var start, end int64

	// Keep trying until we get an initial STH: a log that is down when we
	// start should be followed once it comes back, not abandoned.
	for attempt := 1; ; attempt++ {
		err := r.fetchAndUpdateSTH(ctx, ctl, &end)
		if err == nil {
			break
		}
		if r.options.Verbose {
			fmt.Fprintf(os.Stderr, "Attempt %d: Failed to get initial STH for log %s: %v\n", attempt, ctl.Client.BaseURI(), err)
		}
		if !sleep(ctx, retry.failure()) {
			return
		}
	}
	retry.success()

	start = max(end-20, 0)

	ticker := time.NewTicker(policy.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if start >= end {
				if err := r.fetchAndUpdateSTH(ctx, ctl, &end); err != nil {
					if r.options.Verbose {
						fmt.Fprintf(os.Stderr, "Failed to update STH: %v\n", err)
					}
					if !sleep(ctx, retry.failure()) {
						return
					}
					continue
				}
				retry.success()
				if r.options.Debug {
					if end-start > 25 {
						fmt.Fprintf(os.Stderr, "%s is behind by: %d\n", ctl.Name, end-start)
					}
				}
				continue
			}

			// Work with google logs
			if IsGoogleLog {
				for start < end {
					batchEnd := start + 32
					if batchEnd > end {
						batchEnd = end
					}
					entries, err := ctl.Client.GetRawEntries(ctx, start, batchEnd)
					if err != nil {
						if r.options.Verbose {
							fmt.Fprintf(os.Stderr, "Error fetching entries for %s: %v\n", ctl.Name, err)
						}
						if !sleep(ctx, retry.failure()) {
							return
						}
						break // Break this loop on error, wait for the next ticker tick.
					}
					retry.success()

					if len(entries.Entries) == 0 {
						break // No more entries to process, break the loop.
					}
					if !r.enqueue(ctx, types.EntryTask{Entries: entries, Index: start}) {
						return
					}
					start += int64(len(entries.Entries))
				}
				continue // Continue with the outer loop.
			}

			// Non Google handler: when we are more than one response
			// behind, fetch several chunks at once.
			chunks := planChunks(start, end, parallel)
			responses := make([]*ct.GetEntriesResponse, len(chunks))
			errs := make([]error, len(chunks))

			var fetches sync.WaitGroup
			for i, c := range chunks {
				fetches.Add(1)
				go func() {
					defer fetches.Done()
					// get-entries takes an inclusive end.
					responses[i], errs[i] = ctl.Client.GetRawEntries(ctx, c.start, c.end-1)
				}()
			}
			fetches.Wait()

			// Take the responses in order, stopping at the first gap so
			// start only ever moves over entries we actually have.
			var fetchErr error
			for i, c := range chunks {
				if errs[i] != nil {
					fetchErr = errs[i]
					break
				}
				got := int64(len(responses[i].Entries))
				if got == 0 {
					break
				}
				if !r.enqueue(ctx, types.EntryTask{Entries: responses[i], Index: start}) {
					return
				}
				start += got
				if got < c.end-c.start {
					break // Short response: the later chunks don't follow on.
				}
			}

			if fetchErr == nil {
				retry.success()
				if cleanPolls++; cleanPolls >= parallelRecovery && parallel < policy.parallel {
					parallel++
					cleanPolls = 0
				}
				continue
			}

			if ctx.Err() != nil {
				return
			}
			wait := retry.failure()
			parallel = max(parallel/2, 1)
			cleanPolls = 0
			if r.options.Verbose {
				fmt.Fprintf(os.Stderr, "Error fetching entries for %s, retrying in %s: %v\n", ctl.Name, wait, fetchErr)
			}
			if !sleep(ctx, wait) {
				return
			}
		}
	}
}

func (r *Runner) fetchAndUpdateSTH(ctx context.Context, ctl types.CtLog, end *int64) error {
	wsth, err := ctl.Client.GetSTH(ctx)
	if err != nil {
		return err
	}
	*end = int64(wsth.TreeSize)
	return nil
}

// getStaticTreeEnd fetches the tree size from a static CT log's checkpoint
func (r *Runner) getStaticTreeEnd(ctx context.Context, client *types.StaticCtLog) (int64, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	checkpoint, err := client.Client.Fetcher().ReadEndpoint(fetchCtx, "checkpoint")
	if err != nil {
		return 0, fmt.Errorf("failed to read checkpoint: %w", err)
	}

	_, rest, found := strings.Cut(string(checkpoint), "\n")
	if !found {
		return 0, fmt.Errorf("invalid checkpoint format: no newline found")
	}

	size, _, found := strings.Cut(rest, "\n")
	if !found {
		return 0, fmt.Errorf("invalid checkpoint format: size line not found")
	}

	treeSize, err := strconv.ParseInt(size, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("failed to parse tree size '%s': %w", size, err)
	}

	return treeSize, nil
}

// scanStaticLog monitors a static/tiled CT log and processes entries. Errors
// are retried after a pause: it only returns when ctx is cancelled.
func (r *Runner) scanStaticLog(ctx context.Context, staticLog types.StaticCtLog) {
	var retry backoff

	// Get initial tree end
	var end int64
	for {
		var err error
		end, err = r.getStaticTreeEnd(ctx, &staticLog)
		if err == nil {
			break
		}
		if r.options.Verbose {
			fmt.Fprintf(os.Stderr, "Error getting tree size for static log %s: %v\n", staticLog.Name, err)
		}
		if !sleep(ctx, retry.failure()) {
			return
		}
	}
	retry.success()

	// Start slightly behind to catch recent entries
	start := max(end-200, 0)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		// Refresh the tree size right before reading. The last tile of a
		// growing log is a partial one, and logs stop serving a partial
		// tile once it fills up, so reading up to a stale size asks for a
		// tile that no longer exists.
		newEnd, err := r.getStaticTreeEnd(ctx, &staticLog)
		if err == nil && newEnd > end {
			end = newEnd
		}
		if err == nil {
			err = r.readStaticEntries(ctx, &staticLog, &start, end)
		}

		if err == nil {
			retry.success()
		} else {
			if ctx.Err() != nil {
				return
			}
			if r.options.Verbose {
				fmt.Fprintf(os.Stderr, "Error reading static log %s: %v\n", staticLog.Name, err)
			}
			// start keeps whatever progress was made, so the retry
			// resumes where this attempt stopped. A log that keeps
			// failing is retried less and less often.
			if !sleep(ctx, retry.failure()) {
				return
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// readStaticEntries processes entries [*start, end) of a static log. On
// error it leaves *start at the first entry that still needs processing.
func (r *Runner) readStaticEntries(ctx context.Context, staticLog *types.StaticCtLog, start *int64, end int64) error {
	if *start >= end {
		return nil
	}

	for i, entry := range staticLog.Client.UnauthenticatedTrimmedEntries(ctx, *start, end) {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		r.handleCert(entry.Subject.CommonName, entry.DNS, entry, func() types.CertificateInfo {
			return types.CertificateInfo{
				CommonName:   entry.Subject.CommonName,
				Organization: entry.Subject.Organization,
				SAN:          entry.DNS,
				Domains:      append([]string{entry.Subject.CommonName}, entry.DNS...),
				Source:       "static_ct",
			}
		})

		*start = i + 1
	}

	return staticLog.Client.Err()
}

func (r *Runner) processEntries(results *ct.GetEntriesResponse, start int64) {
	for i, entry := range results.Entries {
		index := start + int64(i)
		rle, err := ct.RawLogEntryFromLeaf(index, &entry)
		if err != nil {
			if r.options.Verbose {
				fmt.Fprintf(os.Stderr, "Failed to parse entry %d: %v\n", index, err)
			}
			continue // One bad entry shouldn't cost us the rest of the batch.
		}

		switch entryType := rle.Leaf.TimestampedEntry.EntryType; entryType {
		case ct.X509LogEntryType:
			r.logCertInfo(rle)
		case ct.PrecertLogEntryType:
			r.logPrecertInfo(rle)
		default:
			if r.options.Verbose {
				fmt.Fprintln(os.Stderr, "Unknown entry")
			}
		}
	}
}

func (r *Runner) logCertInfo(entry *ct.RawLogEntry) {
	parsedEntry, err := entry.ToLogEntry()
	if x509.IsFatal(err) || parsedEntry.X509Cert == nil {
		if r.options.Verbose {
			log.Printf("Process cert at index %d: <unparsed: %v>", entry.Index, err)
		}
		return
	}

	cert := parsedEntry.X509Cert
	r.handleCert(cert.Subject.CommonName, cert.DNSNames, cert, func() types.CertificateInfo {
		return utils.CertInfo(cert)
	})
}

func (r *Runner) logPrecertInfo(entry *ct.RawLogEntry) {
	parsedEntry, err := entry.ToLogEntry()
	if x509.IsFatal(err) || parsedEntry.Precert == nil {
		if r.options.Verbose {
			log.Printf("Process precert at index %d: <unparsed: %v>", entry.Index, err)
		}
		return
	}

	cert := parsedEntry.Precert.TBSCertificate
	r.handleCert(cert.Subject.CommonName, cert.DNSNames, cert, func() types.CertificateInfo {
		return utils.CertInfo(cert)
	})
}

// handleCert sends the names on one certificate to whichever output is
// configured. Every kind of log entry goes through here, so all of them
// respect the same options.
//
// fileData is what gets written in JSON output directory mode, and info
// builds the JSON printed in stdout mode; it is only called when needed.
func (r *Runner) handleCert(commonName string, dnsNames []string, fileData any, info func() types.CertificateInfo) {
	// The common name is nearly always repeated in the SANs.
	names := make([]string, 0, len(dnsNames)+1)
	seen := make(map[string]struct{}, len(dnsNames)+1)
	for _, name := range append([]string{commonName}, dnsNames...) {
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	if len(names) == 0 {
		return
	}

	roots := r.roots()

	switch {
	case r.options.OutputDir != "" && len(roots) > 0:
		// Output directory mode
		for _, name := range names {
			if err := r.writeToHostFile(name, fileData, roots); err != nil {
				if r.options.Verbose {
					log.Printf("Error writing to file for %s: %v", name, err)
				}
			}
		}

	case r.options.OnDomain != nil:
		// Callback mode: filtered only if a root list was configured
		r.deliver(names, roots, r.filterRoots.Load(), r.options.OnDomain)

	case r.natsConn != nil:
		// NATS mode: always filtered
		r.deliver(names, roots, true, func(domain string) {
			if err := r.natsConn.Publish(r.options.NatsSubject, []byte(domain)); err != nil {
				log.Printf("Error writing to NATs: %v", err)
			}
		})

	case len(roots) == 0:
		// Standard stdout output, no filtering: output all domains
		if r.options.JsonOutput {
			printJson(info())
			return
		}
		for _, name := range names {
			fmt.Println(name)
		}

	default:
		// Standard stdout output, filtered by root domains
		matched := false
		for _, name := range names {
			if !utils.IsSubdomain(utils.NormalizeDomain(name), roots) {
				continue
			}
			if !r.options.JsonOutput {
				fmt.Println(name)
			}
			matched = true
		}
		if matched && r.options.JsonOutput {
			printJson(info())
		}
	}
}

// deliver passes names to send for the machine-readable outputs. Names are
// normalized (lowercased, wildcard label removed), optionally filtered
// against the root domains, and dropped if they were delivered recently.
func (r *Runner) deliver(names []string, roots map[string]bool, filter bool, send func(domain string)) {
	for _, name := range names {
		domain := utils.NormalizeDomain(name)
		if domain == "" {
			continue
		}
		if filter && !utils.IsSubdomain(domain, roots) {
			continue
		}
		if r.recent.seen(domain) {
			continue
		}
		send(domain)
	}
}

func printJson(info types.CertificateInfo) {
	jsonData, err := json.Marshal(info)
	if err != nil {
		return
	}
	fmt.Println(string(jsonData))
}

func (r *Runner) writeToHostFile(hostname string, data interface{}, roots map[string]bool) error {
	// Find matching root domain
	matchingRoot, ok := utils.MatchRoot(utils.NormalizeDomain(hostname), roots)
	if !ok {
		return nil
	}

	// Create output directory if it doesn't exist
	if err := os.MkdirAll(r.options.OutputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %v", err)
	}

	// Sanitize root domain for filename
	safeRootDomain := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r
		case r >= 'A' && r <= 'Z':
			return r
		case r >= '0' && r <= '9':
			return r
		case r == '.' || r == '-' || r == '_':
			return r
		default:
			return '_'
		}
	}, matchingRoot)

	filePath := filepath.Join(r.options.OutputDir, safeRootDomain+".txt")

	// Use mutex to prevent concurrent file access
	r.outputMutex.Lock()
	defer r.outputMutex.Unlock()

	// Open file in append mode
	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("failed to open output file: %v", err)
	}
	defer f.Close()

	var output string
	if r.options.JsonOutput {
		jsonData, err := json.Marshal(struct {
			Hostname string      `json:"hostname"`
			Data     interface{} `json:"data"`
		}{
			Hostname: hostname,
			Data:     data,
		})
		if err != nil {
			return fmt.Errorf("failed to marshal JSON: %v", err)
		}
		output = string(jsonData) + "\n"
	} else {
		output = fmt.Sprintf("Hostname: %s\n", hostname)
	}

	if _, err := f.WriteString(output); err != nil {
		return fmt.Errorf("failed to write to file: %v", err)
	}

	return nil
}
