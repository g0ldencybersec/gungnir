package runner

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/g0ldencybersec/gungnir/pkg/types"
)

// newTestRunner builds a runner with no logs, collecting delivered domains.
func newTestRunner(options *Options) (*Runner, func() []string) {
	var mu sync.Mutex
	var got []string
	if options.OnDomain == nil {
		options.OnDomain = func(domain string) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, domain)
		}
	}
	r := &Runner{
		options:        options,
		fetchPolicies:  defaultFetchPolicies,
		recent:         newRecentSet(recentMaxSize, recentMaxAge),
		entryTasksChan: make(chan types.EntryTask, 1),
	}
	return r, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

func noInfo() types.CertificateInfo { return types.CertificateInfo{} }

func TestOnDomainFiltersNormalizesAndDedupes(t *testing.T) {
	r, got := newTestRunner(&Options{})
	r.SetRootDomains([]string{"Example.com", "", "  "})

	// CN repeated in the SANs, a wildcard, mixed case and an unrelated name.
	r.handleCert("www.example.com", []string{"www.example.com", "*.example.com", "API.Example.com", "other.net"}, nil, noInfo)
	// The final cert for the same precert, and the same cert in another log.
	r.handleCert("www.example.com", []string{"www.example.com", "api.example.com"}, nil, noInfo)

	want := []string{"www.example.com", "example.com", "api.example.com"}
	if !slices.Equal(got(), want) {
		t.Errorf("got %v, want %v", got(), want)
	}
}

func TestOnDomainUnfilteredWithoutRootList(t *testing.T) {
	r, got := newTestRunner(&Options{})
	r.handleCert("", []string{"a.example.com", "b.other.net"}, nil, noInfo)

	want := []string{"a.example.com", "b.other.net"}
	if !slices.Equal(got(), want) {
		t.Errorf("got %v, want %v", got(), want)
	}
}

func TestEmptyRootListMatchesNothing(t *testing.T) {
	r, got := newTestRunner(&Options{})
	r.SetRootDomains(nil)
	r.handleCert("a.example.com", []string{"b.other.net"}, nil, noInfo)

	if len(got()) != 0 {
		t.Errorf("got %v, want nothing", got())
	}
}

// Run with -race: replacing the root list while scanners read it used to be
// a concurrent map read and write.
func TestSetRootDomainsWhileScanning(t *testing.T) {
	r, _ := newTestRunner(&Options{OnDomain: func(string) {}})
	r.SetRootDomains([]string{"example.com"})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					r.handleCert("www.example.com", []string{"x.example.org"}, nil, noInfo)
				}
			}
		}()
	}
	for i := range 200 {
		r.SetRootDomains([]string{"example.com", "example.org", string(rune('a'+i%26)) + ".test"})
	}
	close(stop)
	wg.Wait()
}

func TestRecentSetRotates(t *testing.T) {
	s := newRecentSet(2, time.Hour)
	if s.seen("a") {
		t.Error("a reported seen on first sight")
	}
	if !s.seen("a") {
		t.Error("a not remembered")
	}
	s.seen("b") // cur is now full: the next call rotates
	s.seen("c")
	if !s.seen("a") {
		t.Error("a forgotten after one rotation")
	}
	s.seen("d") // second rotation drops the generation holding a
	s.seen("e")
	s.seen("f")
	if s.seen("a") {
		t.Error("a still remembered after two rotations")
	}

	aged := newRecentSet(100, time.Millisecond)
	aged.seen("a")
	time.Sleep(5 * time.Millisecond)
	aged.seen("b") // rotates by age
	time.Sleep(5 * time.Millisecond)
	aged.seen("c") // rotates again
	if aged.seen("a") {
		t.Error("a still remembered after ageing out")
	}
}

func TestEnqueueGivesUpOnCancel(t *testing.T) {
	r, _ := newTestRunner(&Options{})
	if !r.enqueue(context.Background(), types.EntryTask{}) {
		t.Fatal("enqueue failed with room in the queue")
	}

	// The queue is now full and nobody is reading it.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan bool)
	go func() { done <- r.enqueue(ctx, types.EntryTask{}) }()

	select {
	case ok := <-done:
		if ok {
			t.Error("enqueue reported success on a full queue")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("enqueue blocked after cancel")
	}
}

func TestRunContextReturnsOnCancel(t *testing.T) {
	r, _ := newTestRunner(&Options{})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.RunContext(ctx)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunContext did not return after cancel")
	}
}

func TestWatcherReloadsRootList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "roots.txt")
	if err := os.WriteFile(path, []byte("example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}

	r, _ := newTestRunner(&Options{RootList: path, WatchFile: true})
	if err := r.loadRootDomains(); err != nil {
		t.Fatal(err)
	}
	if err := r.setupFileWatcher(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.RunContext(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitForRoot := func(root string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !r.roots()[root] {
			if time.Now().After(deadline) {
				t.Fatalf("root list never picked up %s", root)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Give the watcher goroutine a moment to start.
	time.Sleep(100 * time.Millisecond)

	// Appending in place.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("example.org\n")
	f.Close()
	waitForRoot("example.org")

	// Replacing the file with a rename, as editors and atomic writes do.
	tmp := filepath.Join(dir, "roots.txt.tmp")
	if err := os.WriteFile(tmp, []byte("example.com\nexample.org\nexample.net\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	waitForRoot("example.net")

	// And the watch must survive the rename.
	if err := os.WriteFile(tmp, []byte("example.io\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	waitForRoot("example.io")
}

func TestPlanChunks(t *testing.T) {
	cases := []struct {
		start, end int64
		max        int
		want       []chunk
	}{
		{0, 0, 4, nil},
		{10, 5, 4, nil},
		{100, 120, 4, []chunk{{100, 120}}},
		{0, 256, 4, []chunk{{0, 256}}},
		{250, 300, 4, []chunk{{250, 256}, {256, 300}}},
		{250, 2000, 3, []chunk{{250, 256}, {256, 512}, {512, 768}}},
		{250, 2000, 1, []chunk{{250, 256}}},
		{512, 1024, 4, []chunk{{512, 768}, {768, 1024}}},
	}
	for _, c := range cases {
		if got := planChunks(c.start, c.end, c.max); !slices.Equal(got, c.want) {
			t.Errorf("planChunks(%d, %d, %d) = %v, want %v", c.start, c.end, c.max, got, c.want)
		}
	}
}

func TestBackoffRamps(t *testing.T) {
	var b backoff

	// Repeated failures double the wait up to the cap.
	want := []time.Duration{2, 4, 8, 16, 32, 60, 60}
	for i, w := range want {
		if got := b.failure(); got != w*time.Second {
			t.Errorf("failure %d: wait %s, want %s", i+1, got, w*time.Second)
		}
	}

	// A success eases it off rather than resetting it.
	b.success()
	if got := b.failure(); got != 60*time.Second {
		t.Errorf("after one success: wait %s, want 1m0s", got)
	}

	// Enough successes bring it all the way back down.
	for range 10 {
		b.success()
	}
	if got := b.failure(); got != 2*time.Second {
		t.Errorf("after recovery: wait %s, want 2s", got)
	}

	// An occasional failure between successes stays quick.
	b.success()
	if got := b.failure(); got != 2*time.Second {
		t.Errorf("occasional failure: wait %s, want 2s", got)
	}
}
