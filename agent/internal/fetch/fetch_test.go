package fetch_test

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"kube-secret-gateway-agent/internal/config"
	"kube-secret-gateway-agent/internal/fetch"
	"kube-secret-gateway-agent/internal/gateway"
	"kube-secret-gateway-agent/internal/gwtest"
)

const (
	certV1 = "-----BEGIN CERTIFICATE-----\nV1\n-----END CERTIFICATE-----\n"
	keyV1  = "-----BEGIN PRIVATE KEY-----\nV1\n-----END PRIVATE KEY-----\n"
	certV2 = "-----BEGIN CERTIFICATE-----\nV2\n-----END CERTIFICATE-----\n"
	keyV2  = "-----BEGIN PRIVATE KEY-----\nV2\n-----END PRIVATE KEY-----\n"
)

type harness struct {
	t        *testing.T
	gw       *gwtest.Gateway
	cfg      *config.Config
	runner   *fetch.Runner
	dir      string // installed files
	stateDir string
	exposure config.Exposure
	// marker is appended to by the default onChangeCommand.
	marker       string
	passwordFile string
	logs         *strings.Builder
}

// defaultTargets installs tls.crt and tls.key into $DIR.
const defaultTargets = `      - key: tls.crt
        path: $DIR/tls.crt
        mode: "0644"
      - key: tls.key
        path: $DIR/tls.key`

// newHarness starts a fake gateway serving one exposure with tls.crt and
// tls.key, and a runner configured to install both.
func newHarness(t *testing.T, extra ...string) *harness {
	t.Helper()
	return newHarnessWithTargets(t, defaultTargets, extra...)
}

// newHarnessWithTargets is newHarness with other targets for my-cert. $DIR in
// targets is replaced with the install directory.
func newHarnessWithTargets(t *testing.T, targets string, extra ...string) *harness {
	t.Helper()
	h := &harness{t: t, logs: &strings.Builder{}}
	h.gw = gwtest.New()
	t.Cleanup(h.gw.Close)
	h.gw.Set("my-cert", gwtest.Exposure{
		Username: "fetcher",
		Password: "correct horse battery staple",
		Values:   map[string][]byte{"tls.crt": []byte(certV1), "tls.key": []byte(keyV1), "ca.crt": []byte("CA")},
	})

	root := t.TempDir()
	h.dir = filepath.Join(root, "ssl")
	if err := os.MkdirAll(h.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.stateDir = filepath.Join(root, "state")
	h.marker = filepath.Join(root, "reloads")

	h.passwordFile = filepath.Join(root, "password")
	if err := os.WriteFile(h.passwordFile, []byte("correct horse battery staple"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.configure(targets, extra...)
	return h
}

// configure (re)creates the configuration and runner with the given targets,
// keeping the gateway, install directory and state directory: what a restart
// with an edited configuration does.
func (h *harness) configure(targets string, extra ...string) {
	t := h.t
	t.Helper()
	yaml := fmt.Sprintf(`
gateway:
  url: %s
  allowHTTP: true
exposures:
  - name: my-cert
    auth:
      username: fetcher
      passwordFile: %s
    interval: 30s
    onChangeCommand: [sh, -c, "echo ran >> %s"]
    targets:
%s
%s`, h.gw.URL(), h.passwordFile, h.marker, strings.ReplaceAll(targets, "$DIR", h.dir), strings.Join(extra, "\n"))

	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	h.cfg = cfg
	h.exposure = cfg.Exposures[0]

	client, err := gateway.New(cfg.Gateway, "test")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.runner, err = fetch.NewRunner(cfg, fetch.Options{Client: client, StateDir: h.stateDir, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) sync() (bool, error) {
	h.t.Helper()
	return h.runner.Sync(context.Background(), h.exposure)
}

func (h *harness) mustSync(wantChanged bool) {
	h.t.Helper()
	changed, err := h.sync()
	if err != nil {
		h.t.Fatalf("sync: %v", err)
	}
	if changed != wantChanged {
		h.t.Fatalf("changed = %v, want %v", changed, wantChanged)
	}
}

func (h *harness) read(name string) string {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.dir, name))
	if err != nil {
		h.t.Fatalf("reading %s: %v", name, err)
	}
	return string(data)
}

func (h *harness) reloads() int {
	h.t.Helper()
	data, err := os.ReadFile(h.marker)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.Count(string(data), "ran")
}

func (h *harness) mode(name string) fs.FileMode {
	h.t.Helper()
	info, err := os.Stat(filepath.Join(h.dir, name))
	if err != nil {
		h.t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestColdInstall(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)

	if got := h.read("tls.crt"); got != certV1 {
		t.Fatalf("tls.crt = %q", got)
	}
	if got := h.read("tls.key"); got != keyV1 {
		t.Fatalf("tls.key = %q", got)
	}
	// The configured mode is applied; the default is owner-only.
	if got := h.mode("tls.crt"); got != 0o644 {
		t.Fatalf("tls.crt mode = %o, want 644", got)
	}
	if got := h.mode("tls.key"); got != 0o600 {
		t.Fatalf("tls.key mode = %o, want 600", got)
	}
	// ca.crt is served by the exposure but not configured, so it is not
	// installed: targets select the local subset, but the client received the
	// complete exposure.
	if _, err := os.Stat(filepath.Join(h.dir, "ca.crt")); !os.IsNotExist(err) {
		t.Fatal("installed a key that the configuration does not list")
	}
	if got := h.reloads(); got != 1 {
		t.Fatalf("onChangeCommand ran %d times, want 1", got)
	}
	for _, name := range []string{"my-cert.etag", "my-cert.stamp"} {
		if _, err := os.Stat(filepath.Join(h.stateDir, name)); err != nil {
			t.Fatalf("state file %s: %v", name, err)
		}
	}
	etag, err := os.ReadFile(filepath.Join(h.stateDir, "my-cert.etag"))
	if err != nil {
		t.Fatal(err)
	}
	if first, _, _ := strings.Cut(string(etag), "\n"); first != h.gw.ETag("my-cert") {
		t.Fatalf("stored ETag = %q, gateway says %q", etag, h.gw.ETag("my-cert"))
	}
}

func TestUnchangedExposureInstallsNothing(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	before, err := os.Stat(filepath.Join(h.dir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}

	for range 3 {
		h.mustSync(false)
	}
	after, err := os.Stat(filepath.Join(h.dir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("an unchanged exposure rewrote the file")
	}
	if got := h.reloads(); got != 1 {
		t.Fatalf("onChangeCommand ran %d times, want 1", got)
	}
	total, notModified := h.gw.Requests()
	if notModified != 3 || total != 4 {
		t.Fatalf("gateway saw %d requests, %d of them 304; want 4 and 3", total, notModified)
	}
}

// One request returns one exposure snapshot, so the certificate and key are
// always from the same version of the Secret.
func TestRotationInstallsTheWholeSet(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)

	h.gw.Rotate("my-cert", map[string][]byte{"tls.crt": []byte(certV2), "tls.key": []byte(keyV2)})
	h.mustSync(true)

	if got := h.read("tls.crt"); got != certV2 {
		t.Fatalf("tls.crt = %q, want the rotated certificate", got)
	}
	if got := h.read("tls.key"); got != keyV2 {
		t.Fatalf("tls.key = %q, want the rotated key", got)
	}
	if got := h.reloads(); got != 2 {
		t.Fatalf("onChangeCommand ran %d times, want 2", got)
	}
	h.mustSync(false)
}

// A change to one exposure key changes the tag of the complete snapshot, so
// the client reinstalls both targets and they stay from the same version.
func TestChangeToOneKeyRefreshesTheExposure(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	h.gw.Rotate("my-cert", map[string][]byte{"tls.key": []byte(keyV2)})
	h.mustSync(true)
	if got := h.read("tls.key"); got != keyV2 {
		t.Fatalf("tls.key = %q", got)
	}
	if got := h.read("tls.crt"); got != certV1 {
		t.Fatalf("tls.crt = %q, want it rewritten from the same version", got)
	}
}

// A returned key without a local target still changes the exposure ETag.
func TestUntargetedKeyStillChangesTheTag(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	h.gw.Rotate("my-cert", map[string][]byte{"extra": []byte("x")})
	// The exposure's ETag covers everything it serves, so this is a
	// change: the client refetches and rewrites the same bytes. That costs one
	// download and is the price of a single tag for the set.
	h.mustSync(true)
	if got := h.read("tls.crt"); got != certV1 {
		t.Fatalf("tls.crt = %q", got)
	}
	h.mustSync(false)
}

func TestDeletedFileIsReinstalled(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	if err := os.Remove(filepath.Join(h.dir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	// The stored ETag describes files on disk. One of them is gone, so it is
	// not trusted and the complete exposure is fetched again.
	h.mustSync(true)
	if got := h.read("tls.key"); got != keyV1 {
		t.Fatalf("tls.key = %q", got)
	}
}

func TestChangedModeIsRestored(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	if err := os.Chmod(filepath.Join(h.dir, "tls.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.mustSync(true)
	if got := h.mode("tls.key"); got != 0o600 {
		t.Fatalf("tls.key mode = %o after resync, want 600", got)
	}
}

func TestMissingConfiguredKeyIsAnError(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	h.gw.Remove("my-cert", "tls.key")

	_, err := h.sync()
	if err == nil {
		t.Fatal("an exposure without a configured target key must fail")
	}
	for _, want := range []string{"tls.key", "my-cert"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
	// Nothing was installed, so the previous, consistent set is still there.
	if got := h.read("tls.crt"); got != certV1 {
		t.Fatalf("tls.crt = %q, want the previous version", got)
	}
	if got := h.read("tls.key"); got != keyV1 {
		t.Fatalf("tls.key = %q, want the previous version", got)
	}
	if got := h.reloads(); got != 1 {
		t.Fatalf("onChangeCommand ran %d times, want 1", got)
	}
}

func TestGatewayErrorsLeaveFilesAlone(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)

	for _, tc := range []struct {
		status int
		want   string
	}{
		{503, "503"},
		{404, "404"},
		{401, "401"},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			h.gw.SetStatus("my-cert", tc.status)
			defer h.gw.SetStatus("my-cert", 0)
			_, err := h.sync()
			if err == nil {
				t.Fatalf("status %d did not produce an error", tc.status)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %s", err, tc.want)
			}
			if got := h.read("tls.crt"); got != certV1 {
				t.Fatal("a failed fetch changed an installed file")
			}
		})
	}
	// Service resumes without intervention.
	h.mustSync(false)
}

func TestWrongPasswordIsReported(t *testing.T) {
	h := newHarness(t)
	// Rewrite the password file to something wrong: credentials are read per
	// fetch, so no restart is needed for this to take effect.
	passwordFile := h.exposure.Auth.PasswordFile
	if err := os.WriteFile(passwordFile, []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := h.sync()
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v, want a 401", err)
	}
}

func TestCredentialsAreRereadEachFetch(t *testing.T) {
	h := newHarness(t)
	passwordFile := h.exposure.Auth.PasswordFile
	if err := os.WriteFile(passwordFile, []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.sync(); err == nil {
		t.Fatal("expected a 401")
	}
	// Rotating the credentials file is enough; the process keeps running.
	if err := os.WriteFile(passwordFile, []byte("correct horse battery staple"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustSync(true)
}

// Nothing is renamed into place until every temporary file has been written,
// so a preparation failure leaves the previous set intact.
func TestPreparationFailureLeavesSetUntouched(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	h.gw.Rotate("my-cert", map[string][]byte{"tls.crt": []byte(certV2), "tls.key": []byte(keyV2)})

	// Make the second file impossible to write by replacing its directory
	// entry with one that cannot be created in.
	blocked := filepath.Join(h.dir, "blocked")
	if err := os.MkdirAll(blocked, 0o500); err != nil {
		t.Fatal(err)
	}
	h.exposure.Targets[1].Path = filepath.Join(blocked, "tls.key")

	if _, err := h.sync(); err == nil {
		t.Skip("writing into a read-only directory succeeded; test needs an unprivileged user")
	}
	// tls.crt is the first file and was written to a temporary file, but must
	// not have been renamed over the installed one.
	if got := h.read("tls.crt"); got != certV1 {
		t.Fatalf("tls.crt = %q, want the previous version: a partial set was installed", got)
	}
	// And no temporary files were left behind.
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestPartialInstallationIsRecoveredWithoutCommittingState(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)

	etagPath := filepath.Join(h.stateDir, "my-cert.etag")
	stampPath := filepath.Join(h.stateDir, "my-cert.stamp")
	oldETag, err := os.ReadFile(etagPath)
	if err != nil {
		t.Fatal(err)
	}
	oldStamp, err := os.ReadFile(stampPath)
	if err != nil {
		t.Fatal(err)
	}

	h.gw.Rotate("my-cert", map[string][]byte{"tls.crt": []byte(certV2), "tls.key": []byte(keyV2)})
	keyPath := h.exposure.Targets[1].Path
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	// Staging still succeeds beside this directory, but the second rename
	// cannot replace a directory. The first rename has already landed.
	if err := os.Mkdir(keyPath, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := h.sync(); err == nil {
		t.Fatal("partial installation succeeded")
	}
	if got := h.read("tls.crt"); got != certV2 {
		t.Fatalf("first target = %q, want the partially installed new value", got)
	}
	if got, err := os.ReadFile(etagPath); err != nil || string(got) != string(oldETag) {
		t.Fatalf("ETag changed after partial installation: %q, %v", got, err)
	}
	if got, err := os.ReadFile(stampPath); err != nil || string(got) != string(oldStamp) {
		t.Fatalf("stamp changed after partial installation: %q, %v", got, err)
	}

	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	h.mustSync(true)
	if got := h.read("tls.crt"); got != certV2 {
		t.Fatalf("tls.crt after recovery = %q", got)
	}
	if got := h.read("tls.key"); got != keyV2 {
		t.Fatalf("tls.key after recovery = %q", got)
	}
	newETag, err := os.ReadFile(etagPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(newETag) == string(oldETag) {
		t.Fatal("recovery did not commit the new ETag")
	}
	newStamp, err := os.ReadFile(stampPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(newStamp) == string(oldStamp) {
		t.Fatal("recovery did not update the stamp")
	}
}

func TestLogsNeverContainSecretsOrCredentials(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	h.gw.SetStatus("my-cert", 503)
	_, _ = h.sync()
	h.gw.SetStatus("my-cert", 0)
	h.gw.Remove("my-cert", "tls.key")
	_, _ = h.sync()

	logs := h.logs.String()
	for _, forbidden := range []string{"correct horse", "PRIVATE KEY", "BEGIN CERTIFICATE", "Q0E="} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs contain %q:\n%s", forbidden, logs)
		}
	}
}

func TestOnceRunsEveryExposureEvenIfOneFails(t *testing.T) {
	h := newHarness(t, `  - name: broken
    auth:
      username: fetcher
      passwordFile: /definitely/missing
    targets:
      - key: no-such-key
        path: /dev/null/impossible`)
	if len(h.cfg.Exposures) != 2 {
		t.Fatalf("configured %d exposures", len(h.cfg.Exposures))
	}
	err := h.runner.Once(context.Background())
	if err == nil {
		t.Fatal("Once must report the broken exposure")
	}
	// The healthy exposure was still installed.
	if got := h.read("tls.crt"); got != certV1 {
		t.Fatalf("tls.crt = %q: a broken exposure stopped a healthy one", got)
	}
}

func TestOnChangeCommandFailureIsReportedButFilesStay(t *testing.T) {
	h := newHarness(t)
	h.exposure.OnChangeCommand = []string{"false"}
	changed, err := h.sync()
	if err == nil {
		t.Fatal("a failing onChangeCommand must be an error")
	}
	if !changed {
		t.Fatal("the files were installed, so the sync changed something")
	}
	if got := h.read("tls.crt"); got != certV1 {
		t.Fatal("the files should be installed before the command runs")
	}

	// A transient reload failure must be retried even though the files are
	// already current. The ETag is not committed until the command succeeds.
	h.exposure.OnChangeCommand = []string{"sh", "-c", "echo ran >> " + h.marker}
	h.mustSync(true)
	if got := h.reloads(); got != 1 {
		t.Fatalf("successful retry ran %d times, want 1", got)
	}
}

func TestOnChangeCommandDoesNotReceiveThePassword(t *testing.T) {
	h := newHarness(t)
	root := filepath.Dir(h.dir)
	dump := filepath.Join(root, "env")
	h.exposure.OnChangeCommand = []string{"sh", "-c", "env > " + dump}
	if _, err := h.sync(); err != nil {
		t.Fatal(err)
	}

	env, err := os.ReadFile(dump)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(env), "correct horse battery staple") {
		t.Fatal("the onChangeCommand inherited the password")
	}
}

func TestServePollsUntilCancelled(t *testing.T) {
	h := newHarness(t)
	h.cfg.Exposures[0].Interval = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.runner.Serve(ctx); close(done) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if total, _ := h.gw.Requests(); total >= 3 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("Serve did not poll repeatedly")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop when the context was cancelled")
	}

	if got := h.read("tls.crt"); got != certV1 {
		t.Fatalf("tls.crt = %q", got)
	}
	// Repeated polling installs once and reloads once.
	if got := h.reloads(); got != 1 {
		t.Fatalf("onChangeCommand ran %d times, want 1", got)
	}
}

func TestKeysTargetConcatenatesInOrder(t *testing.T) {
	h := newHarnessWithTargets(t, `      - keys: [ca.crt, tls.crt, tls.key]
        path: $DIR/bundle.pem`)
	h.mustSync(true)
	// ca.crt ("CA") has no trailing newline, so one is added before the next
	// PEM block; the others already end with one.
	if got, want := h.read("bundle.pem"), "CA\n"+certV1+keyV1; got != want {
		t.Fatalf("bundle.pem = %q, want %q", got, want)
	}

	h.gw.Rotate("my-cert", map[string][]byte{"tls.crt": []byte(certV2), "tls.key": []byte(keyV2), "ca.crt": []byte("CA")})
	h.mustSync(true)
	if got, want := h.read("bundle.pem"), "CA\n"+certV2+keyV2; got != want {
		t.Fatalf("bundle.pem after rotation = %q, want %q", got, want)
	}
}

func TestEnvTargetWritesSingleQuotedLines(t *testing.T) {
	h := newHarnessWithTargets(t, `      - env:
          PGUSER: username
          PGPASSWORD: password
        path: $DIR/.env`)
	// Characters that need quoting in an unquoted or double-quoted value.
	password := `p@ss w0rd $HOME #not-a-comment "x"`
	h.gw.Rotate("my-cert", map[string][]byte{"username": []byte("reporting"), "password": []byte(password)})
	h.mustSync(true)
	want := "PGPASSWORD='" + password + "'\nPGUSER='reporting'\n"
	if got := h.read(".env"); got != want {
		t.Fatalf(".env = %q, want %q", got, want)
	}
}

func TestUnsafeEnvValueLeavesFilesUntouched(t *testing.T) {
	h := newHarnessWithTargets(t, `      - env:
          PGPASSWORD: password
        path: $DIR/.env
      - key: tls.crt
        path: $DIR/tls.crt`)
	h.gw.Rotate("my-cert", map[string][]byte{"tls.crt": []byte(certV1), "password": []byte("first-password")})
	h.mustSync(true)

	for _, unsafe := range []string{"it's", `back\slash`, "two\nlines", "cr\r", "nul\x00", "\xff\xfe"} {
		t.Run(fmt.Sprintf("%q", unsafe), func(t *testing.T) {
			h.gw.Rotate("my-cert", map[string][]byte{"tls.crt": []byte(certV2), "password": []byte(unsafe)})
			_, err := h.sync()
			if err == nil || !strings.Contains(err.Error(), `key "password" cannot be written as PGPASSWORD`) {
				t.Fatalf("err = %v, want a refusal naming the key and variable", err)
			}
			if strings.Contains(err.Error(), unsafe) {
				t.Fatal("the error contains the value")
			}
			// Rendering happens before writing, so no target changed.
			if got := h.read(".env"); got != "PGPASSWORD='first-password'\n" {
				t.Fatalf(".env = %q, want the previous version", got)
			}
			if got := h.read("tls.crt"); got != certV1 {
				t.Fatal("tls.crt changed although the exposure could not be installed")
			}
			if got := h.reloads(); got != 1 {
				t.Fatalf("onChangeCommand ran %d times, want 1", got)
			}
		})
	}
}

func TestOwnershipIsApplied(t *testing.T) {
	// Owning a file as oneself needs no privileges.
	uid, gid := os.Getuid(), os.Getgid()
	h := newHarnessWithTargets(t, fmt.Sprintf(`      - key: tls.key
        path: $DIR/tls.key
        owner: "%d"
        group: "%d"
        mode: "0640"`, uid, gid))
	h.mustSync(true)
	info, err := os.Stat(filepath.Join(h.dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if int(st.Uid) != uid || int(st.Gid) != gid || info.Mode().Perm() != 0o640 {
		t.Fatalf("tls.key = %d:%d %o, want %d:%d 640", st.Uid, st.Gid, info.Mode().Perm(), uid, gid)
	}
	h.mustSync(false)
}

func TestChangedGroupIsRestored(t *testing.T) {
	// A user may move their own file to any group they belong to, so this
	// needs no privileges: only a second group.
	groups, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	other := -1
	for _, g := range groups {
		if g != os.Getgid() {
			other = g
			break
		}
	}
	if other < 0 {
		t.Skip("the test user belongs to only one group")
	}
	h := newHarnessWithTargets(t, fmt.Sprintf(`      - key: tls.key
        path: $DIR/tls.key
        group: "%d"`, os.Getgid()))
	h.mustSync(true)
	path := filepath.Join(h.dir, "tls.key")
	if err := os.Chown(path, -1, other); err != nil {
		t.Fatal(err)
	}
	// The group no longer matches, so the stored ETag is not trusted.
	h.mustSync(true)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if gid := int(info.Sys().(*syscall.Stat_t).Gid); gid != os.Getgid() {
		t.Fatalf("tls.key group = %d after resync, want %d", gid, os.Getgid())
	}
	h.mustSync(false)
}

func TestChangedOwnershipIsRestored(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing a file to another owner needs root")
	}
	h := newHarnessWithTargets(t, `      - key: tls.key
        path: $DIR/tls.key
        owner: "0"
        group: "0"`)
	h.mustSync(true)
	if err := os.Chown(filepath.Join(h.dir, "tls.key"), 1, 1); err != nil {
		t.Fatal(err)
	}
	h.mustSync(true)
	info, err := os.Stat(filepath.Join(h.dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*syscall.Stat_t); st.Uid != 0 || st.Gid != 0 {
		t.Fatalf("tls.key owned by %d:%d after resync, want 0:0", st.Uid, st.Gid)
	}
}

func TestOwnershipFailureInstallsNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give files to any owner")
	}
	// tls.crt comes first and needs no privileges; tls.key cannot be given
	// to root. Ownership is set before any rename, so neither is installed.
	h := newHarnessWithTargets(t, `      - key: tls.crt
        path: $DIR/tls.crt
      - key: tls.key
        path: $DIR/tls.key
        owner: "0"`)
	_, err := h.sync()
	if err == nil || !strings.Contains(err.Error(), "tls.key") {
		t.Fatalf("err = %v, want a failure naming tls.key", err)
	}
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("install directory contains %v, want nothing: no target and no temporary file", entries)
	}
	if got := h.reloads(); got != 0 {
		t.Fatalf("onChangeCommand ran %d times, want 0", got)
	}
}

func TestTrailingNewlineInPasswordFileIsPointedOutOn401(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(h.exposure.Auth.PasswordFile, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := h.sync()
	if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "ends with a line break") {
		t.Fatalf("err = %v, want a 401 that mentions the trailing line break", err)
	}
}

// The server's ETag covers only the values. A restart with edited targets
// must still install them, although the gateway would answer 304.
func TestChangedTargetsAreInstalledAfterARestart(t *testing.T) {
	h := newHarnessWithTargets(t, `      - env:
          DB_USER: username
        path: $DIR/.env`)
	h.gw.Rotate("my-cert", map[string][]byte{"username": []byte("bob"), "password": []byte("pw")})
	h.mustSync(true)
	h.mustSync(false)

	h.configure(`      - env:
          DB_USER: username
          DB_PASS: password
        path: $DIR/.env`)
	h.mustSync(true)
	if got, want := h.read(".env"), "DB_PASS='pw'\nDB_USER='bob'\n"; got != want {
		t.Fatalf(".env = %q, want %q", got, want)
	}
	if got := h.reloads(); got != 2 {
		t.Fatalf("onChangeCommand ran %d times, want 2", got)
	}
	h.mustSync(false)
}

func TestRemovedOwnershipIsAppliedAfterARestart(t *testing.T) {
	groups, err := os.Getgroups()
	if err != nil {
		t.Skip(err)
	}
	other := -1
	for _, g := range groups {
		if g != os.Getgid() {
			other = g
			break
		}
	}
	if other < 0 {
		t.Skip("the test user belongs to only one group")
	}
	h := newHarnessWithTargets(t, fmt.Sprintf(`      - key: tls.key
        path: $DIR/tls.key
        group: "%d"`, other))
	h.mustSync(true)

	// Without group, the file belongs to the agent's own group again.
	h.configure(`      - key: tls.key
        path: $DIR/tls.key`)
	h.mustSync(true)
	info, err := os.Stat(filepath.Join(h.dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if gid := int(info.Sys().(*syscall.Stat_t).Gid); gid != os.Getgid() {
		t.Fatalf("tls.key group = %d, want the agent's own group %d", gid, os.Getgid())
	}
}

// State files written before the target fingerprint existed hold only the
// ETag. They cause one reinstallation, never a 304 for unknown targets.
func TestStateFileWithoutFingerprintReinstalls(t *testing.T) {
	h := newHarness(t)
	h.mustSync(true)
	path := filepath.Join(h.stateDir, "my-cert.etag")
	if err := os.WriteFile(path, []byte(h.gw.ETag("my-cert")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustSync(true)
	h.mustSync(false)
}
