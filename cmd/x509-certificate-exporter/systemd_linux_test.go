package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/alecthomas/kong"
)

func TestSystemdSocketCLIOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("server: {systemdSocket: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var cli CLI
	parser, err := kong.New(&cli)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.Parse([]string{"--config", path, "--web.systemd-socket=false"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cli)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.SystemdSocket {
		t.Fatal("explicit CLI false did not override systemdSocket: true")
	}
}

func TestSystemdSocketActivation(t *testing.T) {
	const child = "X509_TEST_SYSTEMD_CHILD"
	if os.Getenv(child) == "1" {
		// Pass only the arguments after -- to the real exporter CLI.
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		if err := run(); err != nil {
			t.Fatal(err)
		}
		return
	}

	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"yaml", "cli"} {
		t.Run(mode, func(t *testing.T) {
			// A normal bind must fail. Only the inherited listener can serve.
			config := fmt.Sprintf(`server:
  listen: '127.0.0.1:65536'
  systemdSocket: %t
sources:
  - kind: file
    name: test
    paths: ["*.pem"]
`, mode == "yaml")
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestSystemdSocketActivation$", "--", "--config", "config.yaml")
			if mode == "cli" {
				cmd.Args = append(cmd.Args, "--web.systemd-socket")
			}
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), child+"=1", "LISTEN_FDS=1")
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output

			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			fd, err := ln.File()
			_ = ln.Close()
			if err != nil {
				t.Fatal(err)
			}
			cmd.ExtraFiles = []*os.File{fd} // systemd starts at descriptor 3
			err = cmd.Start()
			_ = fd.Close()
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = cmd.Process.Signal(syscall.SIGTERM)
				if err := cmd.Wait(); err != nil {
					t.Errorf("exporter exited: %v\n%s", err, output.String())
				}
			}()

			// The listening socket queues requests even before run starts.
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil)
			if err != nil {
				t.Fatal(err)
			}
			client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
				t.Fatalf("healthz: status=%s, body=%q, err=%v", resp.Status, body, err)
			}
		})
	}
}
