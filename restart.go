package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"time"
)

// Restart method for applying access-rule changes that aren't picked up live.
const (
	restartMethodDocker  = "docker"  // restart a named container over the Docker Engine API
	restartMethodCommand = "command" // run an arbitrary shell command (e.g. systemctl restart zoraxy)
	restartMethodNone    = "none"    // restart disabled; edits still land in the access-rule file
)

// restartZoraxy applies s.RestartMethod. It is expected and fine for the
// docker method to return a connection-level error even on success: when the
// plugin's own container is the one being restarted, the daemon may tear down
// the connection (and the plugin process itself) before the response is read.
func restartZoraxy(s Settings) error {
	switch s.RestartMethod {
	case restartMethodCommand:
		return runRestartCommand(s.RestartCommand)
	case restartMethodNone:
		return fmt.Errorf("restart is disabled in settings (restart_method = none)")
	default: // restartMethodDocker, and empty string for settings saved before this field existed
		return restartContainer(s.DockerSocket, s.ContainerName)
	}
}

// runRestartCommand runs cmdline through the shell, for init systems that
// aren't Docker (systemd, OpenRC, a custom script, ...). cmdline is trusted
// admin-supplied config, the same trust level as docker_socket already has.
func runRestartCommand(cmdline string) error {
	if cmdline == "" {
		return fmt.Errorf("restart_method is \"command\" but restart_command is empty")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", "-c", cmdline).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restart command failed: %w: %s", err, string(out))
	}
	return nil
}

// restartContainer asks the Docker daemon, over socketPath, to restart the
// container named containerName.
func restartContainer(socketPath, containerName string) error {
	tr := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", socketPath)
		},
	}
	client := &http.Client{Transport: tr, Timeout: 8 * time.Second}

	reqURL := fmt.Sprintf("http://unix/containers/%s/restart", url.PathEscape(containerName))
	req, err := http.NewRequest(http.MethodPost, reqURL, nil)
	if err != nil {
		return err
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request to docker socket failed (this can be expected if the restart already began): %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("docker API returned %d: %s", resp.StatusCode, string(body))
	}
	return nil
}
