package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// restartContainer asks the Docker daemon, over socketPath, to restart the
// container named containerName. It is expected and fine for this to return a
// connection-level error even on success: when the plugin's own container is
// the one being restarted, the daemon may tear down the connection (and the
// plugin process itself) before the HTTP response is read back.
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
