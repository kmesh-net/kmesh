/*
 * Copyright The Kmesh Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package monitoring

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"kmesh.net/kmesh/ctl/utils"
	"kmesh.net/kmesh/pkg/kube"
)

const (
	patternAccesslog         = "/accesslog"
	patternMonitoring        = "/monitoring"
	patternWorkloadMetrics   = "/workload_metrics"
	patternConnectionMetrics = "/connection_metrics"
)

// Different types of monitoring
const (
	MONITORING = "monitoring"
	ACCESSLOG  = "accesslog"
	WORKLOAD   = "workload metrics"
	CONNECTION = "connection metrics"
)

func NewCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "monitoring",
		Short: "Control Kmesh's monitoring to be turned on as needed",
		Example: `# Enable/Disable Kmesh's accesslog:
kmeshctl monitoring <kmesh-daemon-pod> --accesslog enable/disable

# Enable/Disable services' metrics and accesslog generated from bpf:
kmeshctl monitoring <kmesh-daemon-pod> --all enable/disable

# Enable/Disable workload granularity metrics:
kmeshctl monitoring <kmesh-daemon-pod> --workloadMetrics enable/disable

# Enable/Disable connection granularity metrics:
kmeshctl monitoring <kmesh-daemon-pod> --connectionMetrics enable/disable

# If you want to change the monitoring functionality of all kmesh daemons in the cluster
# Enable/Disable Kmesh's accesslog in each node:
kmeshctl monitoring --accesslog enable/disable

# Enable/Disable workload granularity metrics in each node:
kmeshctl monitoring --workloadMetrics enable/disable

# Enable/Disable connection granularity metrics in each node:
kmeshctl monitoring --connectionMetrics enable/disable

#Enable/Disable services', workloads' and 'connections' metrics and accesslog generated from bpf in each node:
kmeshctl monitoring --all enable/disable`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return ControlMonitoring(cmd, args)
		},
	}
	cmd.Flags().String("accesslog", "", "Control accesslog enable or disable")
	cmd.Flags().String("all", "", "Control accesslog and services' and workloads' metrics enable or disable together")
	cmd.Flags().String("workloadMetrics", "", "Control workload granularity metrics enable or disable")
	cmd.Flags().String("connectionMetrics", "", "Control connection granularity metrics enable or disable")
	return cmd
}

// setObservability is indirected so that the fan-out over all daemons can be
// tested without a cluster.
var setObservability = SetObservabilityPerKmeshDaemon

// triggers holds the enable/disable value given for each flag. An empty value
// means the flag was not set.
type triggers struct {
	all               string
	accesslog         string
	workloadMetrics   string
	connectionMetrics string
}

func (t triggers) none() bool {
	return t.all == "" && t.accesslog == "" && t.workloadMetrics == "" && t.connectionMetrics == ""
}

// apply sets every requested trigger on a single daemon.
func (t triggers) apply(cli kube.CLIClient, podName string) error {
	for _, s := range []struct {
		value   string
		name    string
		pattern string
	}{
		{t.all, MONITORING, patternMonitoring},
		{t.accesslog, ACCESSLOG, patternAccesslog},
		{t.workloadMetrics, WORKLOAD, patternWorkloadMetrics},
		{t.connectionMetrics, CONNECTION, patternConnectionMetrics},
	} {
		if s.value == "" {
			continue
		}
		if err := setObservability(cli, podName, s.value, s.name, s.pattern); err != nil {
			return err
		}
	}
	return nil
}

func ControlMonitoring(cmd *cobra.Command, args []string) error {
	client, err := utils.CreateKubeClient()
	if err != nil {
		return fmt.Errorf("failed to create cli client: %v", err)
	}

	var t triggers
	t.accesslog, _ = cmd.Flags().GetString("accesslog")
	t.all, _ = cmd.Flags().GetString("all")
	t.workloadMetrics, _ = cmd.Flags().GetString("workloadMetrics")
	t.connectionMetrics, _ = cmd.Flags().GetString("connectionMetrics")
	if t.none() {
		return fmt.Errorf("no parameters. Need --accesslog, --workloadMetrics, --connectionMetrics or --all")
	}

	// Processes triggers for specified kmesh daemon.
	if podName, hasKmeshPod := getKmeshDaemonPod(args); hasKmeshPod {
		return t.apply(client, podName)
	}

	// Perform operations on all kmesh daemons.
	podList, err := client.PodsForSelector(context.TODO(), utils.KmeshNamespace, utils.KmeshLabel)
	if err != nil {
		return fmt.Errorf("failed to get kmesh podList: %v", err)
	}
	podNames := make([]string, 0, len(podList.Items))
	for _, pod := range podList.Items {
		podNames = append(podNames, pod.GetName())
	}
	return applyToAllDaemons(cmd, client, podNames, t)
}

// applyToAllDaemons keeps going after a daemon fails, so that one unreachable
// node does not leave the rest of the cluster unconfigured, and reports which
// daemons were missed.
func applyToAllDaemons(cmd *cobra.Command, cli kube.CLIClient, podNames []string, t triggers) error {
	var failed []string
	for _, podName := range podNames {
		if err := t.apply(cli, podName); err != nil {
			failed = append(failed, podName)
			fmt.Fprintf(cmd.ErrOrStderr(), "%s: %v\n", podName, err)
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf("failed to update %d of %d kmesh daemons: %s",
			len(failed), len(podNames), strings.Join(failed, ", "))
	}
	return nil
}

func getKmeshDaemonPod(args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	if strings.HasPrefix(args[0], "--") {
		return "", false
	}
	return args[0], true
}

func SetObservabilityPerKmeshDaemon(cli kube.CLIClient, podName, info string, observablityType string, pattern string) error {
	var status string
	if info == "enable" {
		status = "true"
	} else if info == "disable" {
		status = "false"
	} else {
		return fmt.Errorf("argument must be 'enable' or 'disable'")
	}

	fw, err := utils.CreateKmeshPortForwarder(cli, podName)
	if err != nil {
		return fmt.Errorf("failed to create port forwarder for Kmesh daemon pod %s: %v", podName, err)
	}
	if err := fw.Start(); err != nil {
		return fmt.Errorf("failed to start port forwarder for Kmesh daemon pod %s: %v", podName, err)
	}
	defer fw.Close()

	url := fmt.Sprintf("http://%s%s?enable=%s", fw.Address(), pattern, status)

	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		return fmt.Errorf("error creating request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	client := utils.NewAdminHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to make HTTP request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if observablityType == MONITORING {
			return fmt.Errorf("error: received status code %d", resp.StatusCode)
		}
		bodyBytes, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return fmt.Errorf("error reading response body: %v", readErr)
		}
		bodyString := string(bodyBytes)
		if resp.StatusCode == http.StatusBadRequest && bytes.Contains(bodyBytes, []byte(fmt.Sprintf("Kmesh monitoring is disable, cannot enable %s.", observablityType))) {
			return fmt.Errorf("failed to enable %s: %v. Need to start Kmesh's Monitoring. Please run `kmeshctl monitoring -h` for more help.", observablityType, bodyString)
		}
		return fmt.Errorf("error: received status code %d", resp.StatusCode)
	}
	return nil
}
