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

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	istioconstants "istio.io/istio/pkg/config/constants"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"kmesh.net/kmesh/ctl/utils"
	"kmesh.net/kmesh/pkg/constants"
	"kmesh.net/kmesh/pkg/kube"
)

type McpHandler struct {
	cliClient kube.CLIClient
	fetch     func(ctx context.Context, podName, namespace, endpoint string) ([]byte, error)
}

const (
	// forwardStartTimeout bounds port-forward establishment.
	forwardStartTimeout = 10 * time.Second
	// dumpFetchTimeout bounds the daemon request + body read (large dumps need more).
	dumpFetchTimeout = 30 * time.Second
)

func (h *McpHandler) getDefaultDaemonPod(ctx context.Context, namespace string) (string, error) {
	if namespace == "" {
		namespace = utils.KmeshNamespace
	}
	pods, err := h.cliClient.Kube().CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: utils.KmeshLabel,
	})
	if err != nil {
		return "", fmt.Errorf("failed to list kmesh pods: %v", err)
	}
	if len(pods.Items) == 0 {
		return "", fmt.Errorf("no kmesh daemon pods found in namespace %s", namespace)
	}

	for _, pod := range pods.Items {
		if pod.DeletionTimestamp != nil {
			continue
		}
		if pod.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, cond := range pod.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
				return pod.Name, nil
			}
		}
	}

	return "", fmt.Errorf("found %d kmesh daemon pod(s) in namespace %s, but none are ready", len(pods.Items), namespace)
}

// A tool that reads multiple endpoints must use the same pod for all of them.
// An injected fetcher handles its own target selection.
func (h *McpHandler) resolveDaemonPod(ctx context.Context, podName, namespace string) (string, error) {
	if podName != "" || h.fetch != nil {
		return podName, nil
	}
	return h.getDefaultDaemonPod(ctx, namespace)
}

func (h *McpHandler) fetchFromDaemon(ctx context.Context, podName, namespace, endpoint string) ([]byte, error) {
	if h.fetch != nil {
		return h.fetch(ctx, podName, namespace, endpoint)
	}

	if namespace == "" {
		namespace = utils.KmeshNamespace
	}
	podName, err := h.resolveDaemonPod(ctx, podName, namespace)
	if err != nil {
		return nil, err
	}

	fw, err := h.startPortForward(ctx, podName, namespace)
	if err != nil {
		return nil, err
	}
	defer fw.Close()

	fetchCtx, cancel := context.WithTimeout(ctx, dumpFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, fmt.Sprintf("http://%s/%s", fw.Address(), endpoint), nil)
	if err != nil {
		return nil, err
	}

	// Fresh transport per call: never reuse pooled connections across port-forwards,
	// a stale keep-alive connection to a recycled local port surfaces as EOF.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request to %s failed: %s", endpoint, h.describeFetchErr(ctx, podName, namespace, err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := readAllLimited(resp.Body, 2048)
		if msg := strings.TrimSpace(string(snippet)); msg != "" {
			return nil, fmt.Errorf("daemon returned status %d: %s", resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("daemon returned status %d", resp.StatusCode)
	}

	return readAllLimited(resp.Body, maxDumpBytes)
}

// startPortForward starts a port-forward bounded by forwardStartTimeout.
// The local port is OS-assigned at bind time (see pkg/kube), so concurrent
// tool calls run in parallel without port collisions.
func (h *McpHandler) startPortForward(ctx context.Context, podName, namespace string) (kube.PortForwarder, error) {
	connectCtx, cancel := context.WithTimeout(ctx, forwardStartTimeout)
	defer cancel()

	fw, err := h.cliClient.NewPortForwarder(podName, namespace, "", 0, utils.KmeshAdminPort)
	if err != nil {
		return nil, fmt.Errorf("failed to create port-forward to %s in namespace %s: %w", podName, namespace, err)
	}

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- fw.Start()
	}()

	select {
	case <-connectCtx.Done():
		fw.Close()
		return nil, fmt.Errorf("timed out connecting to daemon pod %s in namespace %s", podName, namespace)
	case err := <-startErrCh:
		if err != nil {
			fw.Close()
			return nil, fmt.Errorf("failed to start forward to %s in namespace %s: %w", podName, namespace, err)
		}
	}
	return fw, nil
}

// podStatusHint reports the pod's phase/Ready condition so fetch failures are actionable.
func (h *McpHandler) podStatusHint(ctx context.Context, podName, namespace string) string {
	if h.cliClient == nil || podName == "" {
		return ""
	}
	pod, err := h.cliClient.Kube().CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return ""
	}
	ready := string(corev1.ConditionUnknown)
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady {
			ready = string(cond.Status)
		}
	}
	return fmt.Sprintf("pod %s/%s: phase=%s ready=%s", namespace, podName, pod.Status.Phase, ready)
}

// describeFetchErr turns transport-level failures into actionable messages.
func (h *McpHandler) describeFetchErr(ctx context.Context, podName, namespace string, err error) string {
	msg := err.Error()
	hint := ""
	switch {
	case strings.Contains(msg, "EOF"):
		hint = "the daemon closed the connection without responding; the kmesh status server may not be running inside the pod (check kubectl logs for the daemon container)"
	case strings.Contains(msg, "connection refused"):
		hint = "nothing is listening on the daemon status port 15200 inside the pod"
	case strings.Contains(msg, "context deadline exceeded") || strings.Contains(msg, "timed out"):
		hint = "request timed out; the daemon may be overloaded or the response too large (try summary=true or a narrower filter)"
	}
	if hint == "" {
		return msg
	}
	if status := h.podStatusHint(ctx, podName, namespace); status != "" {
		hint += "; " + status
	}
	return msg + " (" + hint + ")"
}

// resolveDaemonMode returns the pod that served /version along with its operating mode.
func (h *McpHandler) resolveDaemonMode(ctx context.Context, podName, namespace string) (pod, mode string, err error) {
	pod, err = h.resolveDaemonPod(ctx, podName, namespace)
	if err != nil {
		return "", "", err
	}
	raw, err := h.fetchFromDaemon(ctx, pod, namespace, "version")
	if err != nil {
		return "", "", fmt.Errorf("failed to auto-detect mode via /version: %w", err)
	}
	var vInfo struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(raw, &vInfo); err != nil {
		return "", "", fmt.Errorf("failed to parse /version response: %w", err)
	}
	if vInfo.Mode == "" {
		return "", "", fmt.Errorf("daemon /version response did not include a mode")
	}
	return pod, vInfo.Mode, nil
}

func (h *McpHandler) HandleBpfDump(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	podName := req.GetString("podName", "")
	namespace := req.GetString("namespace", "")
	mode := req.GetString("mode", "")
	summary := req.GetBool("summary", true)
	filter := req.GetString("filter", "")

	if err := validateK8sName("podName", podName); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if err := validateK8sName("namespace", namespace); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	if mode == "" {
		var err error
		podName, mode, err = h.resolveDaemonMode(ctx, podName, namespace)
		if err != nil {
			return mcp.NewToolResultError(err.Error() + "; pass mode explicitly"), nil
		}
	}

	if mode != constants.KernelNativeMode && mode != constants.DualEngineMode {
		return mcp.NewToolResultError(fmt.Sprintf("mode must be %q or %q, got %q",
			constants.KernelNativeMode, constants.DualEngineMode, mode)), nil
	}

	endpoint := fmt.Sprintf("debug/config_dump/bpf/%s", mode)
	raw, err := h.fetchFromDaemon(ctx, podName, namespace, endpoint)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to fetch BPF maps: %v", err)), nil
	}

	out, err := formatDump(raw, filter, summary)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to process BPF maps: %v", err)), nil
	}
	return mcp.NewToolResultText(out), nil
}

func (h *McpHandler) HandleGetVersion(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	podName := req.GetString("podName", "")
	namespace := req.GetString("namespace", "")

	if err := validateK8sName("podName", podName); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if err := validateK8sName("namespace", namespace); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	raw, err := h.fetchFromDaemon(ctx, podName, namespace, "version")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(raw)), nil
}

func (h *McpHandler) HandleConfigDump(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	podName := req.GetString("podName", "")
	namespace := req.GetString("namespace", "")
	mode := req.GetString("mode", "")
	summary := req.GetBool("summary", true)
	filter := req.GetString("filter", "")

	if err := validateK8sName("podName", podName); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if err := validateK8sName("namespace", namespace); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	if mode == "" {
		var err error
		podName, mode, err = h.resolveDaemonMode(ctx, podName, namespace)
		if err != nil {
			return mcp.NewToolResultError(err.Error() + "; pass mode explicitly"), nil
		}
	}

	if mode != constants.KernelNativeMode && mode != constants.DualEngineMode {
		return mcp.NewToolResultError(fmt.Sprintf("mode must be %q or %q, got %q",
			constants.KernelNativeMode, constants.DualEngineMode, mode)), nil
	}

	endpoint := fmt.Sprintf("debug/config_dump/%s", mode)

	raw, err := h.fetchFromDaemon(ctx, podName, namespace, endpoint)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	out, err := formatDump(raw, filter, summary)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to process config dump: %v", err)), nil
	}
	return mcp.NewToolResultText(out), nil
}

func (h *McpHandler) HandleGetAuthzStatus(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	podName := req.GetString("podName", "")
	namespace := req.GetString("namespace", "")

	if err := validateK8sName("podName", podName); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if err := validateK8sName("namespace", namespace); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	raw, err := h.fetchFromDaemon(ctx, podName, namespace, "authz")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(raw)), nil
}

func (h *McpHandler) HandleGetDaemonHealth(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	podName := req.GetString("podName", "")
	namespace := req.GetString("namespace", "")

	if err := validateK8sName("podName", podName); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if err := validateK8sName("namespace", namespace); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	raw, err := h.fetchFromDaemon(ctx, podName, namespace, "debug/ready")
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Health check failed: %v", err)), nil
	}
	return mcp.NewToolResultText(fmt.Sprintf("Pod is READY. Response: %s", string(raw))), nil
}

func (h *McpHandler) HandleGetLoggerLevels(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	podName := req.GetString("podName", "")
	namespace := req.GetString("namespace", "")
	loggerName := req.GetString("loggerName", "")

	if err := validateK8sName("podName", podName); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if err := validateK8sName("namespace", namespace); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	if loggerName != "" {
		raw, err := h.fetchFromDaemon(ctx, podName, namespace, "debug/loggers?name="+url.QueryEscape(loggerName))
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText(string(raw)), nil
	}

	// The daemon only returns module names for the bare endpoint; each level
	// must be queried by name.
	podName, err := h.resolveDaemonPod(ctx, podName, namespace)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	raw, err := h.fetchFromDaemon(ctx, podName, namespace, "debug/loggers")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil || len(names) == 0 {
		return mcp.NewToolResultText(string(raw)), nil
	}

	type moduleLevel struct {
		Name  string `json:"name"`
		Level string `json:"level,omitempty"`
		Error string `json:"error,omitempty"`
	}
	out := struct {
		Count   int           `json:"count"`
		Loggers []moduleLevel `json:"loggers"`
	}{Count: len(names), Loggers: make([]moduleLevel, 0, len(names))}
	for _, name := range names {
		rawInfo, err := h.fetchFromDaemon(ctx, podName, namespace, "debug/loggers?name="+url.QueryEscape(name))
		if err != nil {
			out.Loggers = append(out.Loggers, moduleLevel{Name: name, Error: err.Error()})
			continue
		}
		var info moduleLevel
		if err := json.Unmarshal(rawInfo, &info); err != nil {
			out.Loggers = append(out.Loggers, moduleLevel{Name: name, Error: "unexpected response from daemon"})
			continue
		}
		if info.Name == "" {
			info.Name = name
		}
		out.Loggers = append(out.Loggers, info)
	}
	return marshalToolJSON(out)
}

func (h *McpHandler) HandleListDaemonPods(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ns := req.GetString("namespace", "")
	if ns == "" {
		ns = utils.KmeshNamespace
	}

	if err := validateK8sName("namespace", ns); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	pods, err := h.cliClient.Kube().CoreV1().Pods(ns).List(ctx, metav1.ListOptions{
		LabelSelector: utils.KmeshLabel,
	})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to list pods: %v", err)), nil
	}

	if len(pods.Items) == 0 {
		return mcp.NewToolResultText(fmt.Sprintf("No Kmesh daemon pods found in namespace %s.", ns)), nil
	}

	result := "Kmesh Daemon Pods:\n"
	for _, p := range pods.Items {
		result += fmt.Sprintf("- Pod: %s, Node: %s, Status: %s, IP: %s\n", p.Name, p.Spec.NodeName, p.Status.Phase, p.Status.PodIP)
	}
	return mcp.NewToolResultText(result), nil
}

func (h *McpHandler) HandleGetMeshNamespaces(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// Match the daemon's case-insensitive enrollment check.
	namespaces, err := h.cliClient.Kube().CoreV1().Namespaces().List(ctx, metav1.ListOptions{
		LabelSelector: constants.DataPlaneModeLabel,
	})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to list namespaces: %v", err)), nil
	}

	result := "Kmesh-Enabled Namespaces:\n"
	found := 0
	for _, ns := range namespaces.Items {
		if !strings.EqualFold(ns.Labels[constants.DataPlaneModeLabel], constants.DataPlaneModeKmesh) {
			continue
		}
		result += fmt.Sprintf("- %s\n", ns.Name)
		found++
	}
	if found == 0 {
		return mcp.NewToolResultText("No namespaces found with label 'istio.io/dataplane-mode=Kmesh'."), nil
	}
	return mcp.NewToolResultText(result), nil
}

func (h *McpHandler) HandleListWaypoints(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ns := req.GetString("namespace", "")
	allNs := req.GetBool("allNamespaces", false)
	if allNs {
		ns = ""
	} else if ns == "" {
		ns = "default"
	}

	if err := validateK8sName("namespace", ns); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	gws, err := h.cliClient.GatewayAPI().GatewayV1().Gateways(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to list gateways: %v", err)), nil
	}

	var output string
	for _, gw := range gws.Items {
		if string(gw.Spec.GatewayClassName) != istioconstants.WaypointGatewayClassName {
			continue
		}
		output += fmt.Sprintf("- Name: %s, Namespace: %s, Class: %s\n", gw.Name, gw.Namespace, gw.Spec.GatewayClassName)
	}
	if output == "" {
		output = "No Waypoint Gateways found."
	}
	return mcp.NewToolResultText(output), nil
}

func (h *McpHandler) HandleGetWaypointStatus(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name, err := req.RequireString("name")
	if err != nil {
		return mcp.NewToolResultError("name argument is required"), nil
	}
	ns := req.GetString("namespace", "")
	if ns == "" {
		ns = "default"
	}

	if err := validateK8sName("name", name); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	if err := validateK8sName("namespace", ns); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	gw, err := h.cliClient.GatewayAPI().GatewayV1().Gateways(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Waypoint not found: %v", err)), nil
	}

	statusSummary := fmt.Sprintf("Waypoint: %s/%s\nConditions:\n", ns, name)
	if len(gw.Status.Conditions) == 0 {
		statusSummary += "  (no conditions reported yet)\n"
	} else {
		for _, cond := range gw.Status.Conditions {
			statusSummary += fmt.Sprintf("  - Type: %s, Status: %s, Reason: %s\n", cond.Type, cond.Status, cond.Reason)
		}
	}
	return mcp.NewToolResultText(statusSummary), nil
}
