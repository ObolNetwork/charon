// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package integration_test

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// TestRunnerEnvironment logs runner host information to help diagnose CI environment issues.
func TestRunnerEnvironment(t *testing.T) {
	skipIfDisabled(t)

	hostname, err := os.Hostname()
	if err != nil {
		t.Fatalf("hostname: %v", err)
	}

	t.Logf("hostname=%s", hostname)
	t.Logf("uname=%s", unameOutput())
	t.Logf("runtime=%s/%s cpus=%d", runtime.GOOS, runtime.GOARCH, runtime.NumCPU())

	for _, key := range []string{
		"CI",
		"GITHUB_ACTIONS",
		"GITHUB_REPOSITORY",
		"GITHUB_WORKFLOW",
		"GITHUB_JOB",
		"GITHUB_EVENT_NAME",
		"GITHUB_REF",
		"GITHUB_HEAD_REF",
		"GITHUB_BASE_REF",
		"GITHUB_SHA",
		"GITHUB_RUN_ID",
		"GITHUB_RUN_ATTEMPT",
		"GITHUB_ACTOR",
		"RUNNER_NAME",
		"RUNNER_OS",
		"RUNNER_ARCH",
		"RUNNER_ENVIRONMENT",
	} {
		t.Logf("env %s=%s", key, os.Getenv(key))
	}
}

func unameOutput() string {
	out, err := exec.Command("uname", "-a").Output()
	if err != nil {
		return "uname error: " + err.Error()
	}

	return strings.TrimSpace(string(out))
}
