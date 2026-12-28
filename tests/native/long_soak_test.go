package native_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNativeLongMultiWorkloadSoak(t *testing.T) {
	waves := 3
	reqsPerWave := 150
	idleMs := 400
	if os.Getenv("JOSS_LONG_SOAK") == "1" {
		waves = 8
		reqsPerWave = 500
		idleMs = 800
	}

	cli := wbBuildJossCLI(t)
	repoRoot := filepath.Join("..", "..")

	cmd := exec.Command(
		"go", "run", "./tools/memsoak",
		"--joss-cli", cli,
		"--waves", strconv.Itoa(waves),
		"--reqs-per-wave", strconv.Itoa(reqsPerWave),
		"--idle-ms", strconv.Itoa(idleMs),
	)
	cmd.Dir = repoRoot

	out, err := cmd.CombinedOutput()
	outStr := string(out)
	t.Logf("memsoak output (waves=%d, reqsPerWave=%d, idleMs=%d):\n%s", waves, reqsPerWave, idleMs, outStr)
	if err != nil {
		t.Fatalf("memsoak failed: %v", err)
	}
	if !strings.Contains(outStr, "SOAK_OK") {
		t.Fatalf("memsoak output did not contain SOAK_OK")
	}
}
