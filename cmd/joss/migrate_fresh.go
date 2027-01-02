package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/jossecurity/joss/pkg/i18n"
)

func runMigrateFresh() {
	fmt.Println(i18n.Tr("migrateFreshStarting"))

	defer func() {
		if r := recover(); r != nil {
			fmt.Println()
			fmt.Println(i18n.Tr("migrateExecError", i18n.M{"error": r}))
			os.Exit(1)
		}
	}()

	env, err := resolveNativeDatabaseEnv()
	if err != nil {
		fmt.Println(i18n.Tr("migrateExecError", i18n.M{"error": err}))
		os.Exit(1)
	}

	// 1. Verify database connection
	if err := ensureNativeDatabaseConnected(env); err != nil {
		fmt.Println(i18n.Tr("dbConnError"))
		return
	}
	fmt.Println(i18n.Tr("dbConnSuccess"))

	// 2. Drop all tables
	fmt.Println(i18n.Tr("migrateFreshDroppingTables"))
	if _, stderr, exitCode, err := executeInlineSourceNativeWithEnv("<framework-schema-drop-all>", "FrameworkSchema::dropAllTables();", true, env); err != nil || exitCode != 0 {
		if err == nil {
			err = fmt.Errorf("exit=%d: %s", exitCode, strings.TrimSpace(stderr))
		} else if strings.TrimSpace(stderr) != "" {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr))
		}
		fmt.Println(i18n.Tr("migrateExecError", i18n.M{"error": err}))
		os.Exit(1)
	}

	// 3. Recreate framework schema and run all migrations
	if err := prepareServerDatabase(); err != nil {
		fmt.Println(i18n.Tr("migrateRunError", i18n.M{"error": err}))
		os.Exit(1)
	}

	fmt.Println(i18n.Tr("migrateFreshSuccess"))
}
