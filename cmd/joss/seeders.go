package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jossecurity/joss/pkg/core"
	"github.com/jossecurity/joss/pkg/i18n"
	"github.com/jossecurity/joss/pkg/parser"
)

func resolveNativeDatabaseEnv() (map[string]string, error) {
	detected := core.DetectAndLoadEnv(nil)
	if detected.Err != nil {
		return nil, detected.Err
	}
	env := make(map[string]string, len(detected.EnvMap)+2)
	for k, v := range detected.EnvMap {
		if os.Getenv(k) == "" {
			env[k] = v
		}
	}
	driver := strings.ToLower(strings.TrimSpace(env["DB"]))
	if systemDriver := strings.ToLower(strings.TrimSpace(os.Getenv("DB"))); systemDriver != "" {
		driver = systemDriver
	}
	if driver == "" && (strings.TrimSpace(env["DB_PATH"]) != "" || strings.TrimSpace(os.Getenv("DB_PATH")) != "") {
		driver = "sqlite"
	}
	if driver == "" && strings.TrimSpace(env["DB_HOST"]) == "" && strings.TrimSpace(os.Getenv("DB_HOST")) == "" {
		driver = "sqlite"
	}
	if driver == "sqlite" || driver == "sqlite3" {
		if strings.TrimSpace(os.Getenv("DB")) == "" {
			env["DB"] = "sqlite"
		}
		if strings.TrimSpace(env["DB_PATH"]) == "" && strings.TrimSpace(os.Getenv("DB_PATH")) == "" {
			env["DB_PATH"] = "database.sqlite"
		}
	}
	return env, nil
}

func ensureNativeDatabaseConnected(env map[string]string) error {
	const source = `guard (__joss_db_is_connected()) : { throw "database connection failed" }`
	_, stderr, exitCode, err := executeInlineSourceNativeWithEnv("<db-check>", source, true, env)
	if err != nil {
		return err
	}
	if exitCode != 0 {
		return fmt.Errorf("exit=%d: %s", exitCode, strings.TrimSpace(stderr))
	}
	return nil
}

func runSeeders() {
	fmt.Println(i18n.Tr("seedersRunning"))

	defer func() {
		if r := recover(); r != nil {
			fmt.Println()
			fmt.Println(i18n.Tr("seedersExecError", i18n.M{"error": r}))
			os.Exit(1)
		}
	}()

	env, err := resolveNativeDatabaseEnv()
	if err != nil {
		fmt.Println(i18n.Tr("seedersExecError", i18n.M{"error": err}))
		os.Exit(1)
	}

	if err := ensureNativeDatabaseConnected(env); err != nil {
		fmt.Println(i18n.Tr("dbConnError"))
		return
	}

	files, err := filepath.Glob("app/database/seeders/*.joss")
	if err != nil {
		fmt.Println(i18n.Tr("seedersSearchError", i18n.M{"error": err}))
		return
	}
	if len(files) == 0 {
		fmt.Println(i18n.Tr("seedersNotFound"))
		return
	}

	count := 0
	for _, file := range files {
		fmt.Println(i18n.Tr("seederItem", i18n.M{"name": filepath.Base(file)}))
		data, err := os.ReadFile(file)
		if err != nil {
			fmt.Println(i18n.Tr("seederReadError", i18n.M{"file": file, "error": err}))
			continue
		}

		l := parser.NewLexer(string(data))
		p := parser.NewParser(l)
		program := p.ParseProgram()
		if len(p.Errors()) != 0 {
			fmt.Println(i18n.Tr("seederParseError", i18n.M{"file": file}))
			for _, msg := range p.Errors() {
				fmt.Printf("\t%s\n", msg)
			}
			continue
		}

		var seederClass *parser.ClassStatement
		for _, stmt := range program.Statements {
			if classStmt, ok := stmt.(*parser.ClassStatement); ok {
				seederClass = classStmt
				break
			}
		}

		if seederClass == nil {
			if _, _, exitCode, execErr := executeInlineSourceNativeWithEnv(file, string(data), false, env); execErr != nil || exitCode != 0 {
				fmt.Printf("Error ejecutando seeder nativo %s: %v\n", file, execErr)
				continue
			}
			count++
			continue
		}

		var runMethod *parser.MethodStatement
		if seederClass.Body != nil {
			for _, stmt := range seederClass.Body.Statements {
				if method, ok := stmt.(*parser.MethodStatement); ok && method.Name.Value == "run" {
					runMethod = method
					break
				}
			}
		}
		if runMethod == nil {
			fmt.Println(i18n.Tr("seederMissingRun", i18n.M{"class": seederClass.Name.Value}))
			continue
		}

		wrapped := string(data) + fmt.Sprintf("\nvar $__joss_seeder = new %s();\n$__joss_seeder->run();\n", seederClass.Name.Value)
		if _, _, exitCode, execErr := executeInlineSourceNativeWithEnv(file, wrapped, false, env); execErr != nil || exitCode != 0 {
			fmt.Printf("Error ejecutando seeder nativo %s: %v\n", file, execErr)
			continue
		}
		count++
	}

	fmt.Println(i18n.Tr("seedersCompleted", i18n.M{"count": count}))

}
