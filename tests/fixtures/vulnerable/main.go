// Deliberately vulnerable Go fixture for sast-lens tests. Do not use.
package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"os/exec"
)

func runShell(input string) {
	exec.Command("sh", "-c", "echo "+input)
}

func findUser(db *sql.DB, name string) {
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
}

func insecureClient() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
