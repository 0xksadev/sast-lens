// Hardened Go fixture: should produce no sast-lens findings.
package main

import (
	"crypto/tls"
	"database/sql"
	"os/exec"
)

func runTool(input string) {
	exec.Command("ping", "-c", "1", input)
}

func findUser(db *sql.DB, name string) {
	db.Query("SELECT * FROM users WHERE name = $1", name)
}

func secureClient() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
