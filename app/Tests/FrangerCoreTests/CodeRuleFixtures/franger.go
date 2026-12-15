package main

import (
	"crypto/des"
	"crypto/tls"
	"fmt"
	"os/exec"
)

func f(db DB, name string) {
	// ruleid: go-tls-insecure-skip-verify
	_ = &tls.Config{InsecureSkipVerify: true}
	// ok: go-tls-insecure-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
	// ruleid: go-sql-sprintf
	db.Query(fmt.Sprintf("SELECT * FROM t WHERE name = '%s'", name))
	// ok: go-sql-sprintf
	db.Query("SELECT * FROM t WHERE name = $1", name)
	// ruleid: go-shell-command
	exec.Command("sh", "-c", "tar xf "+name)
	// ok: go-shell-command
	exec.Command("sh", "-c", "make clean")
	// ruleid: weak-cipher-go
	des.NewCipher(key)
}
