package main

import (
	"log"
	"os/exec"
)

func main() {
	if err := exec.Command("powershell.exe", "-NoProfile", "-Command", "Start-Sleep 5 # sentinel lab -enc test").Run(); err != nil {
		log.Fatal(err)
	}
}
