// sentinel-api runs the Phase-1 in-memory collector and analyst read API.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/sentinel-edr/backend/api"
	"github.com/sentinel-edr/backend/detectionadapter"
)

func main() {
	bootstrapToken := os.Getenv("SENTINEL_BOOTSTRAP_TOKEN")
	if bootstrapToken == "" {
		log.Fatal("SENTINEL_BOOTSTRAP_TOKEN must be set")
	}
	analystToken := os.Getenv("SENTINEL_ANALYST_TOKEN")
	if analystToken == "" {
		log.Fatal("SENTINEL_ANALYST_TOKEN must be set")
	}
	analystTenant := os.Getenv("SENTINEL_ANALYST_TENANT_ID")
	if analystTenant == "" {
		log.Fatal("SENTINEL_ANALYST_TENANT_ID must be set")
	}
	rulesDirectory := os.Getenv("SENTINEL_RULES_DIR")
	if rulesDirectory == "" {
		log.Fatal("SENTINEL_RULES_DIR must be set")
	}
	detector, err := detectionadapter.New(rulesDirectory)
	if err != nil {
		log.Fatalf("load detection rules: %v", err)
	}
	addr := os.Getenv("SENTINEL_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Printf("Sentinel Phase-1 API listening on %s", addr)
	server := api.NewServer(api.NewMemoryRepository(), bootstrapToken, api.WithDetector(detector), api.WithAnalystAccess(analystToken, analystTenant))
	if err := newHTTPServer(addr, server).ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
