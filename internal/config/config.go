package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config represents the application configuration
type Config struct {
	Settings Settings  `yaml:"settings"`
	Domains  []Domain  `yaml:"domains"`
}

// Settings contains global configuration options
type Settings struct {
	Resolver string `yaml:"resolver"` // Custom DNS resolver (ip:port)
	Timeout  string `yaml:"timeout"`  // Lookup timeout
	Verbose  bool   `yaml:"verbose"`  // Verbose output
}

// Domain represents a domain to monitor
type Domain struct {
	Name        string   `yaml:"name"`         // Domain name
	Description string   `yaml:"description"`  // Optional description
	Tags        []string `yaml:"tags"`          // Tags for grouping
}

// Load reads and parses a YAML configuration file
func Load(path string) (*Config, error) {
	// Try multiple paths
	paths := []string{path}
	if path == "config/domains.yaml" || path == "" {
		wd, err := os.Getwd()
		if err == nil {
			paths = append(paths, wd+"/config/domains.yaml")
		}
	}

	var data []byte
	var err error
	for _, p := range paths {
		data, err = os.ReadFile(p)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read config: %w", err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	// Apply defaults
	if cfg.Settings.Timeout == "" {
		cfg.Settings.Timeout = "5s"
	}
	if cfg.Settings.Resolver == "" {
		cfg.Settings.Resolver = "" // Use system default
	}

	return &cfg, nil
}