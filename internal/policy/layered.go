package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LoadPolicyDir reads all *.yaml / *.yml files in dirPath in lexicographical
// order and merges them into a single validated PolicyFile.
func LoadPolicyDir(dirPath string) (*PolicyFile, error) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, fmt.Errorf("read policy dir %q: %w", dirPath, err)
	}

	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, filepath.Join(dirPath, entry.Name()))
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("policy dir %q contains no .yaml/.yml files", dirPath)
	}
	return LoadPolicyFiles(files...)
}

// LoadPolicyFiles loads and merges multiple YAML policy files in order.
// Later files override earlier rules with the same ID while preserving order.
func LoadPolicyFiles(paths ...string) (*PolicyFile, error) {
	merged := &PolicyFile{Version: "1"}
	indexByID := make(map[string]int)

	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pf, err := LoadPolicyFile(p)
		if err != nil {
			return nil, fmt.Errorf("load policy layer %q: %w", p, err)
		}
		if pf.Version != "" {
			merged.Version = pf.Version
		}
		for _, r := range pf.Rules {
			if idx, exists := indexByID[r.ID]; exists {
				merged.Rules[idx] = r
			} else {
				indexByID[r.ID] = len(merged.Rules)
				merged.Rules = append(merged.Rules, r)
			}
		}
	}

	if err := merged.Validate(); err != nil {
		return nil, err
	}
	return merged, nil
}

// LoadEngineFromSources loads rules from rulesPath and optional rulesDir
// (layered in lexicographical order), validates the merged policy, and compiles it.
func LoadEngineFromSources(rulesPath, rulesDir string) (*Engine, error) {
	var paths []string
	if strings.TrimSpace(rulesPath) != "" {
		paths = append(paths, rulesPath)
	}
	if strings.TrimSpace(rulesDir) != "" {
		entries, err := os.ReadDir(rulesDir)
		if err != nil {
			return nil, fmt.Errorf("read rules dir %q: %w", rulesDir, err)
		}
		var dirFiles []string
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext == ".yaml" || ext == ".yml" {
				dirFiles = append(dirFiles, filepath.Join(rulesDir, entry.Name()))
			}
		}
		sort.Strings(dirFiles)
		paths = append(paths, dirFiles...)
	}

	if len(paths) == 0 {
		return nil, fmt.Errorf("no policy rule sources configured")
	}

	merged, err := LoadPolicyFiles(paths...)
	if err != nil {
		return nil, err
	}
	return NewEngine(merged)
}
