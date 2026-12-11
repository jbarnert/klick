package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type settings struct {
	DeviceName  string `json:"deviceName"`
	DownloadDir string `json:"downloadDir"`
}

func configDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "klick"), nil
}

func loadSettings(dir string) settings {
	var s settings
	if b, err := os.ReadFile(filepath.Join(dir, "settings.json")); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	if s.DeviceName == "" {
		if h, err := os.Hostname(); err == nil {
			s.DeviceName = h
		} else {
			s.DeviceName = "Klick device"
		}
	}
	if st, err := os.Stat(s.DownloadDir); err != nil || !st.IsDir() {
		home, _ := os.UserHomeDir()
		s.DownloadDir = filepath.Join(home, "Downloads")
		if st, err := os.Stat(s.DownloadDir); err != nil || !st.IsDir() {
			s.DownloadDir = home
		}
	}
	return s
}

func saveSettings(dir string, s settings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "settings.json"), b, 0o600)
}
