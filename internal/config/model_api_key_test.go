package config

import "testing"

func TestModelAPIKeyFileConfig(t *testing.T) {
	t.Run("unset", func(t *testing.T) {
		cfg, err := LoadFileWithOverrides(writeConfig(t, anchorAdmissionTestConfig), nil)
		if err != nil {
			t.Fatal(err)
		}
		if f := cfg.ModelManagement.APIKeyFile; f != "" {
			t.Fatalf("api_key_file = %q, want unset", f)
		}
	})
	t.Run("yaml", func(t *testing.T) {
		cfg, err := LoadFileWithOverrides(writeConfig(t, anchorAdmissionTestConfig+"  api_key_file: /root/.vllm-api-key\n"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if f := cfg.ModelManagement.APIKeyFile; f != "/root/.vllm-api-key" {
			t.Fatalf("api_key_file = %q", f)
		}
	})
	t.Run("environment, then flag", func(t *testing.T) {
		path := writeConfig(t, anchorAdmissionTestConfig)
		t.Setenv("CORTEX_MODEL_API_KEY_FILE", "/env/key")
		cfg, err := LoadFileWithOverrides(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if f := cfg.ModelManagement.APIKeyFile; f != "/env/key" {
			t.Fatalf("api_key_file = %q, want the environment value", f)
		}
		cfg, err = LoadFileWithOverrides(path, map[string]string{"model_api_key_file": "/flag/key"})
		if err != nil {
			t.Fatal(err)
		}
		if f := cfg.ModelManagement.APIKeyFile; f != "/flag/key" {
			t.Fatalf("api_key_file = %q, want the flag value", f)
		}
	})
}
