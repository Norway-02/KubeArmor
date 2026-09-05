// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package common

import (
	"reflect"
	"testing"
)

func TestClone(t *testing.T) {
	type Sample struct {
		Name  string `json:"name"`
		Value int    `json:"value"`
	}

	src := Sample{Name: "kubearmor", Value: 42}
	var dst Sample

	err := Clone(src, &dst)
	if err != nil {
		t.Fatalf("Clone failed: %v", err)
	}

	if dst.Name != src.Name || dst.Value != src.Value {
		t.Errorf("Clone mismatch. Got %+v, want %+v", dst, src)
	}
}

func TestContainsElement(t *testing.T) {
	tests := []struct {
		name     string
		slice    any
		element  any
		expected bool
	}{
		{
			name:     "string slice contains element",
			slice:    []string{"apple", "banana", "cherry"},
			element:  "banana",
			expected: true,
		},
		{
			name:     "string slice missing element",
			slice:    []string{"apple", "banana", "cherry"},
			element:  "durian",
			expected: false,
		},
		{
			name:     "int slice contains element",
			slice:    []int{1, 2, 3, 5, 8},
			element:  5,
			expected: true,
		},
		{
			name:     "non-slice input returns false",
			slice:    "not-a-slice",
			element:  "not-a-slice",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ContainsElement(tt.slice, tt.element)
			if result != tt.expected {
				t.Errorf("ContainsElement() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestRemoveStringElement(t *testing.T) {
	slice := []string{"a", "b", "c", "d"}
	result := RemoveStringElement(slice, 1) // Remove "b"

	expected := []string{"a", "c", "d"}
	if !reflect.DeepEqual(result, expected) {
		t.Errorf("RemoveStringElement() = %v, want %v", result, expected)
	}
}

func TestGetSHA256ofImage(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "image with sha256 digest",
			input:    "docker.io/library/ubuntu@sha256:abc123def456",
			expected: "@sha256:abc123def456",
		},
		{
			name:     "image without digest",
			input:    "docker.io/library/ubuntu:latest",
			expected: "docker.io/library/ubuntu:latest",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := GetSHA256ofImage(tt.input)
			if res != tt.expected {
				t.Errorf("GetSHA256ofImage(%q) = %q, want %q", tt.input, res, tt.expected)
			}
		})
	}
}

func TestObjCommaExpandFirstDupOthers(t *testing.T) {
	type Rule struct {
		Path   string
		Action string
	}

	rules := []Rule{
		{Path: "/bin/bash, /bin/sh", Action: "Block"},
		{Path: "/usr/bin/python", Action: "Allow"},
	}

	ObjCommaExpandFirstDupOthers(&rules)

	expected := []Rule{
		{Path: "/bin/bash", Action: "Block"},
		{Path: "/bin/sh", Action: "Block"},
		{Path: "/usr/bin/python", Action: "Allow"},
	}

	if !reflect.DeepEqual(rules, expected) {
		t.Errorf("ObjCommaExpandFirstDupOthers() = %+v, want %+v", rules, expected)
	}
}

func TestMatchIdentities(t *testing.T) {
	tests := []struct {
		name            string
		identities      []string
		superIdentities []string
		expected        bool
	}{
		{
			name:            "exact match",
			identities:      []string{"app=nginx", "env=prod"},
			superIdentities: []string{"app=nginx", "env=prod", "tier=frontend"},
			expected:        true,
		},
		{
			name:            "missing label identity",
			identities:      []string{"app=nginx", "env=prod"},
			superIdentities: []string{"app=nginx", "tier=frontend"},
			expected:        false,
		},
		{
			name:            "empty identities returns false",
			identities:      []string{},
			superIdentities: []string{"app=nginx"},
			expected:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := MatchIdentities(tt.identities, tt.superIdentities)
			if res != tt.expected {
				t.Errorf("MatchIdentities() = %v, want %v", res, tt.expected)
			}
		})
	}
}

func TestParseURL(t *testing.T) {
	tests := []struct {
		name         string
		address      string
		expectedHost string
		expectedPort string
		expectErr    bool
	}{
		{
			name:         "URL with scheme and port",
			address:      "http://localhost:8080",
			expectedHost: "localhost",
			expectedPort: "8080",
			expectErr:    false,
		},
		{
			name:         "URL without scheme",
			address:      "example.com:9090",
			expectedHost: "example.com",
			expectedPort: "9090",
			expectErr:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, err := ParseURL(tt.address)
			if (err != nil) != tt.expectErr {
				t.Fatalf("ParseURL(%q) unexpected error: %v", tt.address, err)
			}
			if !tt.expectErr {
				if host != tt.expectedHost || port != tt.expectedPort {
					t.Errorf("ParseURL(%q) = (%q, %q), want (%q, %q)", tt.address, host, port, tt.expectedHost, tt.expectedPort)
				}
			}
		})
	}
}
