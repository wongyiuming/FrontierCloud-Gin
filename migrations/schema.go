// Package migrations owns the physical schemas used by both runtime implementations.
package migrations

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

const Generation = 14

//go:embed mysql/0014-schema.json sqlite/0014-schema.json
var assets embed.FS

func Statements(backend string) ([]string, error) {

	if backend != "mysql" && backend != "sqlite" {
		return nil, fmt.Errorf("unsupported schema backend %q", backend)
	}
	data, err := assets.ReadFile(fmt.Sprintf("%s/%04d-schema.json", backend, Generation))
	if err != nil {
		return nil, err
	}
	var document struct {
		Generation int      `json:"generation"`
		Statements []string `json:"statements"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if document.Generation != Generation {
		return nil, fmt.Errorf("shared schema generation mismatch")
	}
	return document.Statements, nil
}

func SelectedUploadIntentStatements(backend string) ([]string, error) {
	all, err := Statements(backend)
	if err != nil {
		return nil, err
	}
	var result []string
	for _, statement := range all {
		if strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS selected_upload_intents") || strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS selected_upload_parent_scopes") || strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS selected_upload_cancellations") || strings.HasPrefix(statement, "CREATE UNIQUE INDEX IF NOT EXISTS uq_selected_upload_") || strings.HasPrefix(statement, "CREATE INDEX IF NOT EXISTS idx_selected_upload_") || IsSelectedS3Statement(statement) || isRecordingAudioStatement(statement) {
			result = append(result, statement)
		}
	}
	return result, nil
}

func isRecordingAudioStatement(statement string) bool {
	return strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS sealed_recording_audio ") ||
		strings.HasPrefix(statement, "CREATE UNIQUE INDEX IF NOT EXISTS uq_sealed_recording_audio_")
}

func RecordingAudioStatements(backend string) ([]string, error) {
	all, err := Statements(backend)
	if err != nil {
		return nil, err
	}
	var result []string
	for _, statement := range all {
		if isRecordingAudioStatement(statement) {
			result = append(result, statement)
		}
	}
	return result, nil
}

// IsSelectedS3Statement identifies the S3 multipart journals within generation 12.
func IsSelectedS3Statement(statement string) bool {
	return strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS selected_s3_") ||
		strings.HasPrefix(statement, "CREATE UNIQUE INDEX IF NOT EXISTS uq_selected_s3_") ||
		strings.HasPrefix(statement, "CREATE INDEX IF NOT EXISTS idx_selected_s3_")
}

func SelectedS3Statements(backend string) ([]string, error) {
	all, err := SelectedUploadIntentStatements(backend)
	if err != nil {
		return nil, err
	}
	var result []string
	for _, statement := range all {
		if IsSelectedS3Statement(statement) {
			result = append(result, statement)
		}
	}
	return result, nil
}

func LegacyReadIntentStatements(backend string) ([]string, error) {
	all, err := Statements(backend)
	if err != nil {
		return nil, err
	}
	var result []string
	for _, statement := range all {
		if strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS legacy_read_control_intents") || strings.HasPrefix(statement, "CREATE UNIQUE INDEX IF NOT EXISTS uq_legacy_read_control_") {
			result = append(result, statement)
		}
	}
	return result, nil
}

// SealedTreeStatements returns the current encrypted-tree DDL.
func SealedTreeStatements(backend string) ([]string, error) {
	all, err := Statements(backend)
	if err != nil {
		return nil, err
	}
	var result []string
	for _, statement := range all {
		if strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS sealed_tree_") || strings.HasPrefix(statement, "CREATE UNIQUE INDEX IF NOT EXISTS uq_st_") {
			result = append(result, statement)
		}
	}
	return result, nil
}
