package handlers

import "github.com/compliance-framework/ccf-plugin-harness/kit"

// refuse answers with an error in the form that Google documents:
// https://docs.cloud.google.com/storage/docs/json_api/v1/status-codes
func refuse(status int, reason, message string) *kit.Response {
	return kit.JSON(status, kit.Object{"error": kit.Object{
		"code":    status,
		"message": message,
		"errors":  []kit.Object{{"domain": "global", "reason": reason, "message": message}},
	}})
}
