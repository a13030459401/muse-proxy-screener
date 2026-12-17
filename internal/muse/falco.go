package muse

import (
	"encoding/json"
	"math/rand"

	"github.com/google/uuid"
)

func FalcoInteraction(uri, actionType, actionTarget, eventName, locale string) map[string]any {
	meta, _ := json.Marshal(map[string]string{
		"surface":              "onboarding",
		"result":               "success",
		"resolution_mode":      "blocking",
		"resolved_destination": "main_app",
	})
	payload, _ := json.Marshal(map[string]any{
		"is_cvm":        false,
		"metadata":      string(meta),
		"uri":           uri,
		"action_type":   actionType,
		"action_target": actionTarget,
		"event_name":    eventName,
		"device_locale": locale,
	})
	return map[string]any{
		"event":    "hatch_web_interaction",
		"timeInMs": nowMS(),
		"rate":     1,
		"payload":  string(payload),
	}
}

func FalcoPerf(uri, navType string) map[string]any {
	if navType == "" {
		navType = "navigate"
	}
	secs := 2.5 + rand.Float64()*8.5
	payload, _ := json.Marshal(map[string]any{
		"marker_id":   600000000 + rand.Intn(10000000),
		"action_id":   2,
		"sample_rate": 1,
		"duration_ns": int64(secs * 1e9),
		"annotations": map[string]any{
			"tracePolicy":          "hatch.chat",
			"traceType":            "INITIAL_LOAD",
			"uri":                  uri,
			"httpProtocol":         "h2",
			"navigationType":       navType,
			"interactionClass":     "responsive",
			"qpl__source":          "client_js",
			"navigationTypeDetail": "normal",
			"page_load_id":         uuid.NewString(),
		},
	})
	return map[string]any{
		"event":    "perf",
		"timeInMs": nowMS(),
		"payload":  string(payload),
	}
}
