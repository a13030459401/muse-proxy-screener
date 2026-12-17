package muse

import "time"

const (
	tableLogin = "caa_login_client_events_rl"
	tableAcq   = "caa_acquisition_client_events_rl"
)

func nowMS() int64 { return time.Now().UnixMilli() }

type CAAFunnel struct {
	Client *Client
}

func (f *CAAFunnel) PageShown() {
	f.Client.SendCAA([]map[string]any{{
		"table": tableLogin, "event_name": "contactpoint_page_shown",
		"event_category": "contactpoint_page_interaction", "event_flow": "login_manual",
		"event_step": "contactpoint", "extra_client_data": map[string]string{"is_native": "1"},
		"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
	}})
}

func (f *CAAFunnel) Focus() {
	f.Client.SendCAA([]map[string]any{{
		"table": tableLogin, "event_name": "contactpoint_focus",
		"event_category": "contactpoint_page_interaction", "event_flow": "login_manual",
		"event_step": "contactpoint", "extra_client_data": map[string]string{"is_native": "1"},
		"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
	}})
}

func (f *CAAFunnel) ContinueClicked() {
	f.Client.SendCAA([]map[string]any{{
		"table": tableLogin, "event_name": "contactpoint_continue_clicked",
		"event_category": "contactpoint_page_interaction", "event_flow": "login_manual",
		"event_step": "contactpoint", "contact_point_type": "EMAIL_ADDRESS",
		"extra_client_data": map[string]string{"is_native": "1"},
		"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
	}})
}

func (f *CAAFunnel) RegistrationStart() {
	f.Client.SendCAA([]map[string]any{
		{
			"table": tableLogin, "event_name": "password_saving_start", "event_category": "impression",
			"event_flow": "ntm", "event_step": "otp",
			"extra_client_data": map[string]string{"is_native": "1", "is_checked": "1"},
			"waterfall_id":      f.Client.WaterfallID, "client_time_ms": nowMS(),
		},
		{
			"table": tableAcq, "event_name": "registration_flow_state", "state": "registration_start",
			"event_category": "registration_funnel", "event_step": "contactpoint", "event_flow": "ntm",
			"entry_point": "login_home", "contact_point_type": "EMAIL_ADDRESS",
			"extra_client_data": map[string]string{"is_native": "1", "flow_source": "server"},
			"waterfall_id":      f.Client.WaterfallID, "client_time_ms": nowMS(),
		},
		{
			"table": tableAcq, "event_name": "confirmation_flow_state", "state": "confirmation_start",
			"event_category": "confirmation_funnel", "event_step": "confirmation",
			"contact_point_type": "EMAIL_ADDRESS",
			"extra_client_data":  map[string]string{"is_native": "1", "flow_source": "server"},
			"event_flow":         "ntm", "entry_point": "login_home",
			"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
		},
	})
}

func (f *CAAFunnel) OTPTyped() {
	f.Client.SendCAA([]map[string]any{{
		"table": tableAcq, "event_name": "confirmation_flow_state", "state": "confirmation_next",
		"event_category": "confirmation_funnel", "event_step": "confirmation",
		"contact_point_type": "EMAIL_ADDRESS",
		"extra_client_data":  map[string]string{"is_native": "1", "flow_source": "server"},
		"event_flow":         "ntm", "entry_point": "login_home",
		"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
	}})
}

func (f *CAAFunnel) OTPSuccess() {
	f.Client.SendCAA([]map[string]any{{
		"table": tableAcq, "event_name": "confirmation_flow_state", "state": "confirmation_success",
		"event_category": "confirmation_funnel", "event_step": "confirmation",
		"contact_point_type": "EMAIL_ADDRESS",
		"extra_client_data":  map[string]string{"is_native": "1", "flow_source": "server"},
		"event_flow":         "ntm", "entry_point": "login_home",
		"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
	}})
}

func (f *CAAFunnel) BirthdayStart() {
	f.Client.SendCAA([]map[string]any{{
		"table": tableAcq, "event_name": "registration_flow_state", "state": "birthday_start",
		"event_category": "registration_funnel", "event_step": "birthday", "event_flow": "ntm",
		"entry_point": "login_home", "extra_client_data": map[string]string{"is_native": "1"},
		"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
	}})
}

func (f *CAAFunnel) BirthdayNext() {
	f.Client.SendCAA([]map[string]any{
		{
			"table": tableAcq, "event_name": "registration_flow_state", "state": "birthday_next",
			"event_category": "registration_funnel", "event_step": "birthday", "event_flow": "ntm",
			"entry_point": "login_home", "extra_client_data": map[string]string{"is_native": "1"},
			"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
		},
		{
			"table": tableAcq, "event_name": "registration_flow_state", "state": "create_attempt",
			"event_category": "registration_funnel", "event_step": "account_creation", "event_flow": "ntm",
			"entry_point": "login_home", "contact_point_type": "EMAIL_ADDRESS",
			"extra_client_data": map[string]string{"is_native": "1"},
			"waterfall_id":      f.Client.WaterfallID, "client_time_ms": nowMS(),
		},
	})
}

func (f *CAAFunnel) CreateSuccess(userID string) {
	f.Client.SendCAA([]map[string]any{{
		"table": tableAcq, "event_name": "registration_flow_state", "state": "create_success",
		"event_category": "registration_funnel", "event_step": "account_creation", "event_flow": "ntm",
		"entry_point": "login_home", "contact_point_type": "EMAIL_ADDRESS",
		"created_user_id": userID, "extra_client_data": map[string]string{"is_native": "1"},
		"waterfall_id": f.Client.WaterfallID, "client_time_ms": nowMS(),
	}})
}

func (f *CAAFunnel) LoginSuccess(userID string) {
	f.Client.SendCAA([]map[string]any{
		{
			"table": tableLogin, "event_name": "login_success", "event_category": "login_success",
			"event_flow": "ntm", "event_step": "tos",
			"extra_client_data": map[string]string{
				"is_native": "1", "login_source": "Registration",
				"login_credential_type": "new_account", "is_2fa": "false",
			},
			"logged_in_identifier": userID,
			"waterfall_id":         f.Client.WaterfallID, "client_time_ms": nowMS(),
		},
		{
			"table": tableLogin, "event_name": "password_saving_opt_in", "event_category": "interaction",
			"event_flow": "ntm", "event_step": "otp",
			"extra_client_data": map[string]string{"is_native": "1"},
			"waterfall_id":      f.Client.WaterfallID, "client_time_ms": nowMS(),
		},
	})
}
