package muse

import "strings"

var countryTimezoneMap = map[string]string{
	"KR": "Asia/Seoul",
	"JP": "Asia/Tokyo",
	"CN": "Asia/Shanghai",
	"HK": "Asia/Hong_Kong",
	"MO": "Asia/Macau",
	"TW": "Asia/Taipei",
	"SG": "Asia/Singapore",
	"MY": "Asia/Kuala_Lumpur",
	"TH": "Asia/Bangkok",
	"VN": "Asia/Ho_Chi_Minh",
	"PH": "Asia/Manila",
	"ID": "Asia/Jakarta",
	"IN": "Asia/Kolkata",
	"PK": "Asia/Karachi",
	"BD": "Asia/Dhaka",
	"AE": "Asia/Dubai",
	"SA": "Asia/Riyadh",
	"TR": "Europe/Istanbul",
	"IL": "Asia/Jerusalem",
	"AU": "Australia/Sydney",
	"NZ": "Pacific/Auckland",
	"US": "America/New_York",
	"CA": "America/Toronto",
	"MX": "America/Mexico_City",
	"BR": "America/Sao_Paulo",
	"AR": "America/Argentina/Buenos_Aires",
	"CL": "America/Santiago",
	"CO": "America/Bogota",
	"GB": "Europe/London",
	"UK": "Europe/London",
	"IE": "Europe/Dublin",
	"FR": "Europe/Paris",
	"DE": "Europe/Berlin",
	"NL": "Europe/Amsterdam",
	"BE": "Europe/Brussels",
	"CH": "Europe/Zurich",
	"AT": "Europe/Vienna",
	"IT": "Europe/Rome",
	"ES": "Europe/Madrid",
	"PT": "Europe/Lisbon",
	"SE": "Europe/Stockholm",
	"NO": "Europe/Oslo",
	"DK": "Europe/Copenhagen",
	"FI": "Europe/Helsinki",
	"PL": "Europe/Warsaw",
	"CZ": "Europe/Prague",
	"RO": "Europe/Bucharest",
	"UA": "Europe/Kyiv",
	"RU": "Europe/Moscow",
	"ZA": "Africa/Johannesburg",
	"EG": "Africa/Cairo",
	"NG": "Africa/Lagos",
	"GR": "Europe/Athens",
	"HU": "Europe/Budapest",
	"SK": "Europe/Bratislava",
	"HR": "Europe/Zagreb",
	"BG": "Europe/Sofia",
	"RS": "Europe/Belgrade",
	"LT": "Europe/Vilnius",
	"LV": "Europe/Riga",
	"EE": "Europe/Tallinn",
	"SI": "Europe/Ljubljana",
	"LU": "Europe/Luxembourg",
	"IS": "Atlantic/Reykjavik",
	"CY": "Asia/Nicosia",
	"MT": "Europe/Malta",
	"KZ": "Asia/Almaty",
	"UZ": "Asia/Tashkent",
	"GE": "Asia/Tbilisi",
	"AM": "Asia/Yerevan",
	"AZ": "Asia/Baku",
	"KH": "Asia/Phnom_Penh",
	"LA": "Asia/Vientiane",
	"MM": "Asia/Yangon",
	"LK": "Asia/Colombo",
	"NP": "Asia/Kathmandu",
	"IQ": "Asia/Baghdad",
	"JO": "Asia/Amman",
	"KW": "Asia/Kuwait",
	"QA": "Asia/Qatar",
	"OM": "Asia/Muscat",
	"BH": "Asia/Bahrain",
	"MA": "Africa/Casablanca",
	"TN": "Africa/Tunis",
	"DZ": "Africa/Algiers",
	"KE": "Africa/Nairobi",
	"GH": "Africa/Accra",
	"PE": "America/Lima",
	"EC": "America/Guayaquil",
	"UY": "America/Montevideo",
	"PY": "America/Asuncion",
	"BO": "America/La_Paz",
	"CR": "America/Costa_Rica",
	"PA": "America/Panama",
	"DO": "America/Santo_Domingo",
	"GT": "America/Guatemala",
}

// IsValidIANATimezone performs a lightweight structural check for an IANA timezone name (e.g. "Asia/Seoul").
func IsValidIANATimezone(tz string) bool {
	s := strings.TrimSpace(tz)
	if s == "" || strings.EqualFold(s, "UTC") || strings.EqualFold(s, "GMT") {
		return false
	}
	return strings.Contains(s, "/") && !strings.ContainsAny(s, " \t\r\n")
}

// TimezoneFromCountry maps an ISO 3166-1 alpha-2 country code to a default IANA timezone.
func TimezoneFromCountry(countryCode, fallback string) string {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if tz, ok := countryTimezoneMap[cc]; ok && tz != "" {
		return tz
	}
	if strings.TrimSpace(fallback) != "" {
		return strings.TrimSpace(fallback)
	}
	return "UTC"
}

// singleTimezoneCountries lists countries where a single canonical IANA timezone applies,
// allowing ResolveIPTimezone to correct mislabelled upstream geo entries (e.g. VN -> Asia/Bangkok).
var singleTimezoneCountries = map[string]bool{
	"KR": true, "JP": true, "HK": true, "MO": true, "TW": true, "SG": true, "MY": true,
	"TH": true, "VN": true, "PH": true, "IN": true, "PK": true, "BD": true, "AE": true,
	"SA": true, "TR": true, "IL": true, "NZ": true, "GB": true, "UK": true, "IE": true,
	"FR": true, "DE": true, "NL": true, "BE": true, "CH": true, "AT": true, "IT": true,
	"ES": true, "PT": true, "SE": true, "NO": true, "DK": true, "FI": true, "PL": true,
	"CZ": true, "RO": true, "UA": true, "ZA": true, "EG": true, "NG": true, "GR": true,
	"HU": true, "SK": true, "HR": true, "BG": true, "RS": true, "LT": true, "LV": true,
	"EE": true, "SI": true, "CO": true, "PE": true, "DO": true, "GT": true,
}

// ResolveIPTimezone picks the most accurate IANA timezone from IP probe output, region, or language.
// For known single-timezone countries, countryTimezoneMap overrides mislabelled upstream IP geo data.
func ResolveIPTimezone(ipTimezone, countryCode, lang string) string {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if cc != "" && singleTimezoneCountries[cc] {
		if tz, ok := countryTimezoneMap[cc]; ok && tz != "" {
			return tz
		}
	}
	if tz := strings.TrimSpace(ipTimezone); tz != "" && strings.Contains(tz, "/") && !strings.ContainsAny(tz, " \t\r\n") {
		return tz
	}
	if cc != "" {
		if tz, ok := countryTimezoneMap[cc]; ok && tz != "" {
			return tz
		}
	}
	if strings.TrimSpace(lang) != "" {
		if lcc := regionFromLang(lang); lcc != "" {
			if tz, ok := countryTimezoneMap[lcc]; ok && tz != "" {
				return tz
			}
		}
	}
	return "UTC"
}
