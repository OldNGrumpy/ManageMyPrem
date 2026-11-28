// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package schema

// LogLevel maps a native log level to the LOGBATCH entry level (change list v2.18 N71, Client 10.3).
// source is "journald" (priority 0–7) or "eventlog" (Windows event level 0–5); anything else is refused (ok false).
func LogLevel(source string, n int64) (level string, ok bool) {
	switch source {
	case "journald":
		switch {
		case n >= 0 && n <= 2:
			return "critical", true
		case n == 3:
			return "error", true
		case n == 4:
			return "warning", true
		case n == 5 || n == 6:
			return "info", true
		case n == 7:
			return "debug", true
		}
	case "eventlog":
		switch n {
		case 1:
			return "critical", true
		case 2:
			return "error", true
		case 3:
			return "warning", true
		case 0, 4:
			return "info", true
		case 5:
			return "debug", true
		}
	}
	return "", false
}
