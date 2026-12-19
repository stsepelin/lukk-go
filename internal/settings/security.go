package settings

// Lockout reads a policy for an enabled guard. An invalid cap uses the
// shipped ceiling and an invalid release timer leaves release manual.
func Lockout(attempts, release string) (int, int64) {
	return int(min(100, max(1, Integer(attempts, 100)))), max(0, Integer(release, 0))
}

// OTPWindow distinguishes a missing window from a malformed one. The
// latter must not silently enable codes on either side of the current step.
func OTPWindow(raw string, present bool) (int, bool) {
	if !present {
		return 0, false
	}
	n := int(min(1, max(0, Integer(raw, 0))))
	return n, n == 0
}
