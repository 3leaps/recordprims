package shape

import "strings"

// maxExpDigits caps the significant digits of a number token's exponent (after
// its leading zeros). A token whose exponent is longer is refused as a local
// limit, never compared: every exponent at or under the cap is exact in an
// int64, so the comparisons below are exact for every token they accept. Every
// numeric bound, const and enum value in an admitted schema must fit under the
// cap too (checked at compile time), so a refused token is never one a schema
// names.
const maxExpDigits = 18

// decimal is the exact value of a JSON number token, normalised without
// expanding its exponent: value = (-1)^neg * 0.D1D2...Dn * 10^pointExp, with
// the digits D free of leading and trailing zeros. Zero has no digits.
//
// pointExp = exponent + (integer digits before the first significant digit
// of the integer-and-fraction digits). The exponent's magnitude is below
// 10^18 and the offset is below the token length, so the sum never overflows
// an int64.
type decimal struct {
	neg      bool
	digits   string // significant digits, no leading or trailing zeros
	pointExp int64  // position of the decimal point relative to the digits
}

// numStatus is the outcome of parsing one number token.
type numStatus int

const (
	numOK      numStatus = iota
	numInvalid           // not a JSON number token
	numTooLong           // exponent longer than maxExpDigits: a local limit
)

// parseDecimal parses a JSON number token in one pass over its bytes. Its work
// and allocation are linear in the token length: the digit string is a
// substring of the token or one concatenation of the integer and fraction
// digits, and the exponent is never converted beyond maxExpDigits digits.
func parseDecimal(token string) (decimal, numStatus) {
	i := 0
	neg := false
	if i < len(token) && token[i] == '-' {
		neg = true
		i++
	}
	// int: 0 | [1-9][0-9]*
	intStart := i
	switch {
	case i < len(token) && token[i] == '0':
		i++
	case i < len(token) && token[i] >= '1' && token[i] <= '9':
		for i < len(token) && isDigit(token[i]) {
			i++
		}
	default:
		return decimal{}, numInvalid
	}
	intPart := token[intStart:i]
	// frac: (\.[0-9]+)?
	frac := ""
	if i < len(token) && token[i] == '.' {
		i++
		s := i
		for i < len(token) && isDigit(token[i]) {
			i++
		}
		if i == s {
			return decimal{}, numInvalid
		}
		frac = token[s:i]
	}
	// exp: ([eE][+-]?[0-9]+)?
	expNeg := false
	expDigits := ""
	if i < len(token) && (token[i] == 'e' || token[i] == 'E') {
		i++
		if i < len(token) && (token[i] == '+' || token[i] == '-') {
			expNeg = token[i] == '-'
			i++
		}
		s := i
		for i < len(token) && isDigit(token[i]) {
			i++
		}
		if i == s {
			return decimal{}, numInvalid
		}
		expDigits = strings.TrimLeft(token[s:i], "0")
	}
	if i != len(token) {
		return decimal{}, numInvalid
	}
	if len(expDigits) > maxExpDigits {
		return decimal{}, numTooLong // zero included: the cap is on the token
	}
	var e int64
	for j := 0; j < len(expDigits); j++ {
		e = e*10 + int64(expDigits[j]-'0')
	}
	if expNeg {
		e = -e
	}

	// Significant digits: skip leading zeros across the integer and fraction
	// parts, then drop trailing zeros. intPart is "0" or has no leading zero,
	// so lead is 0 or 1 + the fraction's leading zeros.
	lead := 0
	if intPart == "0" {
		lead = 1 + len(frac) - len(strings.TrimLeft(frac, "0"))
	}
	var digits string
	switch {
	case lead > len(intPart): // all significant digits are in the fraction
		digits = frac[lead-len(intPart):]
	case frac == "":
		digits = intPart[lead:]
	default:
		digits = intPart[lead:] + frac
	}
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		return decimal{}, numOK // zero, whatever its sign or exponent
	}
	// value = 0.digits * 10^(len(intPart) - lead + e)
	return decimal{neg: neg, digits: digits, pointExp: e + int64(len(intPart)-lead)}, numOK
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func (d decimal) isZero() bool { return d.digits == "" }

// isInt reports whether the value is an integer: every significant digit sits
// left of the decimal point.
func (d decimal) isInt() bool {
	return d.isZero() || d.pointExp >= int64(len(d.digits))
}

// cmp compares two exact values without expanding either exponent. Its work
// is linear in the shorter digit string and it allocates nothing.
func (d decimal) cmp(o decimal) int {
	switch {
	case d.isZero() && o.isZero():
		return 0
	case d.isZero():
		if o.neg {
			return 1
		}
		return -1
	case o.isZero():
		if d.neg {
			return -1
		}
		return 1
	case d.neg != o.neg:
		if d.neg {
			return -1
		}
		return 1
	}
	mag := 0
	switch {
	case d.pointExp < o.pointExp:
		mag = -1
	case d.pointExp > o.pointExp:
		mag = 1
	default:
		// Same magnitude: compare the digit strings as if padded with zeros
		// to equal length. On an equal common prefix the longer string is
		// the larger, since its remaining digits end in a non-zero digit.
		a, b := d.digits, o.digits
		n := min(len(a), len(b))
		if mag = strings.Compare(a[:n], b[:n]); mag == 0 {
			switch {
			case len(a) < len(b):
				mag = -1
			case len(a) > len(b):
				mag = 1
			}
		}
	}
	if d.neg {
		return -mag
	}
	return mag
}
