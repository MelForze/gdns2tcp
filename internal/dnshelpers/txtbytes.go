package dnshelpers

// TXTStringBytes reverses the escaping miekg/dns applies when it unpacks a
// TXT character-string. The library stores TXT strings in "escaped" form —
// '"' and '\' become \X and every byte outside 0x20-0x7E becomes \DDD — so
// that the string is printable and pack (its own packTxtString) un-escapes
// it back to the raw octets on the wire. Any code that wants the octets the
// peer actually sent (the C1 ADDITIONAL-section uplink carries raw sealed
// ciphertexts in TXT strings) must un-escape exactly like that packer.
//
// This mirrors miekg's packTxtString env loop byte for byte: \DDD (decimal)
// lifts to one byte, \X to X literally, and a bare byte stays itself. The
// transform is bijective over raw octets because unpack always escapes a
// genuine '\' — the parser can never see an escape the peer did not mean.
func TXTStringBytes(s string) []byte {
	if s == "" {
		return nil
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		i++
		if i == len(s) {
			break // trailing backslash: same as miekg's packer, dropped
		}
		if i+2 < len(s) && isDecimalDigit(s[i]) && isDecimalDigit(s[i+1]) && isDecimalDigit(s[i+2]) {
			out = append(out, decimal3ToByte(s[i:]))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return out
}

// TXTStringParts un-escapes every character-string of a TXT record, as the
// wire carries them in order.
func TXTStringParts(parts []string) [][]byte {
	out := make([][]byte, 0, len(parts))
	for _, p := range parts {
		out = append(out, TXTStringBytes(p))
	}
	return out
}

func isDecimalDigit(b byte) bool { return b >= '0' && b <= '9' }

// decimal3ToByte lifts exactly three decimal digits to their byte value —
// the same wrap-around arithmetic miekg's dddToByte performs for out-of-range
// input like \999, so both sides stay byte-identical even on nonsense escapes.
func decimal3ToByte(s string) byte {
	_ = s[2]
	return byte((s[0]-'0')*100 + (s[1]-'0')*10 + (s[2] - '0'))
}
