package openvpn

import (
	"errors"
)

const (
	lzoCompressNone = 0xFA // not compressed
	lzoCompressLZO  = 0x66 // LZO compressed
	maxLZOOutput    = 65536
	lzoM2MaxOffset  = 0x0800
)

var ErrLZODecompress = errors.New("lzo decompression failed")

// decompress1XBounded implements LZO1X decompression over an in-memory slice
// with strict input bounds and a hard maxLZOOutput cap to prevent LZO bombs.
func decompress1XBounded(in []byte) ([]byte, error) {
	if len(in) == 0 {
		return nil, ErrLZODecompress
	}
	pos := 0
	readU8 := func() (byte, bool) {
		if pos >= len(in) {
			return 0, false
		}
		b := in[pos]
		pos++
		return b, true
	}
	readU16LE := func() (int, bool) {
		if pos+2 > len(in) {
			return 0, false
		}
		v := int(in[pos]) | (int(in[pos+1]) << 8)
		pos += 2
		return v, true
	}
	readMulti := func(base int) (int, bool) {
		t := base
		for {
			b, ok := readU8()
			if !ok {
				return 0, false
			}
			if b != 0 {
				return t + int(b), true
			}
			t += 255
			if t > maxLZOOutput {
				return 0, false
			}
		}
	}

	outCap := len(in) * 2
	if outCap < 256 {
		outCap = 256
	}
	if outCap > maxLZOOutput {
		outCap = maxLZOOutput
	}
	out := make([]byte, 0, outCap)

	appendLit := func(n int) bool {
		if n < 0 || pos+n > len(in) || len(out)+n > maxLZOOutput {
			return false
		}
		out = append(out, in[pos:pos+n]...)
		pos += n
		return true
	}
	copyMatch := func(mPos, n int) bool {
		if mPos < 0 || mPos >= len(out) || n < 0 || len(out)+n > maxLZOOutput {
			return false
		}
		for i := 0; i < n; i++ {
			out = append(out, out[mPos+i])
		}
		return true
	}

	var t, mPos int
	var last2 byte
	ip, ok := readU8()
	if !ok {
		return nil, ErrLZODecompress
	}
	if ip > 17 {
		t = int(ip) - 17
		if t < 4 {
			goto matchNext
		}
		if !appendLit(t) {
			return nil, ErrLZODecompress
		}
		goto firstLiteralRun
	}

beginLoop:
	t = int(ip)
	if t >= 16 {
		goto match
	}
	if t == 0 {
		t, ok = readMulti(15)
		if !ok {
			return nil, ErrLZODecompress
		}
	}
	if !appendLit(t + 3) {
		return nil, ErrLZODecompress
	}

firstLiteralRun:
	ip, ok = readU8()
	if !ok {
		return nil, ErrLZODecompress
	}
	last2 = ip
	t = int(ip)
	if t >= 16 {
		goto match
	}
	mPos = len(out) - (1 + lzoM2MaxOffset) - (t >> 2)
	ip, ok = readU8()
	if !ok {
		return nil, ErrLZODecompress
	}
	mPos -= int(ip) << 2
	if !copyMatch(mPos, 3) {
		return nil, ErrLZODecompress
	}
	goto matchDone

match:
	t = int(ip)
	last2 = ip
	if t >= 64 {
		mPos = len(out) - 1 - ((t >> 2) & 7)
		ip, ok = readU8()
		if !ok {
			return nil, ErrLZODecompress
		}
		mPos -= int(ip) << 3
		t = (t >> 5) - 1
		goto doCopyMatch
	} else if t >= 32 {
		t &= 31
		if t == 0 {
			t, ok = readMulti(31)
			if !ok {
				return nil, ErrLZODecompress
			}
		}
		v16, ok := readU16LE()
		if !ok {
			return nil, ErrLZODecompress
		}
		mPos = len(out) - 1 - (v16 >> 2)
		last2 = byte(v16 & 0xFF)
	} else if t >= 16 {
		mPos = len(out) - ((t & 8) << 11)
		t &= 7
		if t == 0 {
			t, ok = readMulti(7)
			if !ok {
				return nil, ErrLZODecompress
			}
		}
		v16, ok := readU16LE()
		if !ok {
			return nil, ErrLZODecompress
		}
		mPos -= v16 >> 2
		if mPos == len(out) {
			return out, nil
		}
		mPos -= 0x4000
		last2 = byte(v16 & 0xFF)
	} else {
		mPos = len(out) - 1 - (t >> 2)
		ip, ok = readU8()
		if !ok {
			return nil, ErrLZODecompress
		}
		mPos -= int(ip) << 2
		if !copyMatch(mPos, 2) {
			return nil, ErrLZODecompress
		}
		goto matchDone
	}

doCopyMatch:
	if !copyMatch(mPos, t+2) {
		return nil, ErrLZODecompress
	}

matchDone:
	t = int(last2 & 3)
	if t == 0 {
		goto matchEnd
	}
matchNext:
	if !appendLit(t) {
		return nil, ErrLZODecompress
	}
	ip, ok = readU8()
	if !ok {
		return nil, ErrLZODecompress
	}
	goto match

matchEnd:
	ip, ok = readU8()
	if !ok {
		return nil, ErrLZODecompress
	}
	goto beginLoop
}

// lzo1xDecompressSafe handles OpenVPN comp-lzo data packets.
// First byte is the compression header, followed by the payload.
func lzo1xDecompressSafe(src []byte) ([]byte, error) {
	if len(src) == 0 {
		return nil, ErrLZODecompress
	}

	switch src[0] {
	case lzoCompressNone:
		if len(src) > 1 {
			return src[1:], nil
		}
		return nil, nil
	case lzoCompressLZO:
		if len(src) > 1 {
			return decompress1XBounded(src[1:])
		}
		return nil, nil
	default:
		return nil, ErrLZODecompress
	}
}

// lzo1xCompressSafe handles OpenVPN comp-lzo data packets.
// Prepend comp-lzo header (0xfa = not compressed) to satisfy servers expecting the framing.
func lzo1xCompressSafe(src []byte) ([]byte, error) {
	lzoPacket := make([]byte, 1+len(src))
	lzoPacket[0] = lzoCompressNone
	copy(lzoPacket[1:], src)
	return lzoPacket, nil
}
